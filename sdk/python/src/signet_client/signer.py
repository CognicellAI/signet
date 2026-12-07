"""Sign exact outbound bytes with an agent-owned key or an external signer."""

import base64
import hashlib
import json
import secrets
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Protocol

import httpx
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, utils

from ._core import invoke_core


def json_bytes(value) -> bytes:
    return json.dumps(
        value, separators=(",", ":"), ensure_ascii=False, allow_nan=False
    ).encode()


def sha256(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def b64(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).decode().rstrip("=")


def std_b64(value: bytes) -> str:
    """RFC 8941 byte-sequence encoding (standard base64 with padding)."""
    return base64.b64encode(value).decode()


def message_signature_base(
    content_digest: str, a2a_target_did: str, signature_params: str
) -> bytes:
    """RFC 9421 §2.5 signature base for Signet's strict component set."""
    return (
        f'"content-digest": {content_digest}\n'
        f'"a2a-target-did": {a2a_target_did}\n'
        f'"@signature-params": {signature_params}'
    ).encode()


class ProofSigner(Protocol):
    @property
    def agent_did(self) -> str: ...

    async def sign_request(self, wallet_did: str, raw_body: bytes) -> str: ...


class HttpMessageSigner(Protocol):
    """Signer for the RFC 9421 + RFC 9530 header profile (no Authorization header)."""

    @property
    def agent_did(self) -> str: ...

    async def sign_http_message(
        self, wallet_did: str, raw_body: bytes
    ) -> dict[str, str]: ...


def _algorithm_name(key) -> str:
    if isinstance(key, ed25519.Ed25519PrivateKey):
        return "ed25519"
    if isinstance(key, ec.EllipticCurvePrivateKey) and isinstance(
        key.curve, ec.SECP256R1
    ):
        return "ecdsa-p256-sha256"
    raise TypeError("Expected an Ed25519 or P-256 private key")


def _raw_signature(key, signed: bytes) -> bytes:
    if isinstance(key, ed25519.Ed25519PrivateKey):
        return key.sign(signed)
    r, s = utils.decode_dss_signature(key.sign(signed, ec.ECDSA(hashes.SHA256())))
    return r.to_bytes(32, "big") + s.to_bytes(32, "big")


def _validate_identity(agent_did: str, fragment: str) -> str:
    if not agent_did.startswith("did:webvh:") or not fragment or "#" in fragment:
        raise ValueError("Expected a did:webvh identity and key fragment")
    return f"{agent_did}#{fragment}"


@dataclass(frozen=True)
class LocalKeySigner:
    agent_did: str
    key: ed25519.Ed25519PrivateKey | ec.EllipticCurvePrivateKey = field(repr=False)
    fragment: str = "authentication"

    @classmethod
    def from_pem(cls, agent_did: str, path: Path, *, password: bytes | None = None):
        return cls(
            agent_did, serialization.load_pem_private_key(path.read_bytes(), password)
        )

    async def sign_request(self, wallet_did: str, raw_body: bytes) -> str:
        algorithm = (
            "EdDSA"
            if isinstance(self.key, ed25519.Ed25519PrivateKey)
            else "ES256"
        )
        kid = _validate_identity(self.agent_did, self.fragment)
        issued = int(time.time())
        header = {
            "alg": algorithm,
            "typ": "request-proof+jwt",
            "kid": kid,
        }
        claims = {
            "iss": self.agent_did,
            "aud": wallet_did,
            "purpose": "request-integrity",
            "content_sha256": sha256(raw_body),
            "jti": secrets.token_urlsafe(16),
            "iat": issued,
            "exp": issued + 120,
        }
        signing_input = f"{b64(json_bytes(header))}.{b64(json_bytes(claims))}".encode()
        signature = _raw_signature(self.key, signing_input)
        return f"{signing_input.decode()}.{b64(signature)}"

    async def sign_http_message(
        self, wallet_did: str, raw_body: bytes
    ) -> dict[str, str]:
        """RFC 9421 + RFC 9530 headers binding the exact POST body and wallet DID."""
        alg_name = _algorithm_name(self.key)
        kid = _validate_identity(self.agent_did, self.fragment)
        issued = int(time.time())
        signature_params = (
            '("content-digest" "a2a-target-did")'
            f';alg="{alg_name}"'
            f";created={issued}"
            f";expires={issued + 120}"
            f';keyid="{kid}"'
            f';nonce="{secrets.token_urlsafe(16)}"'
            ';tag="request-integrity"'
        )
        content_digest = (
            f"sha-256=:{std_b64(hashlib.sha256(raw_body).digest())}:"
        )
        base = message_signature_base(content_digest, wallet_did, signature_params)
        signature = std_b64(_raw_signature(self.key, base))
        return {
            "Content-Digest": content_digest,
            "A2A-Target-DID": wallet_did,
            "Signature-Input": f"sig1={signature_params}",
            "Signature": f"sig1=:{signature}:",
        }


@dataclass(frozen=True)
class SignetCliSigner:
    agent_did: str
    directory: Path
    passphrase_file: Path = field(repr=False)
    binary: str = "signet-core"

    async def sign_request(self, wallet_did: str, raw_body: bytes) -> str:
        result = await invoke_core(
            self.binary,
            self.directory,
            "sign-request",
            "--wallet",
            wallet_did,
            "--passphrase-file",
            str(self.passphrase_file),
            data=raw_body,
        )
        return result.decode().strip()

    async def sign_http_message(
        self, wallet_did: str, raw_body: bytes
    ) -> dict[str, str]:
        result = await invoke_core(
            self.binary,
            self.directory,
            "sign-request",
            "--wallet",
            wallet_did,
            "--rfc9421",
            "--passphrase-file",
            str(self.passphrase_file),
            data=raw_body,
        )
        return json.loads(result)


@dataclass(frozen=True)
class HttpProofSigner:
    """Adapt a remote signer using its reviewed HTTP request and response shape."""

    agent_did: str
    http: httpx.AsyncClient
    build: Callable[[str, str, str], httpx.Request]
    proof_from: Callable[[httpx.Response], str]

    async def sign_request(self, wallet_did: str, raw_body: bytes) -> str:
        request = self.build(self.agent_did, wallet_did, sha256(raw_body))
        if request.url.scheme != "https" or request.url.userinfo:
            raise ValueError("Remote proof signing requires HTTPS")
        response = await self.http.send(request, follow_redirects=False)
        return self.proof_from(response.raise_for_status())

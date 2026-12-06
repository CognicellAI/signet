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


class ProofSigner(Protocol):
    @property
    def agent_did(self) -> str: ...

    async def sign_request(self, wallet_did: str, raw_body: bytes) -> str: ...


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
        if isinstance(self.key, ed25519.Ed25519PrivateKey):
            algorithm = "EdDSA"
        elif isinstance(self.key, ec.EllipticCurvePrivateKey) and isinstance(
            self.key.curve, ec.SECP256R1
        ):
            algorithm = "ES256"
        else:
            raise TypeError("Expected an Ed25519 or P-256 private key")
        if (
            not self.agent_did.startswith("did:webvh:")
            or not self.fragment
            or "#" in self.fragment
        ):
            raise ValueError("Expected a did:webvh identity and key fragment")
        issued = int(time.time())
        header = {
            "alg": algorithm,
            "typ": "request-proof+jwt",
            "kid": f"{self.agent_did}#{self.fragment}",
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
        if algorithm == "EdDSA":
            signature = self.key.sign(signing_input)
        else:
            r, s = utils.decode_dss_signature(
                self.key.sign(signing_input, ec.ECDSA(hashes.SHA256()))
            )
            signature = r.to_bytes(32, "big") + s.to_bytes(32, "big")
        return f"{signing_input.decode()}.{b64(signature)}"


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

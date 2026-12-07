"""Unit tests for RFC 9421 + RFC 9530 header construction (no wallet required)."""

import base64
import hashlib
import re

import pytest
from cryptography.hazmat.primitives.asymmetric import ec, ed25519

from signet_client.signer import LocalKeySigner, message_signature_base

DID = "did:webvh:QmTest:agent.example"


def generate_key(p256: bool):
    if p256:
        return ec.generate_private_key(ec.SECP256R1())
    return ed25519.Ed25519PrivateKey.generate()


@pytest.mark.asyncio
@pytest.mark.parametrize("p256", [False, True])
async def test_sign_http_message_shape(p256):
    key = generate_key(p256)
    signer = LocalKeySigner(DID, key)
    body = b'{"jsonrpc":"2.0","id":"1","method":"GetTask"}'
    wallet_did = "did:webvh:QmWallet:wallet.example"

    headers = await signer.sign_http_message(wallet_did, body)

    # Exactly the four RFC 9421 headers; no Authorization header is produced.
    assert set(headers) == {
        "Content-Digest",
        "A2A-Target-DID",
        "Signature-Input",
        "Signature",
    }
    assert headers["A2A-Target-DID"] == wallet_did
    assert headers["Content-Digest"] == (
        f"sha-256=:{base64.b64encode(hashlib.sha256(body).digest()).decode()}:"
    )

    signature_input = headers["Signature-Input"]
    assert signature_input.startswith('sig1=("content-digest" "a2a-target-did");')
    assert 'alg="ed25519"' in signature_input or (
        'alg="ecdsa-p256-sha256"' in signature_input
    ) == p256
    assert f'keyid="{DID}#authentication"' in signature_input
    assert ';tag="request-integrity"' in signature_input
    created, expires = map(
        int,
        re.search(
            r"created=(\d+);expires=(\d+)", signature_input
        ).groups(),
    )
    assert expires - created == 120

    assert headers["Signature"].startswith("sig1=:")
    assert headers["Signature"].endswith(":")

    # The signature base reproduces the RFC 9421 §2.5 layout over those values.
    signature_params = signature_input.removeprefix("sig1=")
    base = message_signature_base(
        headers["Content-Digest"], wallet_did, signature_params
    )
    assert base.startswith(b'"content-digest": sha-256=:')
    assert base.count(b"\n") == 2

    # The signature verifies against the agent's public key.
    public_key = key.public_key()
    signature = base64.b64decode(headers["Signature"].removeprefix("sig1=:").removesuffix(":"))
    if p256:
        from cryptography.hazmat.primitives.asymmetric import utils as asym_utils

        r = int.from_bytes(signature[:32], "big")
        s = int.from_bytes(signature[32:], "big")
        public_key.verify(
            asym_utils.encode_dss_signature(r, s), base, ec.ECDSA(hashes_sha256())
        )
    else:
        public_key.verify(signature, base)


def hashes_sha256():
    from cryptography.hazmat.primitives import hashes

    return hashes.SHA256()

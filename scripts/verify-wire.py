"""Verify Signet v3 public fixture signatures using Python cryptography (independent of Rust)."""

import base64
import hashlib
import json
from pathlib import Path

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, utils


def decode(segment: str) -> bytes:
    return base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4))


def multikey(value: str) -> bytes:
    assert value.startswith("z")
    number = 0
    alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
    for char in value[1:]:
        number = number * 58 + alphabet.index(char)
    return number.to_bytes((number.bit_length() + 7) // 8, "big")


def verify(case: dict) -> None:
    head, payload, signature = case["token"].split(".")
    header = json.loads(decode(head))
    claims = json.loads(decode(payload))
    document = json.loads(case["history"].splitlines()[-1])["state"]

    assert header["typ"] in ("request-proof+jwt", "ags-request-proof+jwt")
    assert claims["iss"] == document["id"] == case["issuer"]
    assert claims["aud"] == case["audience"]
    assert claims["purpose"] == "request-integrity"
    expected_digest = hashlib.sha256(case["raw_body"].encode("utf-8")).hexdigest()
    assert claims["content_sha256"] == expected_digest
    assert header["kid"] in document["authentication"]

    method = next(m for m in document["verificationMethod"] if m["id"] == header["kid"])
    key = multikey(method["publicKeyMultibase"])
    sig = decode(signature)
    message = f"{head}.{payload}".encode("ascii")

    if header["alg"] == "EdDSA":
        assert key[:2] == bytes.fromhex("ed01")
        ed25519.Ed25519PublicKey.from_public_bytes(key[2:]).verify(sig, message)
    else:
        assert (
            header["alg"] == "ES256"
            and key[:2] == bytes.fromhex("8024")
            and len(sig) == 64
        )
        public = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), key[2:])
        der = utils.encode_dss_signature(
            int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:], "big")
        )
        public.verify(der, message, ec.ECDSA(hashes.SHA256()))


if __name__ == "__main__":
    fixtures = Path(__file__).resolve().parents[1] / "tests/fixtures"
    cases = json.loads((fixtures / "requests-v3.json").read_text())
    for case in cases:
        verify(case)
    print(
        f"PASS: independent verification of {len(cases)} v3 A2A request-proof+jwt fixtures (Ed25519, P-256, AGS)"
    )

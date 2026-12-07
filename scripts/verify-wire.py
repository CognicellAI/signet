"""Verify Signet v3 public fixture signatures using Python cryptography (independent of Rust)."""

import base64
import hashlib
import json
import re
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


def verify_rfc9421(case: dict) -> None:
    """Independently verify the strict RFC 9421 + RFC 9530 header profile."""

    def std_decode(value: str) -> bytes:
        return base64.b64decode(value)

    def signature_base(covered: list[str], values: dict[str, str], params: str) -> bytes:
        lines = [f'"{component}": {values[component]}' for component in covered]
        lines.append(f'"@signature-params": {params}')
        return "\n".join(lines).encode("utf-8")

    headers = case["headers"]
    document = json.loads(case["history"].splitlines()[-1])["state"]

    sig_input = headers["signature-input"]
    assert sig_input.count(",") == 0, "exactly one signature label"
    label, rest = sig_input.split("=", 1)
    assert headers["signature"].startswith(f"{label}=:") and headers["signature"].endswith(":")

    # Covered list: quoted strings inside the leading parentheses.
    assert rest.startswith("(")
    close = rest.index(")")
    covered = re.findall(r'"([^"]+)"', rest[:close])
    assert covered.index("content-digest") >= 0 and "a2a-target-did" in covered
    assert set(covered) <= {"content-digest", "a2a-target-did", "@method"}

    params = rest[close + 1 :]
    assert params.startswith(";")
    metadata = dict(
        (key, value.strip('"'))
        for key, _, value in (p.partition("=") for p in params[1:].split(";"))
    )
    assert metadata["tag"] == "request-integrity"
    assert metadata["alg"] in ("ed25519", "ecdsa-p256-sha256")
    assert metadata["keyid"] in document["authentication"]
    assert 16 <= len(metadata["nonce"]) <= 128
    assert 1 <= int(metadata["expires"]) - int(metadata["created"]) <= 120

    # Content-Digest binds the exact raw body.
    algo, encoded = headers["content-digest"].split("=", 1)
    assert algo == "sha-256" and encoded.startswith(":") and encoded.endswith(":")
    assert std_decode(encoded[1:-1]) == hashlib.sha256(
        case["raw_body"].encode("utf-8")
    ).digest()
    assert headers["a2a-target-did"] == case["audience"]

    # Rebuild the RFC 9421 §2.5 base verbatim and verify with the DID key.
    base = signature_base(
        covered,
        {"content-digest": headers["content-digest"], "a2a-target-did": headers["a2a-target-did"], "@method": "POST"},
        rest,
    )
    kid = metadata["keyid"]
    method = next(m for m in document["verificationMethod"] if m["id"] == kid)
    key = multikey(method["publicKeyMultibase"])
    signature = std_decode(headers["signature"][len(label) + 2 : -1])
    assert len(signature) == 64
    if metadata["alg"] == "ed25519":
        assert key[:2] == bytes.fromhex("ed01")
        ed25519.Ed25519PublicKey.from_public_bytes(key[2:]).verify(signature, base)
    else:
        assert key[:2] == bytes.fromhex("8024")
        public = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), key[2:])
        der = utils.encode_dss_signature(
            int.from_bytes(signature[:32], "big"), int.from_bytes(signature[32:], "big")
        )
        public.verify(der, base, ec.ECDSA(hashes.SHA256()))


if __name__ == "__main__":
    fixtures = Path(__file__).resolve().parents[1] / "tests/fixtures"
    cases = json.loads((fixtures / "requests-v3.json").read_text())
    for case in cases:
        verify(case)
    print(
        f"PASS: independent verification of {len(cases)} v3 A2A request-proof+jwt fixtures (Ed25519, P-256, AGS)"
    )
    rfc9421_cases = json.loads((fixtures / "rfc9421.json").read_text())
    for case in rfc9421_cases:
        verify_rfc9421(case)
    print(
        f"PASS: independent verification of {len(rfc9421_cases)} RFC 9421 + RFC 9530 fixtures (Ed25519, P-256)"
    )

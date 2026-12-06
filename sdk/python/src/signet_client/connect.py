"""Construct browser Connect requests and check the signed wallet return."""

import secrets
from dataclasses import dataclass, field

from .signer import ProofSigner, json_bytes, sha256
from .verifier import CardVerifier


@dataclass
class ConnectAttempt:
    wallet_did: str
    app_origin: str
    account_label: str
    callback_url: str
    agent_did: str
    challenge: str = field(default_factory=lambda: secrets.token_urlsafe(24))
    _consumed: bool = field(default=False, init=False, repr=False)

    async def signed_request(self, signer: ProofSigner) -> dict:
        if signer.agent_did != self.agent_did or self._consumed:
            raise ValueError("Invalid Connect signer or consumed session")
        raw = json_bytes(
            {
                "wallet_did": self.wallet_did,
                "app_origin": self.app_origin,
                "account_label": self.account_label,
                "account_id_hash": sha256(self.account_label.encode()),
                "callback_url": self.callback_url,
                "challenge": self.challenge,
            }
        )
        return {
            "payload_json": raw.decode(),
            "proof_jws": await signer.sign_request(self.wallet_did, raw),
        }

    async def verify_callback(
        self, verifier: CardVerifier, history: str, card: dict, proof: str
    ) -> dict:
        verified = await verifier.wallet(self.wallet_did, history, card, proof)
        claims = verified["claims"]
        if (
            self._consumed
            or claims["challenge"] != self.challenge
            or claims["aud"] != self.agent_did
            or claims["app_origin"] != self.app_origin
            or claims["account_id_hash"] != sha256(self.account_label.encode())
        ):
            raise ValueError("Connect confirmation does not match the active session")
        self._consumed = True
        return verified

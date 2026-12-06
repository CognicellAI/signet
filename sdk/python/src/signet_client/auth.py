"""httpx hook for a native client that serializes its own A2A requests."""

import httpx

from .signer import ProofSigner


class SignetHttpxAuth(httpx.Auth):
    requires_request_body = True

    def __init__(self, signer: ProofSigner, wallet_did: str, endpoint: str):
        self.signer = signer
        self.wallet_did = wallet_did
        self.endpoint = httpx.URL(endpoint)

    async def async_auth_flow(self, request):
        if request.method != "POST" or request.url != self.endpoint:
            raise ValueError("Signing is restricted to the selected wallet endpoint")
        proof = await self.signer.sign_request(self.wallet_did, request.content)
        request.headers["Authorization"] = f"Bearer {proof}"
        yield request

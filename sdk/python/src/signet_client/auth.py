"""httpx hook for a native client that serializes its own A2A requests."""

from typing import Literal

import httpx

from .signer import HttpMessageSigner, ProofSigner

Profile = Literal["rfc9421", "bearer"]


class SignetHttpxAuth(httpx.Auth):
    requires_request_body = True

    def __init__(
        self,
        signer: ProofSigner | HttpMessageSigner,
        wallet_did: str,
        endpoint: str,
        profile: Profile = "rfc9421",
    ):
        self.signer = signer
        self.wallet_did = wallet_did
        self.endpoint = httpx.URL(endpoint)
        self.profile = profile

    async def async_auth_flow(self, request):
        if request.method != "POST" or request.url != self.endpoint:
            raise ValueError("Signing is restricted to the selected wallet endpoint")
        if self.profile == "rfc9421":
            sign = getattr(self.signer, "sign_http_message", None)
            if sign is None:
                raise TypeError(
                    "profile 'rfc9421' needs a signer with sign_http_message(); "
                    "use profile='bearer' for a JWS-only signer"
                )
            for name, value in (
                await sign(self.wallet_did, request.content)
            ).items():
                request.headers[name] = value
            yield request
            return
        proof = await self.signer.sign_request(self.wallet_did, request.content)
        request.headers["Authorization"] = f"Bearer {proof}"
        yield request

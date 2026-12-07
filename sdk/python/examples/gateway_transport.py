"""Example transport for a fixed wallet route on a proof-signing gateway."""

import re
from contextlib import asynccontextmanager

import httpx
from signet_client.signer import sha256
from signet_client.transport import Exchange, rpc_messages


class GatewayTransport:
    def __init__(
        self,
        http,
        route,
        wallet_endpoint,
        wallet_did,
        *,
        preserves_bytes=False,
        traceparent=None,
    ):
        url = httpx.URL(route)
        if (
            not url.host
            or url.userinfo
            or url.fragment
            or url.query
            or (
                url.scheme != "https"
                and (url.scheme != "http" or url.host not in {"127.0.0.1", "::1"})
            )
        ):
            raise ValueError("Use an HTTPS gateway or numeric HTTP loopback")
        self.http = http
        self.route = url
        self.destination = (wallet_endpoint, wallet_did)
        self.preserves_bytes = preserves_bytes
        self.traceparent = traceparent
        self.last_status = None

    @asynccontextmanager
    async def exchange(self, endpoint, wallet_did, raw_body, *, streaming=False):
        if (endpoint, wallet_did) != self.destination:
            raise ValueError("Gateway route is bound to a different wallet")
        headers = {
            "A2A-Version": "1.0",
            "Content-Type": "application/json",
            "Accept": "text/event-stream, application/json"
            if streaming
            else "application/json",
        }
        if self.traceparent:
            headers["traceparent"] = self.traceparent
        self.last_status = None
        async with self.http.stream(
            "POST",
            self.route,
            content=raw_body,
            headers=headers,
            follow_redirects=False,
        ) as response:
            self.last_status = response.status_code
            digest = response.headers.get("Signet-Request-SHA256", "")
            if response.is_success:
                if self.preserves_bytes:
                    expected = sha256(raw_body)
                    if digest and digest != expected:
                        raise ValueError("Gateway reported a changed request body")
                    digest = expected
                elif not re.fullmatch(r"[0-9a-f]{64}", digest):
                    raise ValueError("Gateway omitted its final request digest")
            yield Exchange(response.status_code, digest, rpc_messages(response))

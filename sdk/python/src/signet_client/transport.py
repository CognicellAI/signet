"""Transport for direct calls and gateways that sign the final outbound body."""

import json
from collections.abc import AsyncIterator
from contextlib import AbstractAsyncContextManager, asynccontextmanager
from dataclasses import dataclass
from typing import Protocol

import httpx

from .auth import Profile, SignetHttpxAuth
from .signer import ProofSigner, sha256


@dataclass
class Exchange:
    status: int
    # SHA-256 of the exact bytes sent to and authenticated by the wallet.
    # A gateway that serializes anew must report its final digest.
    request_sha256: str
    messages: AsyncIterator[dict]


class A2aTransport(Protocol):
    def exchange(
        self,
        endpoint: str,
        wallet_did: str,
        raw_body: bytes,
        *,
        streaming: bool = False,
    ) -> AbstractAsyncContextManager[Exchange]: ...


async def read_bounded(response, limit):
    content = bytearray()
    async for chunk in response.aiter_bytes():
        content.extend(chunk)
        if len(content) > limit:
            raise ValueError("Signet response exceeds size limit")
    return bytes(content)


async def rpc_messages(response):
    if response.headers.get("content-type", "").split(";")[0] != "text/event-stream":
        yield json.loads(await read_bounded(response, 1024 * 1024))
        return
    data = []
    size = 0
    async for line in response.aiter_lines():
        if not line:
            if data:
                yield json.loads("\n".join(data))
                data.clear()
                size = 0
        elif line.startswith("data:"):
            part = line[5:].removeprefix(" ")
            size += len(part.encode()) + 1
            if size > 1024 * 1024:
                raise ValueError("Signet stream event exceeds size limit")
            data.append(part)


class DirectA2aTransport:
    """Direct agent-to-wallet transport.

    `profile` selects the request-proof scheme:
    - `"rfc9421"` (default): IETF RFC 9421 HTTP Message Signatures + RFC 9530
      `Content-Digest` headers; no `Authorization` header is sent, so gateways
      that reserve or strip `Authorization` never collide with the proof.
    - `"bearer"`: `Authorization: Bearer <request-proof+jwt>` (legacy wallets).
    """

    def __init__(
        self,
        http: httpx.AsyncClient,
        signer: ProofSigner,
        profile: Profile = "rfc9421",
    ):
        self.http = http
        self.signer = signer
        self.profile = profile

    @asynccontextmanager
    async def exchange(self, endpoint, wallet_did, raw_body, *, streaming=False):
        headers = {
            "A2A-Version": "1.0",
            "Content-Type": "application/json",
            "Accept": "text/event-stream, application/json"
            if streaming
            else "application/json",
        }
        options = {"timeout": httpx.Timeout(30)} if streaming else {}
        async with self.http.stream(
            "POST",
            endpoint,
            content=raw_body,
            headers=headers,
            follow_redirects=False,
            auth=SignetHttpxAuth(self.signer, wallet_did, endpoint, self.profile),
            **options,
        ) as response:
            yield Exchange(
                response.status_code, sha256(raw_body), rpc_messages(response)
            )

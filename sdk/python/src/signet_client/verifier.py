"""One verifier for local and hosted callers, backed by Signet's Rust CLI."""

import json
import re
from typing import Protocol

from jsonschema import Draft202012Validator
from referencing import Registry

from ._core import invoke_core
from .signer import json_bytes

DISCOVERY_URI = "urn:signet:operation-discovery:v1"


async def run_core(binary, command, *options, evidence=None):
    data = json_bytes(evidence) if evidence is not None else b""
    return json.loads(await invoke_core(binary, ".", command, *options, data=data))


class CardVerifier(Protocol):
    async def inspect(self, wallet: str, endpoint: str) -> str: ...
    async def wallet(
        self, wallet: str, history: str, card: dict, proof: str | None = None
    ) -> dict: ...
    async def discovery(
        self, wallet: str, caller: str, digest: str, history: str, card: dict
    ) -> list: ...


class RustCliVerifier:
    def __init__(self, binary="signet-core"):
        self.binary = binary

    async def inspect(self, wallet, endpoint):
        return await run_core(
            self.binary,
            "inspect-discovery-peer",
            "--wallet",
            wallet,
            "--endpoint",
            endpoint,
        )

    async def wallet(self, wallet, history, card, proof=None):
        return await run_core(
            self.binary,
            "verify-wallet",
            "--wallet",
            wallet,
            evidence={"history": history, "card": card, "connect_proof": proof},
        )

    async def discovery(self, wallet, caller, digest, history, card):
        return await run_core(
            self.binary,
            "verify-discovery",
            "--wallet",
            wallet,
            "--caller",
            caller,
            "--request-sha256",
            digest,
            evidence={"history": history, "card": card},
        )


def discovery_extension(card: dict, endpoint: str) -> dict:
    if card["supportedInterfaces"][0]["url"] != endpoint:
        raise ValueError("Agent Card refers to a different endpoint")
    caps = card["capabilities"]
    entries = [
        entry for entry in caps.get("extensions", []) if entry["uri"] == DISCOVERY_URI
    ]
    if caps.get("extendedAgentCard") is not True or len(entries) != 1:
        raise ValueError("Peer does not advertise signed operation discovery")
    return entries[0]


def operation_schema(entry: dict) -> Draft202012Validator:
    if not re.fullmatch(r"[a-zA-Z0-9_.-]{1,128}", entry["op"]):
        raise ValueError("Invalid operation ID")
    description = entry["description"]
    if (
        not isinstance(description, str)
        or len(description) > 256
        or re.search(r"[\x00-\x1f\x7f-\x9f]", description)
    ):
        raise ValueError("Unsafe operation description")
    schema = entry["input_schema"]
    if (
        schema.get("type") != "object"
        or schema.get("additionalProperties") is not False
    ):
        raise ValueError("Expected a closed operation schema")
    Draft202012Validator.check_schema(schema)
    if entry["access_hint"] not in {"grant_present", "approval_required"}:
        raise ValueError("Unknown access hint")
    return Draft202012Validator(schema, registry=Registry())


def validate_catalog(operations: list) -> list:
    if len(operations) > 32 or len({entry["op"] for entry in operations}) != len(
        operations
    ):
        raise ValueError("Invalid operation catalog size or duplicate operation")
    for entry in operations:
        operation_schema(entry)
    return operations

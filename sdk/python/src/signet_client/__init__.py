"""Standalone client for the Signet wallet."""

from .auth import SignetHttpxAuth
from .client import GrantRequest, RpcError, SignetClient, TaskOutcome
from .connect import ConnectAttempt
from .signer import (
    HttpMessageSigner,
    HttpProofSigner,
    LocalKeySigner,
    ProofSigner,
    SignetCliSigner,
)
from .transport import A2aTransport, DirectA2aTransport
from .verifier import CardVerifier, RustCliVerifier

__all__ = [
    "GrantRequest",
    "A2aTransport",
    "CardVerifier",
    "ConnectAttempt",
    "DirectA2aTransport",
    "HttpMessageSigner",
    "HttpProofSigner",
    "LocalKeySigner",
    "ProofSigner",
    "RpcError",
    "RustCliVerifier",
    "SignetCliSigner",
    "SignetClient",
    "SignetHttpxAuth",
    "TaskOutcome",
]

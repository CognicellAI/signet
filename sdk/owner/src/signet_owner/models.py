"""Owner API wire shapes. Optional fields follow the wallet's JSON representation."""

from typing import Any, NotRequired, TypedDict

Document = dict[str, Any]


class Operation(TypedDict):
    operation: str
    discovery_eligible: NotRequired[bool]
    provider: str
    description: str
    input_schema: Document
    grant_target_schema: Document
    output_schema: Document
    meta: Document


class WalletSettings(TypedDict):
    wallet_did: str
    wallet_scid: str
    public_base_url: str
    agent_card_visibility: str
    authorization: Document


class Wallet(WalletSettings):
    protected: bool
    operations: list[Operation]


class Settings(TypedDict, total=False):
    public_base_url: str
    agent_card_visibility: str
    pdp_mode: str
    pdp_url: str
    pdp_discover: bool
    pdp_credential_handle: str
    wallet_labels: dict[str, str]
    agent_labels: dict[str, dict[str, str]]


class PackBundle(TypedDict):
    index: Document
    manifests: dict[str, Document]


class PackInstall(TypedDict):
    bundle: PackBundle
    expected_publisher: NotRequired[str]
    allow_unsigned: NotRequired[bool]


class PackReceipt(TypedDict):
    pack_id: str
    publisher_did: str | None
    version: int
    pack_sha256: str
    operations: NotRequired[list[str]]


class Policy(TypedDict):
    policy_id: str
    source: str
    enabled: bool
    policy_revision: NotRequired[str]


class OAuthSetup(TypedDict):
    handle: str
    provider: str
    issuer: str
    resource: str
    client_id: str
    client_auth_method: NotRequired[str]
    client_secret: NotRequired[str]
    oauth20_token_redirect_uri: NotRequired[bool]
    scopes: NotRequired[list[str]]


class Account(TypedDict):
    network_approved: NotRequired[bool]
    handle: str
    provider: str
    operations: list[str]


class Agent(TypedDict):
    did: str
    scid: str
    app_origin: str | None
    account_label: str | None
    connected: bool
    pre_rotation: bool
    portable: bool


class ConnectRequest(TypedDict):
    proof_jws: str
    payload_json: str


class ConnectInspection(TypedDict):
    app_origin: str
    agent_did: str
    account_label: str
    pre_rotation: bool
    portable: bool


class ConnectResult(TypedDict):
    connect_proof: str
    callback_url: str
    agent: Agent


class Binding(TypedDict):
    policy_id: str
    policy_revision: str


class GrantRebind(TypedDict):
    grant_id: str
    grant_revision: int
    attachments: list[Binding]


class NewGrant(TypedDict):
    attachments: NotRequired[list[Binding]]
    agent_did: str
    credential_handle: str
    op: str
    target: Document
    limit_calls: int | None
    expires_at: int | None
    budget_max: int | None
    pinned_kid: NotRequired[str]
    step_up: NotRequired[bool]
    approval_ttl: NotRequired[int]


class Grant(NewGrant):
    permit_source: str
    permit_digest: str
    usage_version: int
    budget_unit: str
    id: str
    used_calls: int
    budget_spent: int
    revoked: bool
    expires_utc: str | None
    version: int


class JitRequest(TypedDict):
    reason: str
    requested_limit: int | None
    requested_budget_max: int | None
    requested_ttl_secs: int | None


class Task(TypedDict):
    proposed_target: Document | None
    canonical_request_digest: str
    required_acknowledgements: list[str]
    metered: bool
    artifact_ttl_cap: int | None
    approval_current: NotRequired[bool]
    decision: NotRequired[Document | None]
    id: str
    iss: str
    state: str
    action: str
    payload: Document
    approval_summary: NotRequired[Document | None]
    error: NotRequired[str]
    op: NotRequired[str]
    jit_grant: NotRequired[JitRequest]
    grant_id: NotRequired[str]
    credential_handle: NotRequired[str]
    expires_at: int
    expires_utc: str
    updated_at: int


class Approval(TypedDict, total=False):
    attachments: list[Binding]
    consent: Document
    credential_handle: str
    target: Document
    limit_calls: int
    budget_max: int
    expires_in: int
    step_up: bool
    approval_ttl: int


class WalletEvent(TypedDict):
    kind: str
    task_id: str
    state: str
    iss: str
    expires_utc: str
    summary: NotRequired[Document]


class AuditEvent(TypedDict):
    authorization: NotRequired[Document]
    category: str
    event_type: str
    outcome: str
    task_id: NotRequired[str]
    target_ref: NotRequired[str]
    reason_code: NotRequired[str]


class Reconciliation(TypedDict):
    kind: str
    tasks: list[Task]
    recent_events: list[AuditEvent]

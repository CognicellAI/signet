-- Signet v3 5-table SQLite schema (`settings`, `agents`, `grants`, `tasks`, `nonces`)

CREATE TABLE IF NOT EXISTS settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS agents (
    did TEXT PRIMARY KEY,
    scid TEXT NOT NULL,
    domain TEXT,
    history TEXT NOT NULL,
    projection_json TEXT NOT NULL,
    pre_rotation INTEGER NOT NULL DEFAULT 0,
    portable INTEGER NOT NULL DEFAULT 0,
    deactivated INTEGER NOT NULL DEFAULT 0,
    refreshed INTEGER NOT NULL DEFAULT 0,
    connected INTEGER NOT NULL DEFAULT 0,
    app_origin TEXT,
    account_label TEXT,
    denial_count INTEGER NOT NULL DEFAULT 0,
    cooldown_until INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS grants (
    id TEXT PRIMARY KEY,
    wallet_scid TEXT NOT NULL,
    agent_did TEXT NOT NULL,
    pinned_kid TEXT,
    credential_handle TEXT NOT NULL,
    op TEXT NOT NULL,
    target_json TEXT NOT NULL,
    limit_calls INTEGER NOT NULL,
    used_calls INTEGER NOT NULL DEFAULT 0,
    budget_max INTEGER,
    budget_spent INTEGER NOT NULL DEFAULT 0,
    step_up INTEGER NOT NULL DEFAULT 0,
    approval_ttl INTEGER NOT NULL DEFAULT 300,
    expires_at INTEGER NOT NULL,
    revoked INTEGER NOT NULL DEFAULT 0,
    version INTEGER NOT NULL DEFAULT 1,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_grants_scid_agent_op
    ON grants (wallet_scid, agent_did, op, revoked);

CREATE TABLE IF NOT EXISTS tasks (
    id TEXT PRIMARY KEY,
    context_id TEXT NOT NULL,
    iss TEXT NOT NULL,
    request_id TEXT NOT NULL,
    canonical_request_digest TEXT NOT NULL,
    wallet_scid TEXT NOT NULL,
    state TEXT NOT NULL,
    action TEXT NOT NULL,
    op TEXT,
    payload_json TEXT NOT NULL,
    jit_grant_json TEXT,
    grant_id TEXT,
    credential_handle TEXT,
    budget_reserved INTEGER NOT NULL DEFAULT 0,
    artifact_json TEXT,
    artifact_expires_at INTEGER,
    error TEXT,
    expires_at INTEGER NOT NULL,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    UNIQUE (iss, request_id)
);

CREATE INDEX IF NOT EXISTS idx_tasks_state_expires
    ON tasks (state, expires_at);

CREATE INDEX IF NOT EXISTS idx_tasks_iss_state
    ON tasks (iss, state);

CREATE TABLE IF NOT EXISTS nonces (
    iss TEXT NOT NULL,
    jti TEXT NOT NULL,
    expires_at INTEGER NOT NULL,
    PRIMARY KEY (iss, jti)
);

CREATE INDEX IF NOT EXISTS idx_nonces_expires
    ON nonces (expires_at);

CREATE TABLE IF NOT EXISTS manifests (
    operation TEXT PRIMARY KEY,
    version INTEGER NOT NULL,
    manifest_sha256 TEXT NOT NULL,
    document BLOB NOT NULL
);

CREATE TABLE IF NOT EXISTS operation_listings (
    agent_did TEXT NOT NULL REFERENCES agents(did) ON DELETE CASCADE,
    op TEXT NOT NULL,
    manifest_sha256 TEXT,
    PRIMARY KEY (agent_did, op)
);

CREATE TABLE IF NOT EXISTS policies (
    wallet_scid TEXT NOT NULL,
    policy_id TEXT NOT NULL,
    policy_revision TEXT NOT NULL,
    source TEXT NOT NULL,
    enabled INTEGER NOT NULL,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    PRIMARY KEY (wallet_scid, policy_id)
);

CREATE TABLE IF NOT EXISTS connector_packs (
    pack_id TEXT PRIMARY KEY,
    version INTEGER NOT NULL,
    publisher_did TEXT,
    pack_sha256 TEXT NOT NULL,
    operations TEXT NOT NULL
);

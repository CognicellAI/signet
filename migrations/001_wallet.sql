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
    manifest_sha256 TEXT,
    usage_version INTEGER NOT NULL DEFAULT 0,
    budget_unit TEXT NOT NULL,
    permit_source TEXT NOT NULL,
    permit_digest TEXT NOT NULL,
    attachments TEXT NOT NULL DEFAULT '[]',
    limit_calls INTEGER CHECK(limit_calls IS NULL OR (typeof(limit_calls)='integer' AND limit_calls BETWEEN 1 AND 100000)),
    used_calls INTEGER NOT NULL DEFAULT 0,
    budget_max INTEGER CHECK(budget_max IS NULL OR (typeof(budget_max)='integer' AND budget_max>0)),
    budget_spent INTEGER NOT NULL DEFAULT 0,
    step_up INTEGER NOT NULL DEFAULT 0,
    approval_ttl INTEGER NOT NULL DEFAULT 300,
    expires_at INTEGER CHECK(expires_at IS NULL OR (typeof(expires_at)='integer' AND expires_at BETWEEN 1 AND 253402300799)),
    revoked INTEGER NOT NULL DEFAULT 0,
    version INTEGER NOT NULL DEFAULT 1,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_grants_scid_agent_op
    ON grants (wallet_scid, agent_did, op, revoked);

-- Archive only owner/lifecycle revisions, never individual invocations.
-- The current row alone is authoritative for counters and selection.
CREATE TABLE grant_revisions AS SELECT * FROM grants WHERE 0;
CREATE UNIQUE INDEX grant_revision_identity ON grant_revisions (wallet_scid,id,version);
CREATE TRIGGER archive_grant BEFORE UPDATE OF version ON grants
WHEN NEW.version <> OLD.version
BEGIN
    SELECT RAISE(ABORT, 'invalid grant revision') WHERE NEW.version <> OLD.version + 1;
    INSERT INTO grant_revisions SELECT * FROM grants WHERE id=OLD.id;
END;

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
    caller_kid TEXT,
    agent_version TEXT NOT NULL,
    decision_json TEXT,
    normalized_args TEXT,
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
    source_digest TEXT NOT NULL,
    PRIMARY KEY (wallet_scid, policy_id, policy_revision)
);

CREATE TABLE IF NOT EXISTS manifest_packs (
    pack_id TEXT PRIMARY KEY,
    version INTEGER NOT NULL,
    publisher_did TEXT,
    pack_sha256 TEXT NOT NULL,
    operations TEXT NOT NULL
);

CREATE UNIQUE INDEX IF NOT EXISTS wallet_active_policy ON policies(wallet_scid,policy_id) WHERE enabled=1;

CREATE TABLE IF NOT EXISTS subject_op_grant_epochs (
    wallet_scid TEXT NOT NULL,
    agent_did TEXT NOT NULL,
    op TEXT NOT NULL,
    epoch INTEGER NOT NULL,
    PRIMARY KEY(wallet_scid,agent_did,op)
);

CREATE TRIGGER IF NOT EXISTS grant_epoch_insert AFTER INSERT ON grants
BEGIN
    INSERT INTO subject_op_grant_epochs VALUES(NEW.wallet_scid,NEW.agent_did,NEW.op,1)
    ON CONFLICT(wallet_scid,agent_did,op) DO UPDATE SET epoch=epoch+1;
END;

CREATE TRIGGER IF NOT EXISTS grant_epoch_update AFTER UPDATE OF revoked, version ON grants
BEGIN
    INSERT INTO subject_op_grant_epochs VALUES(NEW.wallet_scid,NEW.agent_did,NEW.op,1)
    ON CONFLICT(wallet_scid,agent_did,op) DO UPDATE SET epoch=epoch+1;
END;

CREATE TRIGGER IF NOT EXISTS grant_epoch_delete AFTER DELETE ON grants
BEGIN
    INSERT INTO subject_op_grant_epochs VALUES(OLD.wallet_scid,OLD.agent_did,OLD.op,1)
    ON CONFLICT(wallet_scid,agent_did,op) DO UPDATE SET epoch=epoch+1;
END;

PRAGMA user_version = 21;

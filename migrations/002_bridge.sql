-- Additive to schema 21. Only the verifier is persisted on this host.
CREATE TABLE IF NOT EXISTS bridge_tokens (
    token_id TEXT PRIMARY KEY, label TEXT NOT NULL, digest TEXT NOT NULL,
    created_at INTEGER NOT NULL, last_used_at INTEGER, revoked_at INTEGER
);
CREATE TABLE IF NOT EXISTS approval_reviews (
    task_id TEXT PRIMARY KEY REFERENCES tasks(id) ON DELETE CASCADE,
    binding TEXT NOT NULL, review_id TEXT NOT NULL, challenge TEXT NOT NULL,
    issued_at INTEGER NOT NULL, expires_at INTEGER NOT NULL
);
CREATE TRIGGER IF NOT EXISTS close_approval_review AFTER UPDATE OF state ON tasks
WHEN NEW.state <> 'TASK_STATE_AUTH_REQUIRED'
BEGIN
    DELETE FROM approval_reviews WHERE task_id = NEW.id;
END;
CREATE TABLE IF NOT EXISTS approvers (
    approver_id TEXT PRIMARY KEY, profile_json TEXT NOT NULL,
    created_at INTEGER NOT NULL, revoked_at INTEGER
);
CREATE TABLE IF NOT EXISTS decision_receipts (
    approver_id TEXT NOT NULL, jti TEXT NOT NULL, envelope_sha256 TEXT NOT NULL,
    claims_json TEXT NOT NULL, receipt_jws TEXT, expires_at INTEGER NOT NULL,
    PRIMARY KEY (approver_id, jti)
);
CREATE INDEX IF NOT EXISTS receipt_expiry ON decision_receipts(expires_at);

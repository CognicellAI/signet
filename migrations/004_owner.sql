-- Additive to schema 21. Owner-authority invariant (Proposal 34).
CREATE TABLE IF NOT EXISTS ownership (
    key TEXT PRIMARY KEY, value TEXT NOT NULL
);
-- Single-use ids for owner-signed administrative consents. Kept separate from
-- decision_receipts so crash recovery never treats a consumed consent as an
-- unsigned task receipt.
CREATE TABLE IF NOT EXISTS owner_nonces (
    jti TEXT PRIMARY KEY, envelope_sha256 TEXT NOT NULL, expires_at INTEGER NOT NULL
);


CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS agents (
  did TEXT PRIMARY KEY,
  history TEXT NOT NULL,
  refreshed INTEGER NOT NULL,
  version_id TEXT NOT NULL DEFAULT '',
  auth_keys TEXT NOT NULL DEFAULT '{}',
  deactivated INTEGER NOT NULL DEFAULT 0,
  pre_rotation INTEGER NOT NULL DEFAULT 0,
  portable INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS challenges (nonce TEXT PRIMARY KEY, did TEXT NOT NULL, expires INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS grants (
  id TEXT PRIMARY KEY,
  agent TEXT NOT NULL REFERENCES agents(did),
  credential TEXT NOT NULL,
  op TEXT NOT NULL,
  target TEXT NOT NULL,
  expires INTEGER NOT NULL,
  step INTEGER NOT NULL,
  approval_ttl INTEGER NOT NULL DEFAULT 300,
  allowance INTEGER NOT NULL CHECK(allowance>=0),
  daily_limit INTEGER,
  revoked INTEGER NOT NULL DEFAULT 0,
  version INTEGER NOT NULL DEFAULT 1
);
CREATE TABLE IF NOT EXISTS attempts (
  id TEXT PRIMARY KEY,
  agent TEXT NOT NULL,
  jti TEXT NOT NULL,
  grant_id TEXT NOT NULL REFERENCES grants(id),
  version INTEGER NOT NULL,
  expires INTEGER NOT NULL,
  state TEXT NOT NULL,
  pending_args TEXT,
  result_json TEXT,
  idempotency_key TEXT,
  resource_key TEXT,
  amount_minor INTEGER,
  created_day INTEGER NOT NULL DEFAULT 0,
  UNIQUE(agent,jti),
  UNIQUE(grant_id,idempotency_key)
);
CREATE TABLE IF NOT EXISTS attempt_evidence (
  attempt_id TEXT PRIMARY KEY REFERENCES attempts(id),
  identity_version TEXT NOT NULL,
  decided_at INTEGER NOT NULL,
  approved_at INTEGER,
  provider_status INTEGER
);
CREATE TABLE IF NOT EXISTS hosts (
  id TEXT PRIMARY KEY,
  label TEXT NOT NULL,
  token_hash TEXT NOT NULL UNIQUE,
  created_at INTEGER NOT NULL,
  revoked INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS access_requests (
  id TEXT PRIMARY KEY,
  host_id TEXT NOT NULL REFERENCES hosts(id),
  client_request_id TEXT NOT NULL,
  content_hash TEXT NOT NULL,
  agent TEXT NOT NULL REFERENCES agents(did),
  op TEXT NOT NULL,
  requested_target TEXT NOT NULL,
  target_hash TEXT NOT NULL,
  requested_limit INTEGER NOT NULL,
  requested_daily_limit INTEGER,
  requested_expires_in INTEGER NOT NULL,
  requested_step_up INTEGER,
  status TEXT NOT NULL,
  grant_id TEXT REFERENCES grants(id),
  effective_grant TEXT,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  decided_at INTEGER,
  UNIQUE(host_id, client_request_id)
);

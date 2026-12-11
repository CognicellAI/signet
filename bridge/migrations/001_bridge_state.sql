-- Schema v1. Implemented idempotently by signet_bridge.core on startup.
CREATE TABLE IF NOT EXISTS bindings (platform TEXT NOT NULL, channel TEXT NOT NULL, user_id TEXT NOT NULL, agent_did TEXT NOT NULL, credential_handle TEXT, PRIMARY KEY (platform, channel, user_id, agent_did));
CREATE TABLE IF NOT EXISTS callbacks (token_hash TEXT PRIMARY KEY, platform TEXT NOT NULL, channel TEXT NOT NULL, user_id TEXT NOT NULL, agent_did TEXT NOT NULL, task_id TEXT NOT NULL, fingerprint TEXT NOT NULL, action TEXT NOT NULL, approval TEXT NOT NULL, expires_at INTEGER NOT NULL, status TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS decisions (task_id TEXT PRIMARY KEY, action TEXT NOT NULL, status TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS message_refs (platform TEXT NOT NULL, channel TEXT NOT NULL, task_id TEXT NOT NULL, message_id TEXT NOT NULL, PRIMARY KEY(platform, channel, task_id, message_id));
CREATE TABLE IF NOT EXISTS card_snapshots (platform TEXT NOT NULL, task_id TEXT NOT NULL, fingerprint TEXT NOT NULL, refresh_at INTEGER NOT NULL, PRIMARY KEY(platform, task_id));
PRAGMA user_version = 1;

//! `PolicyStore` trait seam (14 core domain methods + settings/identity helpers) and
//! default SQLite implementation (`SqlitePolicyStore`, ADR-0007).

use crate::{
    identity::{self, AgentProjection},
    pdp::{PdpVerdict, PolicyEvaluation, PolicySettings, StoredPolicy},
    providers::CapabilityRegistry,
};
use anyhow::{Context, Result, anyhow, bail, ensure};
use async_trait::async_trait;
use chrono::{TimeZone, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::{
    Row, SqlitePool,
    sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions},
};
use std::{collections::BTreeMap, path::Path};

mod pdp_store;
pub(crate) use pdp_store::AuthorizationChanged;
use pdp_store::{PolicyFacts, policy_state};

pub const DEFAULT_APPROVAL_TTL_SECS: i64 = 300;
pub const MAX_APPROVAL_TTL_SECS: i64 = 86_400;
pub const DEFAULT_JIT_TTL_SECS: i64 = 900;
pub const DEFAULT_MAX_PENDING_TASKS_PER_AGENT: i64 = 5;
pub const DEFAULT_DENIAL_COOLDOWN_SECS: i64 = 300;

pub const STATE_SUBMITTED: &str = "TASK_STATE_SUBMITTED";
pub const STATE_AUTH_REQUIRED: &str = "TASK_STATE_AUTH_REQUIRED";
pub const STATE_WORKING: &str = "TASK_STATE_WORKING";
pub const STATE_COMPLETED: &str = "TASK_STATE_COMPLETED";
pub const STATE_FAILED: &str = "TASK_STATE_FAILED";
pub const STATE_CANCELED: &str = "TASK_STATE_CANCELED";
pub const STATE_REJECTED: &str = "TASK_STATE_REJECTED";

#[derive(Debug)]
pub struct RequestConflict;
impl std::fmt::Display for RequestConflict {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "request_id reused with different content")
    }
}
impl std::error::Error for RequestConflict {}

#[derive(Debug)]
pub struct PolicyDenied(pub String);
impl std::fmt::Display for PolicyDenied {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}
impl std::error::Error for PolicyDenied {}

/// The explicit grant evaluated inside the policy transaction. Preserve the public denial reason.
#[derive(Debug)]
pub(crate) struct DeniedGrant {
    pub grant: GrantSummary,
    reason: String,
}
impl std::fmt::Display for DeniedGrant {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.reason)
    }
}

#[derive(Debug)]
pub struct RateLimited(pub &'static str);
impl std::fmt::Display for RateLimited {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}
impl std::error::Error for RateLimited {}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CardVisibility {
    Minimal,
    Full,
}

impl CardVisibility {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Minimal => "minimal",
            Self::Full => "full",
        }
    }

    pub fn parse(s: &str) -> Result<Self> {
        match s {
            "minimal" => Ok(Self::Minimal),
            "full" => Ok(Self::Full),
            _ => bail!("invalid agent_card_visibility (expected minimal or full)"),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WalletSettings {
    pub wallet_did: String,
    pub wallet_scid: String,
    pub public_base_url: String,
    pub agent_card_visibility: CardVisibility,
    pub authorization: PolicySettings,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentConnection {
    pub proof_jti: String,
    pub challenge: String,
    pub proof_expires_at: i64,
    pub app_origin: String,
    pub account_label: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentSummary {
    pub did: String,
    pub scid: String,
    pub domain: Option<String>,
    pub version_id: String,
    pub pre_rotation: bool,
    pub portable: bool,
    pub deactivated: bool,
    pub connected: bool,
    pub app_origin: Option<String>,
    pub account_label: Option<String>,
    pub refreshed: i64,
    pub refreshed_utc: String,
}

#[derive(Debug, Clone)]
pub struct AgentRecord {
    pub summary: AgentSummary,
    pub history: String,
    pub projection: AgentProjection,
    pub denial_count: i64,
    pub cooldown_until: i64,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct NewGrant {
    pub agent_did: String,
    #[serde(default)]
    pub pinned_kid: Option<String>,
    pub credential_handle: String,
    pub op: String,
    pub target: Value,
    pub limit_calls: i64,
    #[serde(default)]
    pub budget_max: Option<i64>,
    pub expires_at: i64,
    #[serde(default)]
    pub step_up: bool,
    #[serde(default = "default_approval_ttl")]
    pub approval_ttl: i64,
}

fn default_approval_ttl() -> i64 {
    DEFAULT_APPROVAL_TTL_SECS
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GrantSummary {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub manifest_sha256: Option<String>,
    pub id: String,
    pub wallet_scid: String,
    pub agent_did: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pinned_kid: Option<String>,
    pub credential_handle: String,
    pub op: String,
    pub target: Value,
    pub limit_calls: i64,
    pub used_calls: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub budget_max: Option<i64>,
    pub budget_spent: i64,
    pub step_up: bool,
    pub approval_ttl: i64,
    pub expires_at: i64,
    pub expires_utc: String,
    pub revoked: bool,
    pub version: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EffectiveGrant {
    pub grant_id: String,
    pub wallet_scid: String,
    pub agent_did: String,
    pub op: String,
    pub target: Value,
    pub limit_calls: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub budget_max: Option<i64>,
    pub expires_at: i64,
    pub expires_utc: String,
    pub step_up: bool,
    pub approval_ttl: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JitGrantRequest {
    pub reason: String,
    #[serde(default = "default_limit")]
    pub requested_limit: i64,
    #[serde(default)]
    pub requested_budget_max: Option<i64>,
    #[serde(default = "default_jit_ttl")]
    pub requested_ttl_secs: i64,
    #[serde(default)]
    pub step_up: Option<bool>,
}

fn default_limit() -> i64 {
    1
}

fn default_jit_ttl() -> i64 {
    DEFAULT_JIT_TTL_SECS
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TaskRecord {
    /// Grant snapshot at the committed decision; never serialized or exported with a task.
    #[serde(skip)]
    pub decided_grant: Option<Box<GrantSummary>>,
    #[serde(skip)]
    pub(crate) caller_kid: Option<String>,
    #[serde(skip)]
    pub(crate) effective_ttl_secs: Option<u64>,
    pub id: String,
    pub context_id: String,
    pub iss: String,
    pub request_id: String,
    pub canonical_request_digest: String,
    pub wallet_scid: String,
    pub state: String,
    pub action: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub op: Option<String>,
    pub payload: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub jit_grant: Option<JitGrantRequest>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub grant_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub credential_handle: Option<String>,
    pub budget_reserved: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub artifact: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub artifact_expires_at: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    pub expires_at: i64,
    pub expires_utc: String,
    pub created_at: i64,
    pub updated_at: i64,
}

impl TaskRecord {
    pub(crate) fn summarize_args(&self, registry: &CapabilityRegistry) -> Option<Value> {
        let adapter = registry.get(self.op.as_deref()?).ok()?;
        adapter.summarize_args(self.payload.get("args")?).ok()
    }

    pub fn is_terminal(&self) -> bool {
        matches!(
            self.state.as_str(),
            STATE_COMPLETED | STATE_FAILED | STATE_CANCELED | STATE_REJECTED
        )
    }

    /// Render this task into an A2A 1.0 `Task` JSON object, redacting expired `TargetEnforced`
    /// artifacts (`artifact.expired: true`) once `now >= artifact_expires_at`.
    pub fn to_a2a_task(&self, now: i64) -> Value {
        let mut status = json!({
            "state": self.state,
            "timestamp": format_utc(self.updated_at),
        });
        if let Some(err) = &self.error {
            status["message"] = json!({
                "messageId": format!("msg-err-{}", self.id),
                "role": "ROLE_AGENT",
                "parts": [{ "text": err }],
            });
        } else if self.state == STATE_AUTH_REQUIRED {
            status["message"] = json!({
                "messageId": format!("msg-auth-{}", self.id),
                "role": "ROLE_AGENT",
                "parts": [{ "text": "Owner authorization required in Signet wallet" }],
            });
        }
        let mut out = json!({
            "id": self.id,
            "contextId": self.context_id,
            "status": status,
        });
        if let Some(id) = &self.grant_id {
            out["metadata"] = json!({ "grant_id": id });
        }
        if let Some(art) = &self.artifact {
            let redacted = match self.artifact_expires_at {
                Some(exp) if now >= exp => json!({
                    "expired": true,
                    "expired_at": exp,
                    "expired_at_utc": format_utc(exp),
                }),
                _ => art.clone(),
            };
            out["artifacts"] = json!([{
                "artifactId": format!("art-{}", self.id),
                "parts": [{
                    "mediaType": "application/json",
                    "data": redacted,
                }],
            }]);
        }
        out
    }
}

#[derive(Debug, Clone)]
pub struct CreateTaskInput {
    pub iss: String,
    pub caller_kid: String,
    pub request_id: String,
    pub canonical_request_digest: String,
    pub action: String,
    pub op: Option<String>,
    pub grant_id: Option<String>,
    pub payload: Value,
    pub jit_grant: Option<JitGrantRequest>,
}

#[derive(Debug, Clone)]
pub enum IdempotentTaskResult {
    Existing(TaskRecord),
    ExecuteNow(TaskRecord),
    PendingAuth(TaskRecord),
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct TaskFilter {
    pub state: Option<String>,
    pub iss: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TaskApproval {
    #[serde(default)]
    pub credential_handle: Option<String>,
    #[serde(default)]
    pub target: Option<Value>,
    #[serde(default)]
    pub limit_calls: Option<i64>,
    #[serde(default)]
    pub budget_max: Option<i64>,
    #[serde(default)]
    pub expires_in: Option<i64>,
    #[serde(default)]
    pub step_up: Option<bool>,
    #[serde(default)]
    pub approval_ttl: Option<i64>,
}

#[derive(Debug)]
pub(crate) struct StandingGrantOverrides;

impl std::fmt::Display for StandingGrantOverrides {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("existing-grant approval requires an empty approval object")
    }
}

impl std::error::Error for StandingGrantOverrides {}

#[derive(Debug, Clone)]
pub enum TaskTransition {
    Deny {
        task_id: String,
    },
    Cancel {
        task_id: String,
        iss: String,
    },
    Complete {
        task_id: String,
        artifact: Value,
        artifact_expires_at: Option<i64>,
    },
    Fail {
        task_id: String,
        error: String,
        release_quota: bool,
    },
}

#[async_trait]
pub trait PolicyStore: Send + Sync {
    // Settings & Wallet Identity Metadata
    fn wallet_did(&self) -> String;
    fn wallet_scid(&self) -> String;
    async fn settings(&self) -> Result<WalletSettings>;
    async fn update_settings(
        &self,
        public_base_url: Option<&str>,
        visibility: Option<CardVisibility>,
    ) -> Result<WalletSettings>;
    async fn list_policies(&self) -> Result<Vec<StoredPolicy>>;
    async fn policy_snapshot(&self) -> Result<(PolicySettings, Vec<StoredPolicy>)>;
    async fn set_policy(&self, id: &str, source: &str, enabled: bool) -> Result<StoredPolicy>;
    async fn delete_policy(&self, id: &str) -> Result<bool>;
    async fn update_settings_with_policy(
        &self,
        public_base_url: Option<&str>,
        visibility: Option<CardVisibility>,
        authorization: Option<(&PolicySettings, &PolicySettings)>,
    ) -> Result<WalletSettings>;
    async fn update_wallet_did(&self, new_did: &str) -> Result<()>;

    // Identity & Connections (4)
    async fn upsert_agent(
        &self,
        did: &str,
        raw_history: &str,
        connection: Option<AgentConnection>,
    ) -> Result<AgentSummary>;
    async fn get_agent(&self, did: &str) -> Result<Option<AgentRecord>>;
    async fn list_agents(&self) -> Result<Vec<AgentSummary>>;
    async fn disconnect_agent(&self, did: &str) -> Result<()>;

    async fn set_operation_listings(
        &self,
        did: &str,
        operations: &[String],
        registry: &CapabilityRegistry,
    ) -> Result<()>;
    async fn list_operation_listings(&self, did: &str) -> Result<Vec<String>>;
    async fn discovery_rows(
        &self,
        did: &str,
        kid: &str,
    ) -> Result<Vec<(String, Option<String>, bool)>>;

    // Wire Replay Protection (1)
    async fn record_nonce(&self, iss: &str, jti: &str, expires_at: i64) -> Result<bool>;

    async fn verify_dispatch_manifest(
        &self,
        grant: &GrantSummary,
        active: Option<&str>,
    ) -> Result<()>;

    // Grants (4)
    async fn create_grant(
        &self,
        grant: &NewGrant,
        registry: &CapabilityRegistry,
    ) -> Result<GrantSummary>;
    async fn list_grants(&self) -> Result<Vec<GrantSummary>>;
    async fn revoke_grant(&self, grant_id: &str) -> Result<()>;
    async fn revoke_grants_for_credential(&self, credential_handle: &str) -> Result<u64>;

    // Unified Task Engine (5)
    async fn create_or_get_task(
        &self,
        input: &CreateTaskInput,
        registry: &CapabilityRegistry,
        evaluator: &PolicyEvaluation<'_>,
    ) -> Result<IdempotentTaskResult>;
    async fn get_task(&self, task_id: &str) -> Result<Option<TaskRecord>>;
    async fn list_tasks(&self, filter: TaskFilter) -> Result<Vec<TaskRecord>>;
    async fn approve_task(
        &self,
        task_id: &str,
        approval: &TaskApproval,
        registry: &CapabilityRegistry,
        evaluator: &PolicyEvaluation<'_>,
    ) -> Result<TaskRecord>;
    async fn transition_task(
        &self,
        transition: TaskTransition,
        registry: &CapabilityRegistry,
    ) -> Result<TaskRecord>;
    async fn sweep_expired(&self, now: i64) -> Result<u64>;
    async fn sweep_expired_tasks(&self, now: i64) -> Result<Vec<TaskRecord>> {
        self.sweep_expired(now).await?;
        Ok(Vec::new())
    }
}

pub fn format_utc(ts: i64) -> String {
    Utc.timestamp_opt(ts, 0)
        .single()
        .map(|dt| dt.format("%Y-%m-%dT%H:%M:%SZ").to_string())
        .unwrap_or_else(|| ts.to_string())
}

pub struct SqlitePolicyStore {
    pub(crate) manifest_dir: std::path::PathBuf,
    pub pool: SqlitePool,
    wallet_did: std::sync::RwLock<String>,
    wallet_scid: String,
}

impl SqlitePolicyStore {
    async fn decision_snapshot(
        tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
        task: &TaskRecord,
    ) -> Result<Option<Box<GrantSummary>>> {
        let Some(id) = &task.grant_id else {
            return Ok(None);
        };
        let row = sqlx::query("SELECT * FROM grants WHERE id=?1")
            .bind(id)
            .fetch_one(&mut **tx)
            .await?;
        Ok(Some(Box::new(Self::row_to_grant(&row)?)))
    }

    pub async fn open(
        path: &Path,
        wallet_did: String,
        wallet_scid: String,
        public_base_url: Option<&str>,
    ) -> Result<Self> {
        let options = SqliteConnectOptions::new()
            .filename(path)
            .create_if_missing(true)
            .journal_mode(SqliteJournalMode::Wal)
            .busy_timeout(std::time::Duration::from_secs(5))
            .foreign_keys(true);
        let pool = SqlitePoolOptions::new()
            .max_connections(4)
            .connect_with(options)
            .await?;
        let schema = include_str!("../migrations/001_wallet.sql");
        for stmt in schema.split(';').map(str::trim).filter(|s| !s.is_empty()) {
            sqlx::query(stmt).execute(&pool).await?;
        }
        let mut migration = pool.begin_with("BEGIN IMMEDIATE").await?;
        let legacy_packs: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM sqlite_master WHERE type='table' AND name='connector_packs'",
        )
        .fetch_one(&mut *migration)
        .await?;
        if legacy_packs > 0 {
            // 001_wallet.sql created an empty manifest_packs above; replace it
            // with the pre-rename receipt table.
            sqlx::query("DROP TABLE manifest_packs")
                .execute(&mut *migration)
                .await?;
            sqlx::query("ALTER TABLE connector_packs RENAME TO manifest_packs")
                .execute(&mut *migration)
                .await?;
        }
        let has_pin: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM pragma_table_info('grants') WHERE name='manifest_sha256'",
        )
        .fetch_one(&mut *migration)
        .await?;
        if has_pin == 0 {
            sqlx::query("ALTER TABLE grants ADD COLUMN manifest_sha256 TEXT")
                .execute(&mut *migration)
                .await?;
        }
        for (column, statement) in [
            ("caller_kid", "ALTER TABLE tasks ADD COLUMN caller_kid TEXT"),
            (
                "effective_ttl_secs",
                "ALTER TABLE tasks ADD COLUMN effective_ttl_secs INTEGER",
            ),
        ] {
            let exists: i64 =
                sqlx::query_scalar("SELECT count(*) FROM pragma_table_info('tasks') WHERE name=?1")
                    .bind(column)
                    .fetch_one(&mut *migration)
                    .await?;
            if exists == 0 {
                sqlx::query(statement).execute(&mut *migration).await?;
            }
        }
        migration.commit().await?;
        crate::vault::set_owner_only_file(path)?;

        let existing_scid: Option<String> =
            sqlx::query_scalar("SELECT value FROM settings WHERE key='wallet_scid'")
                .fetch_optional(&pool)
                .await?;
        match existing_scid {
            Some(saved) => ensure!(
                saved == wallet_scid,
                "wallet SCID does not match policy database"
            ),
            None => {
                sqlx::query("INSERT INTO settings (key, value) VALUES ('wallet_scid', ?1)")
                    .bind(&wallet_scid)
                    .execute(&pool)
                    .await?;
            }
        }
        sqlx::query("INSERT OR REPLACE INTO settings (key, value) VALUES ('wallet_did', ?1)")
            .bind(&wallet_did)
            .execute(&pool)
            .await?;

        if let Some(base) = public_base_url {
            sqlx::query(
                "INSERT OR REPLACE INTO settings (key, value) VALUES ('public_base_url', ?1)",
            )
            .bind(base.trim_end_matches('/'))
            .execute(&pool)
            .await?;
        } else {
            sqlx::query(
                "INSERT OR IGNORE INTO settings (key, value) VALUES ('public_base_url', 'http://127.0.0.1:8090')",
            )
            .execute(&pool)
            .await?;
        }
        sqlx::query(
            "INSERT OR IGNORE INTO settings (key, value) VALUES ('agent_card_visibility', 'minimal')",
        )
        .execute(&pool)
        .await?;

        Ok(Self {
            manifest_dir: path
                .parent()
                .context("missing wallet directory")?
                .join("manifests"),
            pool,
            wallet_did: std::sync::RwLock::new(wallet_did),
            wallet_scid,
        })
    }

    fn row_to_agent(row: &sqlx::sqlite::SqliteRow) -> Result<AgentRecord> {
        let history: String = row.try_get("history")?;
        let projection: AgentProjection =
            serde_json::from_str(&row.try_get::<String, _>("projection_json")?)?;
        let refreshed: i64 = row.try_get("refreshed")?;
        Ok(AgentRecord {
            summary: AgentSummary {
                did: row.try_get("did")?,
                scid: row.try_get("scid")?,
                domain: row.try_get("domain")?,
                version_id: projection.version_id.clone(),
                pre_rotation: row.try_get::<i64, _>("pre_rotation")? != 0,
                portable: row.try_get::<i64, _>("portable")? != 0,
                deactivated: row.try_get::<i64, _>("deactivated")? != 0,
                connected: row.try_get::<i64, _>("connected")? != 0,
                app_origin: row.try_get("app_origin")?,
                account_label: row.try_get("account_label")?,
                refreshed,
                refreshed_utc: format_utc(refreshed),
            },
            history,
            projection,
            denial_count: row.try_get("denial_count")?,
            cooldown_until: row.try_get("cooldown_until")?,
        })
    }

    fn row_to_grant(row: &sqlx::sqlite::SqliteRow) -> Result<GrantSummary> {
        let expires_at: i64 = row.try_get("expires_at")?;
        Ok(GrantSummary {
            manifest_sha256: row.try_get("manifest_sha256")?,
            id: row.try_get("id")?,
            wallet_scid: row.try_get("wallet_scid")?,
            agent_did: row.try_get("agent_did")?,
            pinned_kid: row.try_get("pinned_kid")?,
            credential_handle: row.try_get("credential_handle")?,
            op: row.try_get("op")?,
            target: serde_json::from_str(&row.try_get::<String, _>("target_json")?)?,
            limit_calls: row.try_get("limit_calls")?,
            used_calls: row.try_get("used_calls")?,
            budget_max: row.try_get("budget_max")?,
            budget_spent: row.try_get("budget_spent")?,
            step_up: row.try_get::<i64, _>("step_up")? != 0,
            approval_ttl: row.try_get("approval_ttl")?,
            expires_at,
            expires_utc: format_utc(expires_at),
            revoked: row.try_get::<i64, _>("revoked")? != 0,
            version: row.try_get("version")?,
        })
    }

    fn row_to_task(row: &sqlx::sqlite::SqliteRow) -> Result<TaskRecord> {
        let expires_at: i64 = row.try_get("expires_at")?;
        let jit_raw: Option<String> = row.try_get("jit_grant_json")?;
        let art_raw: Option<String> = row.try_get("artifact_json")?;
        Ok(TaskRecord {
            decided_grant: None,
            caller_kid: row.try_get("caller_kid")?,
            effective_ttl_secs: row
                .try_get::<Option<i64>, _>("effective_ttl_secs")?
                .map(u64::try_from)
                .transpose()?,
            id: row.try_get("id")?,
            context_id: row.try_get("context_id")?,
            iss: row.try_get("iss")?,
            request_id: row.try_get("request_id")?,
            canonical_request_digest: row.try_get("canonical_request_digest")?,
            wallet_scid: row.try_get("wallet_scid")?,
            state: row.try_get("state")?,
            action: row.try_get("action")?,
            op: row.try_get("op")?,
            payload: serde_json::from_str(&row.try_get::<String, _>("payload_json")?)?,
            jit_grant: jit_raw.as_deref().map(serde_json::from_str).transpose()?,
            grant_id: row.try_get("grant_id")?,
            credential_handle: row.try_get("credential_handle")?,
            budget_reserved: row.try_get("budget_reserved")?,
            artifact: art_raw.as_deref().map(serde_json::from_str).transpose()?,
            artifact_expires_at: row.try_get("artifact_expires_at")?,
            error: row.try_get("error")?,
            expires_at,
            expires_utc: format_utc(expires_at),
            created_at: row.try_get("created_at")?,
            updated_at: row.try_get("updated_at")?,
        })
    }

    fn validate_new_grant(g: &NewGrant, registry: &CapabilityRegistry) -> Result<()> {
        ensure!(g.agent_did.starts_with("did:webvh:"), "invalid agent DID");
        ensure!(
            !g.credential_handle.is_empty() && g.credential_handle.len() <= 80,
            "invalid credential handle"
        );
        ensure!(
            g.limit_calls > 0 && g.limit_calls <= 100_000,
            "limit_calls must be positive"
        );
        if let Some(bmax) = g.budget_max {
            ensure!(bmax > 0, "budget_max must be positive");
            let adapter = registry.get(&g.op)?;
            ensure!(
                adapter.manifest_digest().is_none() || adapter.meta().budget_field.is_some(),
                "operation has no budget unit"
            );
        }
        ensure!(
            (1..=MAX_APPROVAL_TTL_SECS).contains(&g.approval_ttl),
            "invalid approval_ttl"
        );
        ensure!(g.expires_at > identity::now(), "grant already expired");
        registry.validate_grant_target(&g.op, &g.target)?;
        Ok(())
    }
}

async fn require_connected(tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>, did: &str) -> Result<()> {
    let active: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM agents WHERE did=? AND connected=1 AND deactivated=0)",
    )
    .bind(did)
    .fetch_one(&mut **tx)
    .await?;
    if !active {
        return Err(PolicyDenied("access denied".into()).into());
    }
    Ok(())
}

#[async_trait]
impl PolicyStore for SqlitePolicyStore {
    async fn verify_dispatch_manifest(
        &self,
        grant: &GrantSummary,
        active: Option<&str>,
    ) -> Result<()> {
        let mut tx = self.pool.begin().await?;
        let pin: Option<String> = sqlx::query_scalar(
            "SELECT manifest_sha256 FROM grants WHERE id=? AND op=? AND revoked=0 AND expires_at>unixepoch()"
        )
        .bind(&grant.id)
        .bind(&grant.op)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(|| PolicyDenied("inactive execution grant".into()))?;
        ensure!(pin == grant.manifest_sha256, "manifest_drift");
        self.verify_pin(&mut tx, &grant.op, active, pin.as_deref())
            .await
    }
    fn wallet_did(&self) -> String {
        self.wallet_did.read().expect("wallet_did rwlock").clone()
    }

    fn wallet_scid(&self) -> String {
        self.wallet_scid.clone()
    }

    async fn settings(&self) -> Result<WalletSettings> {
        let rows = sqlx::query("SELECT key, value FROM settings")
            .fetch_all(&self.pool)
            .await?;
        let mut map = BTreeMap::new();
        for r in rows {
            map.insert(
                r.try_get::<String, _>("key")?,
                r.try_get::<String, _>("value")?,
            );
        }
        let visibility = map
            .get("agent_card_visibility")
            .map(|s| CardVisibility::parse(s))
            .transpose()?
            .unwrap_or(CardVisibility::Minimal);
        Ok(WalletSettings {
            wallet_did: self.wallet_did(),
            wallet_scid: self.wallet_scid.clone(),
            public_base_url: map
                .get("public_base_url")
                .cloned()
                .unwrap_or_else(|| "http://127.0.0.1:8090".into()),
            agent_card_visibility: visibility,
            authorization: map
                .get("authorization_settings")
                .map(|raw| serde_json::from_str(raw))
                .transpose()?
                .unwrap_or_default(),
        })
    }

    async fn update_settings(
        &self,
        public_base_url: Option<&str>,
        visibility: Option<CardVisibility>,
    ) -> Result<WalletSettings> {
        self.update_settings_with_policy(public_base_url, visibility, None)
            .await
    }

    async fn update_settings_with_policy(
        &self,
        public_base_url: Option<&str>,
        visibility: Option<CardVisibility>,
        authorization: Option<(&PolicySettings, &PolicySettings)>,
    ) -> Result<WalletSettings> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        if let Some(url_str) = public_base_url {
            let parsed = url::Url::parse(url_str)?;
            ensure!(
                matches!(parsed.scheme(), "https" | "http"),
                "invalid public_base_url scheme"
            );
            sqlx::query(
                "INSERT OR REPLACE INTO settings (key,value) VALUES ('public_base_url',?1)",
            )
            .bind(url_str.trim_end_matches('/'))
            .execute(&mut *tx)
            .await?;
        }
        if let Some(vis) = visibility {
            sqlx::query(
                "INSERT OR REPLACE INTO settings (key,value) VALUES ('agent_card_visibility',?1)",
            )
            .bind(vis.as_str())
            .execute(&mut *tx)
            .await?;
        }
        if let Some((previous, next)) = authorization {
            pdp_store::validate_settings(next)?;
            let state = policy_state(&mut tx, &self.wallet_scid).await?;
            ensure!(
                &state.settings == previous,
                "policy settings changed before commit"
            );
            sqlx::query(
                "INSERT OR REPLACE INTO settings(key,value) VALUES('authorization_settings',?1)",
            )
            .bind(serde_json::to_string(next)?)
            .execute(&mut *tx)
            .await?;
            pdp_store::bump_policy_revision(&mut tx).await?;
        }
        tx.commit().await?;
        self.settings().await
    }

    async fn list_policies(&self) -> Result<Vec<StoredPolicy>> {
        self.read_policies(&mut *self.pool.acquire().await?).await
    }

    async fn policy_snapshot(&self) -> Result<(PolicySettings, Vec<StoredPolicy>)> {
        let mut tx = self.pool.begin().await?;
        let state = policy_state(&mut tx, &self.wallet_scid).await?;
        tx.commit().await?;
        Ok((state.settings, state.policies))
    }

    async fn set_policy(&self, id: &str, source: &str, enabled: bool) -> Result<StoredPolicy> {
        self.write_policy(id, source, enabled).await
    }

    async fn delete_policy(&self, id: &str) -> Result<bool> {
        self.remove_policy(id).await
    }

    async fn update_wallet_did(&self, new_did: &str) -> Result<()> {
        ensure!(
            new_did.starts_with("did:webvh:")
                && new_did.split(':').nth(2) == Some(self.wallet_scid.as_str()),
            "new DID does not share wallet SCID"
        );
        sqlx::query("INSERT OR REPLACE INTO settings (key, value) VALUES ('wallet_did', ?1)")
            .bind(new_did)
            .execute(&self.pool)
            .await?;
        *self.wallet_did.write().expect("wallet_did rwlock") = new_did.to_owned();
        Ok(())
    }

    async fn upsert_agent(
        &self,
        did: &str,
        raw_history: &str,
        connection: Option<AgentConnection>,
    ) -> Result<AgentSummary> {
        let hist = identity::validate_history(did, raw_history)?;
        let now = identity::now();
        let proj = hist.projection(now)?;
        let proj_json = serde_json::to_string(&proj)?;
        let domain = identity::domain_of_did(did);

        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        if let Some(c) = &connection {
            ensure!(
                c.proof_expires_at > identity::now() - 30,
                "expired connect proof"
            );
            for (key, expiry) in [
                (&c.proof_jti, c.proof_expires_at + 30),
                (&format!("connect:{}", c.challenge), i64::MAX),
            ] {
                let inserted =
                    sqlx::query("INSERT OR IGNORE INTO nonces (iss,jti,expires_at) VALUES (?,?,?)")
                        .bind(did)
                        .bind(key)
                        .bind(expiry)
                        .execute(&mut *tx)
                        .await?;
                ensure!(
                    inserted.rows_affected() == 1,
                    "connect proof or challenge already used"
                );
            }
        }
        let existing = sqlx::query(
            "SELECT history, connected, app_origin, account_label FROM agents WHERE did=?1",
        )
        .bind(did)
        .fetch_optional(&mut *tx)
        .await?;

        if let Some(row) = existing {
            let old_history: String = row.try_get("history")?;
            let prev_lines: Vec<&str> = old_history
                .lines()
                .filter(|l| !l.trim().is_empty())
                .collect();
            let new_lines: Vec<&str> = raw_history
                .lines()
                .filter(|l| !l.trim().is_empty())
                .collect();
            ensure!(
                new_lines.len() >= prev_lines.len()
                    && new_lines[..prev_lines.len()] == prev_lines[..],
                "agent DID history rollback or fork rejected"
            );
            let prev_connected: i64 = row.try_get("connected")?;
            let (connected, app_origin, account_label) = match connection {
                Some(c) => (1i64, Some(c.app_origin), Some(c.account_label)),
                None => (
                    prev_connected,
                    row.try_get("app_origin")?,
                    row.try_get("account_label")?,
                ),
            };
            sqlx::query(
                "UPDATE agents SET scid=?1, domain=?2, history=?3, projection_json=?4, pre_rotation=?5,
                 portable=?6, deactivated=?7, refreshed=?8, connected=?9, app_origin=?10, account_label=?11,
                 updated_at=?8 WHERE did=?12",
            )
            .bind(&hist.scid)
            .bind(&domain)
            .bind(raw_history)
            .bind(&proj_json)
            .bind(i64::from(hist.pre_rotation))
            .bind(i64::from(hist.portable))
            .bind(i64::from(hist.deactivated))
            .bind(now)
            .bind(connected)
            .bind(&app_origin)
            .bind(&account_label)
            .bind(did)
            .execute(&mut *tx)
            .await?;
        } else {
            let (connected, app_origin, account_label) = match connection {
                Some(c) => (1i64, Some(c.app_origin), Some(c.account_label)),
                None => (0i64, None, None),
            };
            sqlx::query(
                "INSERT INTO agents (did, scid, domain, history, projection_json, pre_rotation, portable,
                 deactivated, refreshed, connected, app_origin, account_label, created_at, updated_at)
                 VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?9,?9)",
            )
            .bind(did)
            .bind(&hist.scid)
            .bind(&domain)
            .bind(raw_history)
            .bind(&proj_json)
            .bind(i64::from(hist.pre_rotation))
            .bind(i64::from(hist.portable))
            .bind(i64::from(hist.deactivated))
            .bind(now)
            .bind(connected)
            .bind(&app_origin)
            .bind(&account_label)
            .execute(&mut *tx)
            .await?;
        }

        let row = sqlx::query("SELECT * FROM agents WHERE did=?1")
            .bind(did)
            .fetch_one(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(Self::row_to_agent(&row)?.summary)
    }

    async fn get_agent(&self, did: &str) -> Result<Option<AgentRecord>> {
        let row = sqlx::query("SELECT * FROM agents WHERE did=?1")
            .bind(did)
            .fetch_optional(&self.pool)
            .await?;
        row.as_ref().map(Self::row_to_agent).transpose()
    }

    async fn list_agents(&self) -> Result<Vec<AgentSummary>> {
        let rows = sqlx::query("SELECT * FROM agents ORDER BY created_at DESC")
            .fetch_all(&self.pool)
            .await?;
        rows.iter()
            .map(|r| Ok(Self::row_to_agent(r)?.summary))
            .collect()
    }

    async fn disconnect_agent(&self, did: &str) -> Result<()> {
        let now = identity::now();
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let res = sqlx::query(
            "UPDATE agents SET connected=0, updated_at=?1 WHERE did=?2 AND connected=1",
        )
        .bind(now)
        .bind(did)
        .execute(&mut *tx)
        .await?;
        ensure!(res.rows_affected() == 1, "agent is not connected");
        sqlx::query("DELETE FROM operation_listings WHERE agent_did=?")
            .bind(did)
            .execute(&mut *tx)
            .await?;
        sqlx::query("UPDATE grants SET revoked=1, version=version+1, updated_at=?1 WHERE agent_did=?2 AND revoked=0")
            .bind(now)
            .bind(did)
            .execute(&mut *tx)
            .await?;
        sqlx::query(
            "UPDATE tasks SET state=?1, error='agent_disconnected', updated_at=?2
             WHERE iss=?3 AND state=?4",
        )
        .bind(STATE_REJECTED)
        .bind(now)
        .bind(did)
        .bind(STATE_AUTH_REQUIRED)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(())
    }

    async fn set_operation_listings(
        &self,
        did: &str,
        operations: &[String],
        registry: &CapabilityRegistry,
    ) -> Result<()> {
        ensure!(
            operations.len() <= crate::discovery::MAX_OPERATIONS,
            "too many listings"
        );
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        require_connected(&mut tx, did).await?;
        sqlx::query("DELETE FROM operation_listings WHERE agent_did=?")
            .bind(did)
            .execute(&mut *tx)
            .await?;
        for op in operations {
            let adapter = registry.get(op)?;
            ensure!(
                crate::discovery::disclosable(adapter.as_ref()),
                "operation lacks a discovery-safe schema"
            );
            let pin = adapter.manifest_digest();
            self.verify_pin(&mut tx, op, pin, pin).await?;
            sqlx::query(
                "INSERT INTO operation_listings(agent_did,op,manifest_sha256) VALUES(?,?,?)",
            )
            .bind(did)
            .bind(op)
            .bind(pin)
            .execute(&mut *tx)
            .await?;
        }
        tx.commit().await?;
        Ok(())
    }

    async fn list_operation_listings(&self, did: &str) -> Result<Vec<String>> {
        let mut conn = self.pool.begin().await?;
        require_connected(&mut conn, did).await?;
        Ok(
            sqlx::query_scalar("SELECT op FROM operation_listings WHERE agent_did=? ORDER BY op")
                .bind(did)
                .fetch_all(&mut *conn)
                .await?,
        )
    }

    async fn discovery_rows(
        &self,
        did: &str,
        kid: &str,
    ) -> Result<Vec<(String, Option<String>, bool)>> {
        let mut tx = self.pool.begin().await?;
        require_connected(&mut tx, did).await?;
        let rows = sqlx::query_as(
            "SELECT op, pin, MAX(usable) FROM (
                SELECT op, manifest_sha256 AS pin, 0 AS usable FROM operation_listings WHERE agent_did=?1
                UNION ALL
                SELECT op, manifest_sha256, 1 FROM grants WHERE agent_did=?1 AND wallet_scid=?3
                    AND (pinned_kid IS NULL OR pinned_kid=?2) AND revoked=0 AND expires_at>unixepoch()
                    AND used_calls<limit_calls AND (budget_max IS NULL OR budget_spent<budget_max)
             ) WHERE pin IS (SELECT manifest_sha256 FROM manifests WHERE operation=op)
             GROUP BY op, pin ORDER BY op LIMIT ?4")
            .bind(did).bind(kid).bind(&self.wallet_scid)
            .bind(crate::discovery::MAX_OPERATIONS as i64 + 1)
            .fetch_all(&mut *tx).await?;
        ensure!(
            rows.len() <= crate::discovery::MAX_OPERATIONS,
            "discovery catalog too large"
        );
        Ok(rows)
    }

    async fn record_nonce(&self, iss: &str, jti: &str, expires_at: i64) -> Result<bool> {
        let res =
            sqlx::query("INSERT OR IGNORE INTO nonces (iss, jti, expires_at) VALUES (?1, ?2, ?3)")
                .bind(iss)
                .bind(jti)
                .bind(expires_at)
                .execute(&self.pool)
                .await?;
        Ok(res.rows_affected() == 1)
    }

    async fn create_grant(
        &self,
        grant: &NewGrant,
        registry: &CapabilityRegistry,
    ) -> Result<GrantSummary> {
        Self::validate_new_grant(grant, registry)?;
        let now = identity::now();
        let id = format!("grt_{}", identity::nonce());
        let target_json = serde_json::to_string(&grant.target)?;

        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let pin = registry.get(&grant.op)?.manifest_digest();
        self.verify_pin(&mut tx, &grant.op, pin, pin).await?;
        let agent_ok: Option<i64> =
            sqlx::query_scalar("SELECT connected FROM agents WHERE did=?1 AND deactivated=0")
                .bind(&grant.agent_did)
                .fetch_optional(&mut *tx)
                .await?;
        ensure!(agent_ok == Some(1), "agent is not connected or active");

        sqlx::query(
            "INSERT INTO grants (id, wallet_scid, agent_did, pinned_kid, credential_handle, op, target_json,
             limit_calls, used_calls, budget_max, budget_spent, step_up, approval_ttl, expires_at,
             revoked, version, created_at, updated_at, manifest_sha256)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,0,?9,0,?10,?11,?12,0,1,?13,?13,?14)",
        )
        .bind(&id)
        .bind(&self.wallet_scid)
        .bind(&grant.agent_did)
        .bind(&grant.pinned_kid)
        .bind(&grant.credential_handle)
        .bind(&grant.op)
        .bind(&target_json)
        .bind(grant.limit_calls)
        .bind(grant.budget_max)
        .bind(i64::from(grant.step_up))
        .bind(grant.approval_ttl)
        .bind(grant.expires_at)
        .bind(now)
        .bind(pin)
        .execute(&mut *tx)
        .await?;

        let row = sqlx::query("SELECT * FROM grants WHERE id=?1")
            .bind(&id)
            .fetch_one(&mut *tx)
            .await?;
        tx.commit().await?;
        Self::row_to_grant(&row)
    }

    async fn list_grants(&self) -> Result<Vec<GrantSummary>> {
        let rows =
            sqlx::query("SELECT * FROM grants WHERE wallet_scid=?1 ORDER BY created_at DESC")
                .bind(&self.wallet_scid)
                .fetch_all(&self.pool)
                .await?;
        rows.iter().map(Self::row_to_grant).collect()
    }

    async fn revoke_grant(&self, grant_id: &str) -> Result<()> {
        let now = identity::now();
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let res = sqlx::query(
            "UPDATE grants SET revoked=1, version=version+1, updated_at=?1
             WHERE id=?2 AND wallet_scid=?3 AND revoked=0",
        )
        .bind(now)
        .bind(grant_id)
        .bind(&self.wallet_scid)
        .execute(&mut *tx)
        .await?;
        ensure!(res.rows_affected() == 1, "unknown or already revoked grant");
        sqlx::query(
            "UPDATE tasks SET state=?1, error='grant_revoked', updated_at=?2
             WHERE grant_id=?3 AND state=?4",
        )
        .bind(STATE_REJECTED)
        .bind(now)
        .bind(grant_id)
        .bind(STATE_AUTH_REQUIRED)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(())
    }

    async fn revoke_grants_for_credential(&self, credential_handle: &str) -> Result<u64> {
        let now = identity::now();
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let res = sqlx::query(
            "UPDATE grants SET revoked=1, version=version+1, updated_at=?1
             WHERE credential_handle=?2 AND wallet_scid=?3 AND revoked=0",
        )
        .bind(now)
        .bind(credential_handle)
        .bind(&self.wallet_scid)
        .execute(&mut *tx)
        .await?;
        sqlx::query(
            "UPDATE tasks SET state=?1, error='credential_disconnected', updated_at=?2
             WHERE credential_handle=?3 AND state=?4",
        )
        .bind(STATE_REJECTED)
        .bind(now)
        .bind(credential_handle)
        .bind(STATE_AUTH_REQUIRED)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(res.rows_affected())
    }

    async fn create_or_get_task(
        &self,
        input: &CreateTaskInput,
        registry: &CapabilityRegistry,
        evaluator: &PolicyEvaluation<'_>,
    ) -> Result<IdempotentTaskResult> {
        ensure!(
            identity::valid_request_id(&input.request_id),
            "invalid request_id"
        );
        let now = identity::now();
        let mut read = self.pool.begin().await?;
        if let Some(existing) = Self::existing_task(&mut read, input).await? {
            return Ok(IdempotentTaskResult::Existing(existing));
        }
        let agent = Self::connected_agent(&mut read, &input.iss).await?;
        ensure!(
            agent.projection.auth_keys.contains_key(&input.caller_kid),
            "caller key is no longer active"
        );
        let op = input
            .op
            .as_deref()
            .ok_or_else(|| anyhow!("task requires operation"))?;
        let args = input
            .payload
            .get("args")
            .ok_or_else(|| anyhow!("task requires args"))?;
        let adapter = registry.get(op)?;
        let candidates = match input.action.as_str() {
            "invoke" => {
                adapter.validate_args(args)?;
                Some(
                    self.candidate_grants(&mut read, input, adapter.as_ref(), args, now)
                        .await?,
                )
            }
            "request_grant" => {
                registry.validate_grant_target(op, args)?;
                None
            }
            _ => bail!("unsupported task action"),
        };
        if let Some(candidates) = &candidates
            && candidates.eligible.is_empty()
            && (input.grant_id.is_some() || input.jit_grant.is_none())
        {
            // The read snapshot already established that this request cannot execute
            // or enter the approval queue.
            let denied = PolicyDenied(candidates.denial.clone());
            if let Some(grant) = &candidates.explicit {
                return Err(anyhow::Error::new(denied).context(DeniedGrant {
                    grant: grant.clone(),
                    reason: candidates.denial.clone(),
                }));
            }
            return Err(denied.into());
        }
        let state = policy_state(&mut read, &self.wallet_scid).await?;
        read.commit().await?;

        let facts = PolicyFacts {
            agent: &agent,
            caller_kid: Some(&input.caller_kid),
            request_id: &input.request_id,
            digest: &input.canonical_request_digest,
            phase: &input.action,
            args,
            adapter: adapter.as_ref(),
            owner_approved: false,
            now,
        };
        let mut matched = None;
        let mut overlay_denial = None;
        if let Some(candidates) = &candidates {
            for (grant, grant_decision) in &candidates.eligible {
                match facts
                    .existing(evaluator, &state, &self.wallet_scid, grant, grant_decision)
                    .await
                {
                    Ok(pdp) => {
                        matched = Some((grant, grant_decision, pdp));
                        break;
                    }
                    Err(error) => overlay_denial = Some(error),
                }
            }
        }
        if matched.is_none()
            && let Some(error) = overlay_denial
        {
            if let Some(existing) =
                Self::existing_task(&mut *self.pool.acquire().await?, input).await?
            {
                return Ok(IdempotentTaskResult::Existing(existing));
            }
            return Err(error);
        }
        let jit_policy = if matched.is_none()
            && (input.action == "request_grant" || input.grant_id.is_none())
            && input.jit_grant.is_some()
        {
            let pdp = facts
                .evaluate(
                    evaluator,
                    &state,
                    &self.wallet_scid,
                    Value::Null,
                    None,
                    None,
                )
                .await;
            // Grant limits and call budgets are enforced when the owner chooses a grant.
            if pdp.verdict == PdpVerdict::Deny {
                if let Some(existing) =
                    Self::existing_task(&mut *self.pool.acquire().await?, input).await?
                {
                    return Ok(IdempotentTaskResult::Existing(existing));
                }
                return Err(PolicyDenied(pdp.reason_code).into());
            }
            Some(pdp.obligations)
        } else {
            None
        };

        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let now = identity::now();
        if let Some(existing) = Self::existing_task(&mut tx, input).await? {
            return Ok(IdempotentTaskResult::Existing(existing));
        }
        let agent = Self::verify_write_snapshot(&mut tx, state.revision, &agent).await?;
        if let Some(previous) = &candidates {
            let current = self
                .candidate_grants(&mut tx, input, adapter.as_ref(), args, now)
                .await?;
            if current.versions() != previous.versions() || current.denial != previous.denial {
                return Err(AuthorizationChanged.into());
            }
        }

        let payload_json = serde_json::to_string(&input.payload)?;
        let jit_json = input
            .jit_grant
            .as_ref()
            .map(serde_json::to_string)
            .transpose()?;

        let task_id = format!("tsk_{}", identity::nonce());
        let context_id = format!("ctx_{}", identity::nonce());

        if input.action == "request_grant" {
            let jit = input
                .jit_grant
                .as_ref()
                .ok_or_else(|| anyhow!("request_grant requires jit_grant"))?;
            ensure!(
                jit.requested_limit > 0 && (1..=31_536_000).contains(&jit.requested_ttl_secs),
                "invalid requested grant bounds"
            );
            if agent.cooldown_until > now {
                return Err(RateLimited("agent in denial cooldown").into());
            }
            let pending_count: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM tasks WHERE iss=?1 AND state=?2 AND expires_at>?3",
            )
            .bind(&input.iss)
            .bind(STATE_AUTH_REQUIRED)
            .bind(now)
            .fetch_one(&mut *tx)
            .await?;
            if pending_count >= DEFAULT_MAX_PENDING_TASKS_PER_AGENT {
                return Err(RateLimited("too many pending approval tasks").into());
            }
            let expires_at = jit_policy
                .as_ref()
                .map_or(now + DEFAULT_JIT_TTL_SECS, |pdp| {
                    pdp.pending_expiry(now, now + DEFAULT_JIT_TTL_SECS)
                });
            sqlx::query(
                "INSERT INTO tasks (id, context_id, iss, request_id, canonical_request_digest, wallet_scid,
                 state, action, op, payload_json, jit_grant_json, grant_id, credential_handle,
                 budget_reserved, expires_at, created_at, updated_at)
                 VALUES (?1,?2,?3,?4,?5,?6,?7,'request_grant',?8,?9,?10,NULL,NULL,0,?11,?12,?12)",
            )
            .bind(&task_id)
            .bind(&context_id)
            .bind(&input.iss)
            .bind(&input.request_id)
            .bind(&input.canonical_request_digest)
            .bind(&self.wallet_scid)
            .bind(STATE_AUTH_REQUIRED)
            .bind(op)
            .bind(&payload_json)
            .bind(&jit_json)
            .bind(expires_at)
            .bind(now)
            .execute(&mut *tx)
            .await?;
            Self::store_task_policy_facts(&mut tx, &task_id, &input.caller_kid, None).await?;
            let row = sqlx::query("SELECT * FROM tasks WHERE id=?1")
                .bind(&task_id)
                .fetch_one(&mut *tx)
                .await?;
            tx.commit().await?;
            return Ok(IdempotentTaskResult::PendingAuth(Self::row_to_task(&row)?));
        }

        if let Some((grant, decision, pdp)) = matched {
            if grant.step_up || decision.dynamic_step_up || pdp.verdict == PdpVerdict::StepUp {
                let pending_count: i64 = sqlx::query_scalar(
                    "SELECT COUNT(*) FROM tasks WHERE iss=?1 AND state=?2 AND expires_at>?3",
                )
                .bind(&input.iss)
                .bind(STATE_AUTH_REQUIRED)
                .bind(now)
                .fetch_one(&mut *tx)
                .await?;
                if pending_count >= DEFAULT_MAX_PENDING_TASKS_PER_AGENT {
                    return Err(RateLimited("too many pending approval tasks").into());
                }
                let expires_at = pdp
                    .obligations
                    .pending_expiry(now, (now + grant.approval_ttl).min(grant.expires_at));
                sqlx::query(
                    "INSERT INTO tasks (id, context_id, iss, request_id, canonical_request_digest, wallet_scid,
                     state, action, op, payload_json, jit_grant_json, grant_id, credential_handle,
                     budget_reserved, expires_at, created_at, updated_at)
                     VALUES (?1,?2,?3,?4,?5,?6,?7,'invoke',?8,?9,?10,?11,?12,0,?13,?14,?14)",
                )
                .bind(&task_id)
                .bind(&context_id)
                .bind(&input.iss)
                .bind(&input.request_id)
                .bind(&input.canonical_request_digest)
                .bind(&self.wallet_scid)
                .bind(STATE_AUTH_REQUIRED)
                .bind(op)
                .bind(&payload_json)
                .bind(&jit_json)
                .bind(&grant.id)
                .bind(&grant.credential_handle)
                .bind(expires_at)
                .bind(now)
                .execute(&mut *tx)
                .await?;
                Self::store_task_policy_facts(&mut tx, &task_id, &input.caller_kid, None).await?;
                let row = sqlx::query("SELECT * FROM tasks WHERE id=?1")
                    .bind(&task_id)
                    .fetch_one(&mut *tx)
                    .await?;
                tx.commit().await?;
                return Ok(IdempotentTaskResult::PendingAuth(Self::row_to_task(&row)?));
            }

            // Reserve quota + cumulative budget atomically BEFORE dispatch.
            let reserve = sqlx::query(
                "UPDATE grants
                 SET used_calls = used_calls + 1, budget_spent = budget_spent + ?1, version = version + 1, updated_at = ?2
                 WHERE id = ?3 AND revoked = 0 AND expires_at > ?2 AND used_calls < limit_calls
                   AND ?1 <= COALESCE(budget_max, 9223372036854775807) - budget_spent",
            )
            .bind(decision.budget_amount)
            .bind(now)
            .bind(&grant.id)
            .execute(&mut *tx)
            .await?;
            ensure!(
                reserve.rows_affected() == 1,
                "failed atomic grant reservation"
            );

            sqlx::query(
                "INSERT INTO tasks (id, context_id, iss, request_id, canonical_request_digest, wallet_scid,
                 state, action, op, payload_json, jit_grant_json, grant_id, credential_handle,
                 budget_reserved, expires_at, created_at, updated_at)
                 VALUES (?1,?2,?3,?4,?5,?6,?7,'invoke',?8,?9,NULL,?10,?11,?12,?13,?14,?14)",
            )
            .bind(&task_id)
            .bind(&context_id)
            .bind(&input.iss)
            .bind(&input.request_id)
            .bind(&input.canonical_request_digest)
            .bind(&self.wallet_scid)
            .bind(STATE_WORKING)
            .bind(op)
            .bind(&payload_json)
            .bind(&grant.id)
            .bind(&grant.credential_handle)
            .bind(decision.budget_amount)
            .bind(grant.expires_at)
            .bind(now)
            .execute(&mut *tx)
            .await?;

            Self::store_task_policy_facts(
                &mut tx,
                &task_id,
                &input.caller_kid,
                pdp.obligations.max_ttl_secs,
            )
            .await?;
            let row = sqlx::query("SELECT * FROM tasks WHERE id=?1")
                .bind(&task_id)
                .fetch_one(&mut *tx)
                .await?;
            let mut task = Self::row_to_task(&row)?;
            task.decided_grant = Self::decision_snapshot(&mut tx, &task).await?;
            tx.commit().await?;
            return Ok(IdempotentTaskResult::ExecuteNow(task));
        }

        // 4. No standing grant matched — allow single-round-trip JIT if explicit `grant_id` was NOT
        //    pinned to an incompatible/revoked grant and `jit_grant` was supplied.
        let jit = input
            .jit_grant
            .as_ref()
            .filter(|_| input.grant_id.is_none())
            .context("invoke requires a matching grant or JIT bounds")?;
        ensure!(
            jit.requested_limit > 0 && (1..=31_536_000).contains(&jit.requested_ttl_secs),
            "invalid requested JIT bounds"
        );
        if agent.cooldown_until > now {
            return Err(RateLimited("agent in denial cooldown").into());
        }
        let pending_count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM tasks WHERE iss=?1 AND state=?2 AND expires_at>?3",
        )
        .bind(&input.iss)
        .bind(STATE_AUTH_REQUIRED)
        .bind(now)
        .fetch_one(&mut *tx)
        .await?;
        if pending_count >= DEFAULT_MAX_PENDING_TASKS_PER_AGENT {
            return Err(RateLimited("too many pending approval tasks").into());
        }
        let expires_at = jit_policy
            .as_ref()
            .map_or(now + DEFAULT_JIT_TTL_SECS, |pdp| {
                pdp.pending_expiry(now, now + DEFAULT_JIT_TTL_SECS)
            });
        sqlx::query(
            "INSERT INTO tasks (id, context_id, iss, request_id, canonical_request_digest, wallet_scid,
             state, action, op, payload_json, jit_grant_json, grant_id, credential_handle,
             budget_reserved, expires_at, created_at, updated_at)
             VALUES (?1,?2,?3,?4,?5,?6,?7,'invoke',?8,?9,?10,NULL,NULL,0,?11,?12,?12)",
        )
        .bind(&task_id)
        .bind(&context_id)
        .bind(&input.iss)
        .bind(&input.request_id)
        .bind(&input.canonical_request_digest)
        .bind(&self.wallet_scid)
        .bind(STATE_AUTH_REQUIRED)
        .bind(op)
        .bind(&payload_json)
        .bind(&jit_json)
        .bind(expires_at)
        .bind(now)
        .execute(&mut *tx)
        .await?;

        Self::store_task_policy_facts(&mut tx, &task_id, &input.caller_kid, None).await?;
        let row = sqlx::query("SELECT * FROM tasks WHERE id=?1")
            .bind(&task_id)
            .fetch_one(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(IdempotentTaskResult::PendingAuth(Self::row_to_task(&row)?))
    }

    async fn get_task(&self, task_id: &str) -> Result<Option<TaskRecord>> {
        let row = sqlx::query("SELECT * FROM tasks WHERE id=?1 AND wallet_scid=?2")
            .bind(task_id)
            .bind(&self.wallet_scid)
            .fetch_optional(&self.pool)
            .await?;
        row.as_ref().map(Self::row_to_task).transpose()
    }

    async fn list_tasks(&self, filter: TaskFilter) -> Result<Vec<TaskRecord>> {
        let mut query =
            sqlx::QueryBuilder::<sqlx::Sqlite>::new("SELECT * FROM tasks WHERE wallet_scid=");
        query.push_bind(&self.wallet_scid);
        if let Some(st) = &filter.state {
            query.push(" AND state=").push_bind(st);
        }
        if let Some(iss) = &filter.iss {
            query.push(" AND iss=").push_bind(iss);
        }
        query.push(" ORDER BY created_at DESC");
        let rows = query.build().fetch_all(&self.pool).await?;
        rows.iter().map(Self::row_to_task).collect()
    }

    async fn approve_task(
        &self,
        task_id: &str,
        approval: &TaskApproval,
        registry: &CapabilityRegistry,
        evaluator: &PolicyEvaluation<'_>,
    ) -> Result<TaskRecord> {
        let now = identity::now();
        let mut read = self.pool.begin().await?;
        let row = sqlx::query("SELECT * FROM tasks WHERE id=?1 AND wallet_scid=?2")
            .bind(task_id)
            .bind(&self.wallet_scid)
            .fetch_optional(&mut *read)
            .await?
            .context("unknown task")?;
        let before = Self::row_to_task(&row)?;
        ensure!(
            before.state == STATE_AUTH_REQUIRED,
            "task is not awaiting approval"
        );
        if before.grant_id.is_some() && approval != &TaskApproval::default() {
            return Err(StandingGrantOverrides.into());
        }
        let op = before.op.as_deref().context("task missing operation")?;
        let adapter = registry.get(op)?;
        let args = before.payload.get("args").context("task missing args")?;
        let agent = Self::connected_agent(&mut read, &before.iss).await?;
        ensure!(
            before
                .caller_kid
                .as_ref()
                .is_none_or(|kid| agent.projection.auth_keys.contains_key(kid)),
            "caller key is no longer active"
        );
        let state = policy_state(&mut read, &self.wallet_scid).await?;
        let existing_grant = if before.expires_at > now
            && let Some(gid) = &before.grant_id
        {
            let row = sqlx::query("SELECT * FROM grants WHERE id=?1 AND wallet_scid=?2")
                .bind(gid)
                .bind(&self.wallet_scid)
                .fetch_one(&mut *read)
                .await?;
            let grant = Self::row_to_grant(&row)?;
            ensure!(
                grant.op == op && !grant.revoked && grant.expires_at > now,
                "grant inactive"
            );
            self.verify_pin(
                &mut read,
                op,
                adapter.manifest_digest(),
                grant.manifest_sha256.as_deref(),
            )
            .await?;
            Some(grant)
        } else {
            None
        };
        read.commit().await?;

        let prepared = if before.expires_at <= now {
            None
        } else {
            let facts = PolicyFacts {
                agent: &agent,
                caller_kid: before.caller_kid.as_deref(),
                request_id: &before.request_id,
                digest: &before.canonical_request_digest,
                phase: &before.action,
                args,
                adapter: adapter.as_ref(),
                owner_approved: true,
                now,
            };
            if let Some(grant) = &existing_grant {
                let grant_decision = adapter.evaluate_grant(&grant.target, args)?;
                let pdp = facts
                    .existing(evaluator, &state, &self.wallet_scid, grant, &grant_decision)
                    .await?;
                Some((Some(grant.version), None, pdp))
            } else {
                let grant =
                    Self::approval_grant(&before, approval, registry, adapter.as_ref(), now)?;
                let grant_decision = (before.action == "invoke")
                    .then(|| adapter.evaluate_grant(&grant.target, args).ok())
                    .flatten();
                let grant_input = json!({"grant_id":null, "grant_version":null, "used_calls":0,
                    "remaining_calls":grant.limit_calls,"limit_calls":grant.limit_calls,
                    "budget_spent":0,"budget_remaining":grant.budget_max,"budget_max":grant.budget_max,
                    "expires_at":grant.expires_at,"step_up":grant.step_up});
                let pdp = facts
                    .evaluate(
                        evaluator,
                        &state,
                        &self.wallet_scid,
                        grant_input,
                        Some(&grant.target),
                        grant_decision.as_ref(),
                    )
                    .await;
                pdp_store::enforce(
                    &pdp,
                    0,
                    grant_decision.map_or(0, |decision| decision.budget_amount),
                )?;
                Some((None, Some(grant), pdp))
            }
        };

        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let row = sqlx::query("SELECT * FROM tasks WHERE id=?1 AND wallet_scid=?2")
            .bind(task_id)
            .bind(&self.wallet_scid)
            .fetch_optional(&mut *tx)
            .await?
            .ok_or_else(|| anyhow!("unknown task"))?;
        let task = Self::row_to_task(&row)?;
        ensure!(
            task.state == STATE_AUTH_REQUIRED,
            "task is not awaiting approval"
        );
        let mut current_grant = None;
        let mut approval_deadline = task.expires_at;
        if task.expires_at > identity::now()
            && let Some((expected_grant_version, _, pdp)) = &prepared
        {
            Self::verify_write_snapshot(&mut tx, state.revision, &agent).await?;
            if let Some(gid) = &task.grant_id {
                let row = sqlx::query("SELECT * FROM grants WHERE id=?1 AND wallet_scid=?2")
                    .bind(gid)
                    .bind(&self.wallet_scid)
                    .fetch_one(&mut *tx)
                    .await?;
                let grant = Self::row_to_grant(&row)?;
                if *expected_grant_version != Some(grant.version) {
                    return Err(AuthorizationChanged.into());
                }
                current_grant = Some(grant);
            }
            approval_deadline = pdp
                .obligations
                .pending_expiry(task.created_at, task.expires_at);
        }
        let now = identity::now();
        if approval_deadline <= now {
            sqlx::query(
                "UPDATE tasks SET state=?1, error='approval_expired', expires_at=?2, updated_at=?3 WHERE id=?4",
            )
            .bind(STATE_CANCELED)
            .bind(approval_deadline)
            .bind(now)
            .bind(task_id)
            .execute(&mut *tx)
            .await?;
            tx.commit().await?;
            bail!("task approval expired");
        }

        let (_, new_grant, pdp) = prepared.context("task approval expired")?;
        sqlx::query("UPDATE tasks SET effective_ttl_secs=?1 WHERE id=?2")
            .bind(
                pdp.obligations
                    .max_ttl_secs
                    .map(|n| n.min(i64::MAX as u64) as i64),
            )
            .bind(task_id)
            .execute(&mut *tx)
            .await?;

        let op = task
            .op
            .as_deref()
            .ok_or_else(|| anyhow!("task missing operation"))?;
        let adapter = registry.get(op)?;

        if let Some(grant) = current_grant {
            ensure!(!grant.revoked && grant.expires_at > now, "grant inactive");
            let args = task
                .payload
                .get("args")
                .ok_or_else(|| anyhow!("task missing args"))?;
            self.verify_pin(
                &mut tx,
                op,
                adapter.manifest_digest(),
                grant.manifest_sha256.as_deref(),
            )
            .await?;
            let decision = adapter.evaluate_grant(&grant.target, args)?;
            let reserve = sqlx::query(
                "UPDATE grants
                 SET used_calls = used_calls + 1, budget_spent = budget_spent + ?1, version = version + 1, updated_at = ?2
                 WHERE id = ?3 AND revoked = 0 AND expires_at > ?2 AND used_calls < limit_calls
                   AND ?1 <= COALESCE(budget_max, 9223372036854775807) - budget_spent",
            )
            .bind(decision.budget_amount)
            .bind(now)
            .bind(&grant.id)
            .execute(&mut *tx)
            .await?;
            ensure!(
                reserve.rows_affected() == 1,
                "grant quota or budget exhausted"
            );

            sqlx::query("UPDATE tasks SET state=?1, budget_reserved=?2, updated_at=?3 WHERE id=?4")
                .bind(STATE_WORKING)
                .bind(decision.budget_amount)
                .bind(now)
                .bind(task_id)
                .execute(&mut *tx)
                .await?;
        } else {
            let new_grant = new_grant.context("missing approved grant")?;
            let requested_args = task.payload.get("args").context("task missing args")?;
            let NewGrant {
                credential_handle: cred_handle,
                limit_calls,
                budget_max,
                step_up,
                approval_ttl,
                expires_at,
                target,
                ..
            } = &new_grant;
            let (limit_calls, budget_max, step_up, approval_ttl, expires_at) = (
                *limit_calls,
                *budget_max,
                *step_up,
                *approval_ttl,
                *expires_at,
            );
            let pin = adapter.manifest_digest();
            self.verify_pin(&mut tx, op, pin, pin).await?;

            let gid = format!("grt_{}", identity::nonce());
            let target_json = serde_json::to_string(target)?;
            sqlx::query(
                "INSERT INTO grants (id, wallet_scid, agent_did, pinned_kid, credential_handle, op, target_json,
                 limit_calls, used_calls, budget_max, budget_spent, step_up, approval_ttl, expires_at,
                 revoked, version, created_at, updated_at, manifest_sha256)
                 VALUES (?1,?2,?3,NULL,?4,?5,?6,?7,0,?8,0,?9,?10,?11,0,1,?12,?12,?13)",
            )
            .bind(&gid)
            .bind(&self.wallet_scid)
            .bind(&task.iss)
            .bind(cred_handle)
            .bind(op)
            .bind(&target_json)
            .bind(limit_calls)
            .bind(budget_max)
            .bind(i64::from(step_up))
            .bind(approval_ttl)
            .bind(expires_at)
            .bind(now)
            .bind(pin)
            .execute(&mut *tx)
            .await?;

            let effective = EffectiveGrant {
                grant_id: gid.clone(),
                wallet_scid: self.wallet_scid.clone(),
                agent_did: task.iss.clone(),
                op: op.to_owned(),
                target: target.clone(),
                limit_calls,
                budget_max,
                expires_at,
                expires_utc: format_utc(expires_at),
                step_up,
                approval_ttl,
            };

            if task.action == "request_grant" {
                let art = json!({ "grant": effective });
                sqlx::query(
                    "UPDATE tasks SET state=?1, grant_id=?2, credential_handle=?3, artifact_json=?4, updated_at=?5
                     WHERE id=?6",
                )
                .bind(STATE_COMPLETED)
                .bind(&gid)
                .bind(cred_handle)
                .bind(serde_json::to_string(&art)?)
                .bind(now)
                .bind(task_id)
                .execute(&mut *tx)
                .await?;
            } else {
                // Single-round-trip JIT invoke: verify narrowed grant still covers `args`!
                let decision = match adapter.evaluate_grant(target, requested_args) {
                    Ok(d) if budget_max.is_none_or(|b| d.budget_amount <= b) => d,
                    _ => {
                        sqlx::query(
                            "UPDATE tasks SET state=?1, grant_id=?2, credential_handle=?3, error='narrowed_out_of_grant', updated_at=?4
                             WHERE id=?5",
                        )
                        .bind(STATE_REJECTED)
                        .bind(&gid)
                        .bind(cred_handle)
                        .bind(now)
                        .bind(task_id)
                        .execute(&mut *tx)
                        .await?;
                        let r = sqlx::query("SELECT * FROM tasks WHERE id=?1")
                            .bind(task_id)
                            .fetch_one(&mut *tx)
                            .await?;
                        let mut result = Self::row_to_task(&r)?;
                        result.decided_grant = Self::decision_snapshot(&mut tx, &result).await?;
                        tx.commit().await?;
                        return Ok(result);
                    }
                };
                sqlx::query(
                    "UPDATE grants SET used_calls=1, budget_spent=?1, version=version+1, updated_at=?2 WHERE id=?3",
                )
                .bind(decision.budget_amount)
                .bind(now)
                .bind(&gid)
                .execute(&mut *tx)
                .await?;
                sqlx::query(
                    "UPDATE tasks SET state=?1, grant_id=?2, credential_handle=?3, budget_reserved=?4, updated_at=?5
                     WHERE id=?6",
                )
                .bind(STATE_WORKING)
                .bind(&gid)
                .bind(cred_handle)
                .bind(decision.budget_amount)
                .bind(now)
                .bind(task_id)
                .execute(&mut *tx)
                .await?;
            }
        }
        let updated = sqlx::query("SELECT * FROM tasks WHERE id=?1")
            .bind(task_id)
            .fetch_one(&mut *tx)
            .await?;
        let mut task = Self::row_to_task(&updated)?;
        task.decided_grant = Self::decision_snapshot(&mut tx, &task).await?;
        tx.commit().await?;
        Ok(task)
    }

    async fn transition_task(
        &self,
        transition: TaskTransition,
        _registry: &CapabilityRegistry,
    ) -> Result<TaskRecord> {
        let now = identity::now();
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;

        match transition {
            TaskTransition::Deny { task_id } => {
                let row = sqlx::query("SELECT * FROM tasks WHERE id=?1 AND wallet_scid=?2")
                    .bind(&task_id)
                    .bind(&self.wallet_scid)
                    .fetch_optional(&mut *tx)
                    .await?
                    .ok_or_else(|| anyhow!("unknown task"))?;
                let task = Self::row_to_task(&row)?;
                ensure!(task.state == STATE_AUTH_REQUIRED, "task is not pending");
                sqlx::query(
                    "UPDATE tasks SET state=?1, error='owner_denied', updated_at=?2 WHERE id=?3",
                )
                .bind(STATE_REJECTED)
                .bind(now)
                .bind(&task_id)
                .execute(&mut *tx)
                .await?;
                if task.grant_id.is_none() {
                    sqlx::query(
                        "UPDATE agents SET denial_count = denial_count + 1, cooldown_until = ?1, updated_at = ?2 WHERE did = ?3",
                    )
                    .bind(now + DEFAULT_DENIAL_COOLDOWN_SECS)
                    .bind(now)
                    .bind(&task.iss)
                    .execute(&mut *tx)
                    .await?;
                }
                let updated = sqlx::query("SELECT * FROM tasks WHERE id=?1")
                    .bind(&task_id)
                    .fetch_one(&mut *tx)
                    .await?;
                tx.commit().await?;
                Self::row_to_task(&updated)
            }
            TaskTransition::Cancel { task_id, iss } => {
                let row = sqlx::query("SELECT * FROM tasks WHERE id=?1 AND wallet_scid=?2")
                    .bind(&task_id)
                    .bind(&self.wallet_scid)
                    .fetch_optional(&mut *tx)
                    .await?
                    .ok_or_else(|| anyhow!("unknown task"))?;
                let task = Self::row_to_task(&row)?;
                ensure!(task.iss == iss, "caller does not own task");
                ensure!(
                    task.state == STATE_AUTH_REQUIRED,
                    "only pending AUTH_REQUIRED tasks can be canceled"
                );
                sqlx::query(
                    "UPDATE tasks SET state=?1, error='caller_canceled', updated_at=?2 WHERE id=?3",
                )
                .bind(STATE_CANCELED)
                .bind(now)
                .bind(&task_id)
                .execute(&mut *tx)
                .await?;
                let updated = sqlx::query("SELECT * FROM tasks WHERE id=?1")
                    .bind(&task_id)
                    .fetch_one(&mut *tx)
                    .await?;
                tx.commit().await?;
                Self::row_to_task(&updated)
            }
            TaskTransition::Complete {
                task_id,
                artifact,
                artifact_expires_at,
            } => {
                let row = sqlx::query("SELECT * FROM tasks WHERE id=?1 AND wallet_scid=?2")
                    .bind(&task_id)
                    .bind(&self.wallet_scid)
                    .fetch_optional(&mut *tx)
                    .await?
                    .ok_or_else(|| anyhow!("unknown task"))?;
                let task = Self::row_to_task(&row)?;
                ensure!(task.state == STATE_WORKING, "task is not working");
                sqlx::query(
                    "UPDATE tasks SET state=?1, artifact_json=?2, artifact_expires_at=?3, updated_at=?4 WHERE id=?5",
                )
                .bind(STATE_COMPLETED)
                .bind(serde_json::to_string(&artifact)?)
                .bind(artifact_expires_at)
                .bind(now)
                .bind(&task_id)
                .execute(&mut *tx)
                .await?;
                let updated = sqlx::query("SELECT * FROM tasks WHERE id=?1")
                    .bind(&task_id)
                    .fetch_one(&mut *tx)
                    .await?;
                tx.commit().await?;
                Self::row_to_task(&updated)
            }
            TaskTransition::Fail {
                task_id,
                error,
                release_quota,
            } => {
                let row = sqlx::query("SELECT * FROM tasks WHERE id=?1 AND wallet_scid=?2")
                    .bind(&task_id)
                    .bind(&self.wallet_scid)
                    .fetch_optional(&mut *tx)
                    .await?
                    .ok_or_else(|| anyhow!("unknown task"))?;
                let task = Self::row_to_task(&row)?;
                ensure!(task.state == STATE_WORKING, "task is not working");
                if release_quota && let Some(gid) = &task.grant_id {
                    sqlx::query(
                        "UPDATE grants
                         SET used_calls = MAX(0, used_calls - 1),
                             budget_spent = MAX(0, budget_spent - ?1),
                             version = version + 1,
                             updated_at = ?2
                         WHERE id = ?3",
                    )
                    .bind(task.budget_reserved)
                    .bind(now)
                    .bind(gid)
                    .execute(&mut *tx)
                    .await?;
                }
                sqlx::query("UPDATE tasks SET state=?1, error=?2, updated_at=?3 WHERE id=?4")
                    .bind(STATE_FAILED)
                    .bind(&error)
                    .bind(now)
                    .bind(&task_id)
                    .execute(&mut *tx)
                    .await?;
                let updated = sqlx::query("SELECT * FROM tasks WHERE id=?1")
                    .bind(&task_id)
                    .fetch_one(&mut *tx)
                    .await?;
                let mut failed = Self::row_to_task(&updated)?;
                failed.decided_grant = Self::decision_snapshot(&mut tx, &failed).await?;
                tx.commit().await?;
                Ok(failed)
            }
        }
    }

    async fn sweep_expired(&self, now: i64) -> Result<u64> {
        let (expired, nonces) = self.sweep_expired_decisions(now).await?;
        Ok(expired.len() as u64 + nonces)
    }
    async fn sweep_expired_tasks(&self, now: i64) -> Result<Vec<TaskRecord>> {
        Ok(self.sweep_expired_decisions(now).await?.0)
    }
}

impl SqlitePolicyStore {
    pub(crate) async fn sweep_expired_decisions(&self, now: i64) -> Result<(Vec<TaskRecord>, u64)> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let t = sqlx::query(
            "UPDATE tasks SET state=?1, error='approval_expired', updated_at=?2
             WHERE state=?3 AND expires_at<=?2 RETURNING *",
        )
        .bind(STATE_CANCELED)
        .bind(now)
        .bind(STATE_AUTH_REQUIRED)
        .fetch_all(&mut *tx)
        .await?;
        let n = sqlx::query("DELETE FROM nonces WHERE expires_at <= ?1")
            .bind(now)
            .execute(&mut *tx)
            .await?
            .rows_affected();
        tx.commit().await?;
        Ok((
            t.iter()
                .map(Self::row_to_task)
                .collect::<Result<Vec<_>>>()?,
            n,
        ))
    }
}

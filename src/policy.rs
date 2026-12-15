//! `PolicyStore` trait seam and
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

pub mod authoring;
pub(crate) mod pdp_store;
use crate::pdp::RequestFacts;
pub(crate) use pdp_store::AuthorizationChanged;
use pdp_store::{operation_facts, policy_state};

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

#[derive(Debug)]
pub(crate) struct AuthZenUnavailable;
impl std::fmt::Display for AuthZenUnavailable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("authzen_evaluation_failed")
    }
}
impl std::error::Error for AuthZenUnavailable {}

/// Owner-only grant provenance for a denial evaluated outside the writer transaction.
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
    #[serde(default)]
    pub attachments: Vec<crate::pdp::Binding>,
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
    pub budget_unit: String,
    pub usage_version: i64,
    pub permit_source: String,
    pub permit_digest: String,
    pub attachments: Vec<crate::pdp::Binding>,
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
    pub(crate) decision: Option<crate::pdp::LocalDecision>,
    #[serde(skip)]
    pub(crate) normalized_args: Option<Value>,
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

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct GrantRebind {
    pub grant_id: String,
    pub grant_revision: i64,
    pub attachments: Vec<crate::pdp::Binding>,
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
pub trait PolicyStore: authoring::AuthoringStore {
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
    async fn publish_policy(
        &self,
        id: &str,
        revision: Option<&str>,
        source: &str,
        enabled: bool,
    ) -> Result<StoredPolicy>;
    async fn rebind_grants(
        &self,
        changes: &[GrantRebind],
        registry: &CapabilityRegistry,
    ) -> Result<Vec<GrantSummary>>;
    async fn delete_policy(&self, id: &str) -> Result<bool>;
    async fn delete_policy_revision(&self, id: &str, revision: &str) -> Result<bool>;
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
    async fn grant_revisions(&self, id: &str) -> Result<Vec<GrantSummary>>;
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
    pub(crate) instance_lock: std::sync::Mutex<Option<std::sync::Arc<std::fs::File>>>,
    pub(crate) manifest_dir: std::path::PathBuf,
    pub pool: SqlitePool,
    wallet_did: std::sync::RwLock<String>,
    wallet_scid: String,
}

impl SqlitePolicyStore {
    // The cloned file keeps the exclusive lock alive until the transaction ends,
    // including when shutdown races a decision waiting for the SQLite writer.
    pub(crate) fn writer_lease(&self) -> Result<std::sync::Arc<std::fs::File>> {
        let lease = self
            .instance_lock
            .lock()
            .map_err(|_| anyhow!("writer lock unavailable"))?
            .clone()
            .context("writer lock released")?;
        crate::transfer::active(
            self.manifest_dir
                .parent()
                .context("missing wallet directory")?,
        )?;
        Ok(lease)
    }

    // Check custody after waiting for SQLite, and retain it until commit.
    async fn begin_write(
        &self,
    ) -> Result<(
        sqlx::Transaction<'static, sqlx::Sqlite>,
        std::sync::Arc<std::fs::File>,
    )> {
        let tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        Ok((tx, self.writer_lease()?))
    }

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
        let mut tx = pool.begin_with("BEGIN IMMEDIATE").await?;
        let version: i64 = sqlx::query_scalar("PRAGMA user_version")
            .fetch_one(&mut *tx)
            .await?;
        let tables: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'",
        )
        .fetch_one(&mut *tx)
        .await?;
        if version == 0 && tables == 0 {
            sqlx::raw_sql(include_str!("../migrations/001_wallet.sql"))
                .execute(&mut *tx)
                .await?;
        } else {
            ensure!(
                version == 20,
                "incompatible policy database (expected schema 20). Wallet data left intact"
            );
            sqlx::query("SELECT permit_source,permit_digest,usage_version,attachments,budget_unit FROM grant_revisions LIMIT 0").execute(&mut *tx).await?;
        }
        tx.commit().await?;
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
            instance_lock: Default::default(),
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
            budget_unit: row.try_get("budget_unit")?,
            usage_version: row.try_get("usage_version")?,
            permit_source: row.try_get("permit_source")?,
            permit_digest: row.try_get("permit_digest")?,
            attachments: serde_json::from_str(row.try_get("attachments")?)?,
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
            decision: row
                .try_get::<Option<&str>, _>("decision_json")?
                .map(serde_json::from_str)
                .transpose()?,
            normalized_args: row
                .try_get::<Option<&str>, _>("normalized_args")?
                .map(serde_json::from_str)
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
            "SELECT manifest_sha256 FROM grants WHERE id=? AND op=? AND revoked=0 AND version=? AND expires_at>?"
        )
        .bind(&grant.id)
        .bind(&grant.op)
        .bind(grant.version)
        .bind(identity::now())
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
        let (mut tx, _lease) = self.begin_write().await?;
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
            let state = policy_state(&mut tx, &self.wallet_scid, None).await?;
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
        pdp_store::all_policies(&mut *self.pool.acquire().await?, &self.wallet_scid).await
    }

    async fn policy_snapshot(&self) -> Result<(PolicySettings, Vec<StoredPolicy>)> {
        let mut tx = self.pool.begin().await?;
        let state = policy_state(&mut tx, &self.wallet_scid, None).await?;
        tx.commit().await?;
        Ok((state.settings, state.policies))
    }

    async fn set_policy(&self, id: &str, source: &str, enabled: bool) -> Result<StoredPolicy> {
        self.write_policy(id, None, source, enabled).await
    }
    async fn publish_policy(
        &self,
        id: &str,
        revision: Option<&str>,
        source: &str,
        enabled: bool,
    ) -> Result<StoredPolicy> {
        self.write_policy(id, revision, source, enabled).await
    }
    async fn rebind_grants(
        &self,
        changes: &[GrantRebind],
        registry: &CapabilityRegistry,
    ) -> Result<Vec<GrantSummary>> {
        self.rebind(changes, registry).await
    }

    async fn delete_policy(&self, id: &str) -> Result<bool> {
        self.remove_policy(id, None).await
    }
    async fn delete_policy_revision(&self, id: &str, revision: &str) -> Result<bool> {
        self.remove_policy(id, Some(revision)).await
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

        let (mut tx, _lease) = self.begin_write().await?;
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
        let (mut tx, _lease) = self.begin_write().await?;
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
        let (mut tx, _lease) = self.begin_write().await?;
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
        let grant = GrantSummary::synthesize(
            &self.wallet_scid,
            id,
            grant,
            registry.get(&grant.op)?.as_ref(),
        )?;
        let (mut tx, _lease) = self.begin_write().await?;
        let pin = registry.get(&grant.op)?.manifest_digest();
        self.verify_pin(&mut tx, &grant.op, pin, pin).await?;
        let agent_ok: Option<i64> =
            sqlx::query_scalar("SELECT connected FROM agents WHERE did=?1 AND deactivated=0")
                .bind(&grant.agent_did)
                .fetch_optional(&mut *tx)
                .await?;
        ensure!(agent_ok == Some(1), "agent is not connected or active");

        if !grant.attachments.is_empty() {
            let policies = pdp_store::applicable_policies(
                &mut tx,
                &self.wallet_scid,
                grant.attachments.iter().collect(),
            )
            .await?;
            pdp_store::validate_bindings(&grant.attachments, &policies)?;
        }
        grant.insert(&mut tx, now).await?;
        tx.commit().await?;
        Ok(grant)
    }

    async fn grant_revisions(&self, id: &str) -> Result<Vec<GrantSummary>> {
        let rows=sqlx::query("SELECT * FROM grants WHERE wallet_scid=?1 AND id=?2
            UNION ALL SELECT * FROM grant_revisions WHERE wallet_scid=?1 AND id=?2 ORDER BY version")
            .bind(&self.wallet_scid).bind(id).fetch_all(&self.pool).await?;
        rows.iter().map(Self::row_to_grant).collect()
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
        let (mut tx, _lease) = self.begin_write().await?;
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
        let (mut tx, _lease) = self.begin_write().await?;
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
        let start = std::time::Instant::now();
        let op = input.op.as_deref().context("task requires operation")?;
        let args = input.payload.get("args").context("task requires args")?;
        let adapter = registry.get(op)?.as_ref();
        let operation = operation_facts(adapter, &input.action, args)?;
        let grants = self
            .candidates(&mut read, &input.iss, op, input.grant_id.as_deref())
            .await?;
        let epoch = self.grant_epoch(&mut read, &input.iss, op).await?;
        let state = policy_state(&mut read, &self.wallet_scid, Some(&grants)).await?;
        read.commit().await?;

        let snapshot = state.snapshot(&self.wallet_scid, &grants, epoch);
        let facts = RequestFacts {
            agent_did: &input.iss,
            caller_kid: &input.caller_kid,
            app_origin: agent.summary.app_origin.as_deref(),
            request_id: &input.request_id,
            digest: &input.canonical_request_digest,
            adapter,
            operation: &operation,
            phase: &input.action,
            grant_id: input.grant_id.as_deref(),
            now,
            owner_approved: false,
            approved_step_ups: &Default::default(),
        };
        let standing = if input.action == "request_grant" {
            None
        } else {
            Some(evaluator.check(&facts, &snapshot).await)
        };
        let decision = match standing {
            Some(d)
                if d.reason_code != "no_matching_grant"
                    || d.selected_grant_id.is_some()
                    || input.jit_grant.is_none()
                    || input.grant_id.is_some() =>
            {
                d
            }
            _ => {
                // Review a concrete, unissued grant. A JIT invocation uses its
                // actual arguments and an unconditional first-use approval rule.
                // Nothing is stored or dispatched before owner confirmation.
                let jit = input.jit_grant.as_ref();
                let ttl = jit.map_or_else(default_jit_ttl, |j| j.requested_ttl_secs);
                let proposal = NewGrant {
                    agent_did: input.iss.clone(),
                    pinned_kid: None,
                    credential_handle: "pending".into(),
                    op: op.into(),
                    target: if input.action == "request_grant" {
                        args.clone()
                    } else {
                        adapter.invocation_target(args)?
                    },
                    limit_calls: jit.map_or_else(default_limit, |j| j.requested_limit),
                    budget_max: jit.and_then(|j| j.requested_budget_max),
                    expires_at: now.checked_add(ttl).context("invalid expiry")?,
                    step_up: true,
                    approval_ttl: DEFAULT_APPROVAL_TTL_SECS,
                    attachments: vec![],
                };
                Self::validate_new_grant(&proposal, registry)?;
                let proposed = GrantSummary::synthesize(
                    &self.wallet_scid,
                    format!("grt_{}", identity::nonce()),
                    &proposal,
                    adapter,
                )?;
                let review =
                    state.snapshot(&self.wallet_scid, std::slice::from_ref(&proposed), epoch);
                let preview = RequestFacts {
                    grant_id: Some(&proposed.id),
                    ..facts
                };
                let d = evaluator.check(&preview, &review).await;
                ensure!(
                    d.verdict != PdpVerdict::Allow,
                    "unissued grant cannot authorize execution"
                );
                d
            }
        };
        let selected = grants
            .iter()
            .find(|g| Some(&g.id) == decision.selected_grant_id.as_ref());
        if decision.verdict == PdpVerdict::Deny {
            if let Some(task) = Self::existing_task(&mut *self.pool.acquire().await?, input).await?
            {
                return Ok(IdempotentTaskResult::Existing(task));
            }
            let reason = decision.reason_code;
            let denied = PolicyDenied(reason.clone());
            if let Some(g) = selected {
                return Err(anyhow::Error::new(denied).context(DeniedGrant {
                    grant: g.clone(),
                    reason,
                }));
            }
            return Err(denied.into());
        }
        let (mut tx, _lease) = self.begin_write().await?;
        if let Some(task) = Self::existing_task(&mut tx, input).await? {
            return Ok(IdempotentTaskResult::Existing(task));
        }

        self.verify_decision(&mut tx, &agent, adapter, &decision, selected)
            .await?;
        let now = identity::now();
        ensure!(
            start.elapsed().as_secs() < 3 && now >= facts.now && now < decision.valid_until,
            AuthorizationChanged
        );
        if selected.is_none() && agent.cooldown_until > now {
            return Err(RateLimited("agent in denial cooldown").into());
        }
        let pending = decision.verdict == PdpVerdict::StepUp;
        let (task_state, deadline, amount) = if pending {
            let count: i64 = sqlx::query_scalar(
                "SELECT count(*) FROM tasks WHERE iss=? AND state=? AND expires_at>?",
            )
            .bind(&input.iss)
            .bind(STATE_AUTH_REQUIRED)
            .bind(now)
            .fetch_one(&mut *tx)
            .await?;
            if count >= DEFAULT_MAX_PENDING_TASKS_PER_AGENT {
                return Err(RateLimited("too many pending approval tasks").into());
            }
            (
                STATE_AUTH_REQUIRED,
                selected
                    .map_or(now + DEFAULT_JIT_TTL_SECS, |g| {
                        (now + g.approval_ttl).min(g.expires_at)
                    })
                    .min(adapter.request_deadline(args).unwrap_or(i64::MAX)),
                0,
            )
        } else {
            let grant = selected.context("allow without a grant")?;
            pdp_store::reserve(&mut tx, grant, operation.budget_amount, now).await?;
            (STATE_WORKING, grant.expires_at, operation.budget_amount)
        };
        let id = format!("tsk_{}", identity::nonce());
        let row=sqlx::query("INSERT INTO tasks (id,context_id,iss,request_id,canonical_request_digest,wallet_scid,state,action,op,payload_json,jit_grant_json,grant_id,credential_handle,budget_reserved,expires_at,created_at,updated_at,caller_kid,decision_json,normalized_args)
            VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?16,?17,?18,?19) RETURNING *")
            .bind(&id).bind(format!("ctx_{}",identity::nonce()))
            .bind(&input.iss).bind(&input.request_id).bind(&input.canonical_request_digest).bind(&self.wallet_scid)
            .bind(task_state).bind(&input.action).bind(op).bind(serde_json::to_string(&input.payload)?)
            .bind(input.jit_grant.as_ref().map(serde_json::to_string).transpose()?)
            .bind(selected.map(|g|&g.id)).bind(selected.map(|g|&g.credential_handle)).bind(amount).bind(deadline)
            .bind(now).bind(&input.caller_kid).bind(serde_json::to_string(&decision)?)
            .bind(serde_json::to_string(&operation.normalized_arguments)?).fetch_one(&mut *tx).await?;
        let mut task = Self::row_to_task(&row)?;
        task.decided_grant = Self::decision_snapshot(&mut tx, &task).await?;
        tx.commit().await?;
        Ok(if pending {
            IdempotentTaskResult::PendingAuth(task)
        } else {
            IdempotentTaskResult::ExecuteNow(task)
        })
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
        let start = std::time::Instant::now();
        let previous = before
            .decision
            .as_ref()
            .context("missing pending decision")?;
        ensure!(
            previous.request_digest == before.canonical_request_digest
                && previous.verdict == PdpVerdict::StepUp
                && previous.selected_grant_id.is_some()
                && before
                    .grant_id
                    .as_ref()
                    .is_none_or(|id| previous.selected_grant_id.as_ref() == Some(id)),
            "pending decision mismatch"
        );
        let epoch = self.grant_epoch(&mut read, &before.iss, op).await?;
        let creating = before.grant_id.is_none();
        let grants = if creating {
            let new = Self::approval_grant(&before, approval, registry, adapter.as_ref(), now)?;
            vec![GrantSummary::synthesize(
                &self.wallet_scid,
                previous
                    .selected_grant_id
                    .clone()
                    .context("missing proposed grant")?,
                &new,
                adapter.as_ref(),
            )?]
        } else {
            self.candidates(&mut read, &before.iss, op, before.grant_id.as_deref())
                .await?
        };
        let state = policy_state(&mut read, &self.wallet_scid, Some(&grants)).await?;
        read.commit().await?;
        let grant = grants.first().context("missing grant")?;
        let operation = operation_facts(adapter.as_ref(), &before.action, args)?;
        ensure!(
            before.normalized_args.as_ref() == Some(&operation.normalized_arguments),
            "pending arguments changed"
        );
        // Grant-only approval reviews the owner's final scope, including
        // any narrowing. Invocation facts always retain the signed arguments.
        let operation = if before.action == "request_grant" {
            operation_facts(adapter.as_ref(), &before.action, &grant.target)?
        } else {
            operation
        };
        let snapshot = state.snapshot(&self.wallet_scid, &grants, epoch);
        let facts = RequestFacts {
            agent_did: &before.iss,
            caller_kid: before.caller_kid.as_deref().context("missing caller key")?,
            app_origin: agent.summary.app_origin.as_deref(),
            request_id: &before.request_id,
            digest: &before.canonical_request_digest,
            adapter: adapter.as_ref(),
            operation: &operation,
            phase: &before.action,
            grant_id: Some(&grant.id),
            now,
            owner_approved: true,
            approved_step_ups: &previous.step_up_policy_ids,
        };
        let consent_current = previous.wallet_policy_epoch == state.revision
            && previous.grant_revision == Some(grant.version)
            && (!creating || previous.subject_op_grant_epoch == epoch);
        let decision = if consent_current && now < before.expires_at {
            Some(evaluator.check(&facts, &snapshot).await)
        } else {
            None
        };
        let (mut tx, _lease) = self.begin_write().await?;

        let row = sqlx::query("SELECT * FROM tasks WHERE id=? AND wallet_scid=?")
            .bind(task_id)
            .bind(&self.wallet_scid)
            .fetch_one(&mut *tx)
            .await?;
        let task = Self::row_to_task(&row)?;
        ensure!(
            task.state == STATE_AUTH_REQUIRED
                && task.canonical_request_digest == before.canonical_request_digest
                && task.grant_id == before.grant_id
                && task
                    .decision
                    .as_ref()
                    .is_some_and(|d| d.decision_id == previous.decision_id),
            "task changed during approval"
        );
        let now = identity::now();
        let expired = now >= task.expires_at;
        if !expired && decision.as_ref().is_some_and(|d| d.remote_failed) {
            // There is no reusable consent or reservation. A subsequent
            // confirmation must repeat all local checks and the remote veto.
            return Err(AuthZenUnavailable.into());
        }
        let invalid = decision.as_ref().is_none_or(|d| {
            d.verdict == PdpVerdict::Deny
                || (task.action == "invoke" && d.verdict != PdpVerdict::Allow)
                || d.applicable_policy_revisions != previous.applicable_policy_revisions
        });
        if expired || invalid {
            let reason = if expired {
                "approval_expired"
            } else {
                "approval_invalidated"
            };
            sqlx::query("UPDATE tasks SET state=?,error=?,updated_at=? WHERE id=? AND state=?")
                .bind(STATE_CANCELED)
                .bind(reason)
                .bind(now)
                .bind(task_id)
                .bind(STATE_AUTH_REQUIRED)
                .execute(&mut *tx)
                .await?;
            tx.commit().await?;
            let owner_reason = decision
                .as_ref()
                .filter(|d| !expired && d.verdict == PdpVerdict::Deny)
                .map_or(reason, |d| d.reason_code.as_str());
            return Err(PolicyDenied(owner_reason.into()).into());
        }
        let decision = decision.context("missing approval decision")?;
        self.verify_decision(
            &mut tx,
            &agent,
            adapter.as_ref(),
            &decision,
            (!creating).then_some(grant),
        )
        .await?;
        let now = identity::now();
        ensure!(
            now >= facts.now
                && start.elapsed().as_secs() < 3
                && now < decision.valid_until
                && now < task.expires_at,
            AuthorizationChanged
        );
        if creating {
            grant.insert(&mut tx, now).await?;
        }
        let issuing = task.action == "request_grant";
        let artifact = if issuing {
            let effective = EffectiveGrant {
                grant_id: grant.id.clone(),
                wallet_scid: self.wallet_scid.clone(),
                agent_did: task.iss.clone(),
                op: op.into(),
                target: grant.target.clone(),
                limit_calls: grant.limit_calls,
                budget_max: grant.budget_max,
                expires_at: grant.expires_at,
                expires_utc: grant.expires_utc.clone(),
                step_up: grant.step_up,
                approval_ttl: grant.approval_ttl,
            };
            Some(serde_json::to_string(&json!({"grant":effective}))?)
        } else {
            None
        };
        let transition=sqlx::query("UPDATE tasks SET state=?,grant_id=?,credential_handle=?,budget_reserved=?,artifact_json=?,decision_json=?,updated_at=?
            WHERE id=? AND wallet_scid=? AND state=? AND expires_at>?")
            .bind(if issuing{STATE_COMPLETED}else{STATE_WORKING}).bind(&grant.id).bind(&grant.credential_handle)
            .bind(if issuing{0}else{operation.budget_amount}).bind(artifact).bind(serde_json::to_string(&decision)?).bind(now)
            .bind(task_id).bind(&self.wallet_scid).bind(STATE_AUTH_REQUIRED).bind(now).execute(&mut *tx).await?;
        ensure!(transition.rows_affected() == 1, "approval already consumed");
        if !issuing {
            pdp_store::reserve(&mut tx, grant, operation.budget_amount, now).await?;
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
        let (mut tx, _lease) = self.begin_write().await?;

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
                             usage_version = usage_version + 1,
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
        let (mut tx, _lease) = self.begin_write().await?;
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

//! `PolicyStore` trait seam and default SQLite implementation (`SqlitePolicyStore`).

use crate::{
    identity::{
        self, ACCESS_REQUEST_TYP, AccessRequestClaims, AgentProjection, AttemptQuery, Enrollment,
        INTENT_TYP, Intent, RESULT_TYP,
    },
    providers::{COMMENT, ExecutionKind, GET, ProviderRegistry, STRIPE_REFUND},
    vault::set_owner_only_file,
};
use anyhow::{Result, anyhow, bail, ensure};
use async_trait::async_trait;
use chrono::{TimeZone, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sqlx::{
    Row, SqlitePool,
    sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions},
};
use std::{collections::BTreeMap, path::Path};

pub const DEFAULT_APPROVAL_TTL_SECS: i64 = 300;
pub const MAX_APPROVAL_TTL_SECS: i64 = 86_400;
pub const DEFAULT_ACCESS_REQUEST_TTL_SECS: i64 = 900;
pub const DEFAULT_MAX_PENDING_REQUESTS_PER_HOST: i64 = 10;
pub const DEFAULT_DENIAL_COOLDOWN_SECS: i64 = 300;

#[derive(Debug)]
pub struct AccessRequestConflict;
impl std::fmt::Display for AccessRequestConflict {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "request_id reused with different content")
    }
}
impl std::error::Error for AccessRequestConflict {}

#[derive(Debug)]
pub struct AccessRequestRateLimited(pub &'static str);
impl std::fmt::Display for AccessRequestRateLimited {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}
impl std::error::Error for AccessRequestRateLimited {}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostSummary {
    pub id: String,
    pub label: String,
    pub created_at: i64,
    pub created_at_utc: String,
    pub revoked: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreatedHost {
    pub id: String,
    pub label: String,
    pub token: String,
    pub created_at: i64,
    pub created_at_utc: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EffectiveGrant {
    pub grant_id: String,
    pub agent: String,
    pub op: String,
    pub target: Value,
    pub expires: i64,
    pub expires_utc: String,
    pub limit: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub daily_limit: Option<i64>,
    pub step_up: bool,
    pub approval_ttl: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccessRequestSummary {
    pub id: String,
    pub host_id: String,
    pub host_label: String,
    pub client_request_id: String,
    pub agent: String,
    pub agent_domain: Option<String>,
    pub agent_pre_rotation: bool,
    pub op: String,
    pub action_prompt: String,
    pub requested_target: Value,
    pub requested_limit: i64,
    pub requested_daily_limit: Option<i64>,
    pub requested_expires_in: i64,
    pub requested_step_up: Option<bool>,
    pub status: String,
    pub grant_id: Option<String>,
    pub effective_grant: Option<EffectiveGrant>,
    pub created_at: i64,
    pub created_at_utc: String,
    pub expires_at: i64,
    pub expires_at_utc: String,
    pub decided_at: Option<i64>,
    pub decided_at_utc: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostPollView {
    pub id: String,
    pub client_request_id: String,
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub grant_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub effective_grant: Option<EffectiveGrant>,
    pub expires_at: i64,
    pub expires_at_utc: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub decided_at: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub decided_at_utc: Option<String>,
}

#[derive(Debug, Clone)]
pub struct SubmitAccessRequestResult {
    pub created: bool,
    pub view: HostPollView,
    pub summary: AccessRequestSummary,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AccessRequestApproval {
    pub credential: String,
    #[serde(default)]
    pub target: Option<Value>,
    #[serde(default)]
    pub limit: Option<i64>,
    #[serde(default)]
    pub daily_limit: Option<i64>,
    #[serde(default)]
    pub expires_in: Option<i64>,
    #[serde(default)]
    pub step_up: Option<bool>,
    #[serde(default)]
    pub approval_ttl: Option<i64>,
}

fn default_approval_ttl() -> i64 {
    DEFAULT_APPROVAL_TTL_SECS
}

fn format_utc(ts: i64) -> String {
    Utc.timestamp_opt(ts, 0)
        .single()
        .map(|dt| dt.format("%Y-%m-%dT%H:%M:%SZ").to_string())
        .unwrap_or_else(|| ts.to_string())
}

fn utc_day_bucket(ts: i64) -> i64 {
    ts.div_euclid(86_400)
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Grant {
    pub agent: String,
    pub credential: String,
    pub op: String,
    pub target: Value,
    pub expires: i64,
    pub limit: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub daily_limit: Option<i64>,
    pub step_up: bool,
    #[serde(default = "default_approval_ttl")]
    pub approval_ttl: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentSummary {
    pub did: String,
    pub domain: Option<String>,
    pub version_id: String,
    pub pre_rotation: bool,
    pub portable: bool,
    pub deactivated: bool,
    pub refreshed: i64,
    pub refreshed_utc: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GrantSummary {
    pub id: String,
    pub agent: String,
    pub credential: String,
    pub op: String,
    pub target: Value,
    pub expires: i64,
    pub expires_utc: String,
    pub step_up: bool,
    pub approval_ttl: i64,
    pub allowance_remaining: i64,
    pub daily_limit: Option<i64>,
    pub revoked: bool,
    pub version: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AttemptSummary {
    pub id: String,
    pub agent: String,
    pub grant_id: String,
    pub credential: String,
    pub op: String,
    pub state: String,
    pub expires: i64,
    pub expires_utc: String,
    pub decided_at: i64,
    pub decided_at_utc: String,
    pub approved_at: Option<i64>,
    pub approved_at_utc: Option<String>,
    pub provider_status: Option<u16>,
    pub parsed_args: Option<Value>,
    pub result: Option<Value>,
}

#[derive(Debug, Clone)]
pub enum AuthorizeDecision {
    Fresh(Authorized),
    ExistingCompleted {
        attempt_id: String,
        state: String,
        result: Value,
    },
    ExistingPending {
        attempt_id: String,
        expires_at: i64,
    },
    ExistingReady(ClaimedAttempt),
}

#[derive(Debug, Clone)]
pub struct Authorized {
    pub id: String,
    pub agent: String,
    pub grant_id: String,
    pub credential: String,
    pub op: String,
    pub grant_target: Value,
    pub args: Value,
    pub pending: bool,
    pub expires: i64,
}

#[derive(Debug, Clone)]
pub struct ClaimedAttempt {
    pub id: String,
    pub credential: String,
    pub op: String,
    pub grant_target: Value,
    pub args: Value,
    pub remaining_seconds: u64,
}

#[derive(Debug, Clone)]
pub enum AttemptStateView {
    Pending { expires_at: i64 },
    ReadyToExecute(ClaimedAttempt),
    Completed { state: String, result: Value },
}

#[async_trait]
pub trait PolicyStore: Send + Sync {
    fn wallet_did(&self) -> &str;
    async fn create_challenge(&self, did: &str) -> Result<String>;
    async fn has_challenge(&self, nonce: &str, did: &str) -> Result<bool>;
    async fn enroll_agent(&self, proof: &str, raw_history: &str) -> Result<AgentSummary>;
    async fn refresh_agent(&self, did: &str, raw_history: &str) -> Result<AgentProjection>;
    async fn pinned_projection(&self, did: &str) -> Result<AgentProjection>;
    async fn list_agents(&self) -> Result<Vec<AgentSummary>>;
    async fn create_grant(&self, g: &Grant, registry: &ProviderRegistry) -> Result<String>;
    async fn list_grants(&self) -> Result<Vec<GrantSummary>>;
    async fn revoke_grant(&self, id: &str) -> Result<()>;
    async fn revoke_grants_for_credential(&self, credential_handle: &str) -> Result<u64>;
    async fn authorize_intent(
        &self,
        token: &str,
        tool: &str,
        args: &Value,
        registry: &ProviderRegistry,
    ) -> Result<AuthorizeDecision>;
    async fn approve_attempt(&self, id: &str) -> Result<AttemptSummary>;
    async fn deny_attempt(&self, id: &str) -> Result<()>;
    async fn expire_attempt(&self, id: &str) -> Result<()>;
    async fn sweep_expired(&self) -> Result<()>;
    async fn list_attempts(&self, registry: &ProviderRegistry) -> Result<Vec<AttemptSummary>>;
    async fn get_attempt(&self, id: &str, registry: &ProviderRegistry) -> Result<AttemptSummary>;
    async fn claim_attempt(
        &self,
        id: &str,
        fallback_args: Option<&Value>,
    ) -> Result<ClaimedAttempt>;
    async fn finish_attempt(
        &self,
        id: &str,
        outcome: &str,
        status: Option<u16>,
        result: Option<&Value>,
    ) -> Result<()>;
    async fn verify_and_inspect_attempt(
        &self,
        attempt_id: &str,
        query_jws: &str,
        registry: &ProviderRegistry,
    ) -> Result<AttemptStateView>;

    // ADR-0006: Per-connection host authorization & JIT access requests.
    async fn create_host(&self, label: &str) -> Result<CreatedHost>;
    async fn list_hosts(&self) -> Result<Vec<HostSummary>>;
    async fn revoke_host(&self, id: &str) -> Result<()>;
    async fn authenticate_host(&self, raw_token: &str) -> Result<HostSummary>;
    async fn submit_access_request(
        &self,
        host_id: &str,
        proof_jws: &str,
        registry: &ProviderRegistry,
        max_pending: i64,
        denial_cooldown_secs: i64,
    ) -> Result<SubmitAccessRequestResult>;
    async fn get_host_access_request(&self, host_id: &str, id: &str) -> Result<HostPollView>;
    async fn list_access_requests(&self) -> Result<Vec<AccessRequestSummary>>;
    async fn get_access_request(&self, id: &str) -> Result<AccessRequestSummary>;
    async fn approve_access_request(
        &self,
        id: &str,
        approval: &AccessRequestApproval,
        registry: &ProviderRegistry,
    ) -> Result<AccessRequestSummary>;
    async fn deny_access_request(&self, id: &str) -> Result<AccessRequestSummary>;
}

#[derive(Clone)]
pub struct SqlitePolicyStore {
    pub pool: SqlitePool,
    pub wallet: String,
}

async fn ensure_column(
    tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    table: &str,
    col: &str,
    ddl: &str,
) -> Result<()> {
    let rows = sqlx::query(&format!("PRAGMA table_info({table})"))
        .fetch_all(&mut **tx)
        .await?;
    let exists = rows.iter().any(|r| r.get::<String, _>("name") == col);
    if !exists {
        sqlx::query(&format!("ALTER TABLE {table} ADD COLUMN {col} {ddl}"))
            .execute(&mut **tx)
            .await?;
    }
    Ok(())
}

impl SqlitePolicyStore {
    pub async fn open(path: &Path, wallet: String) -> Result<Self> {
        didwebvh_rs::url::WebVHURL::parse_did_url(&wallet)?;
        let opts = SqliteConnectOptions::new()
            .filename(path)
            .create_if_missing(true)
            .foreign_keys(true)
            .journal_mode(SqliteJournalMode::Wal)
            .busy_timeout(std::time::Duration::from_secs(5));
        let pool = SqlitePoolOptions::new()
            .max_connections(8)
            .connect_with(opts)
            .await?;

        set_owner_only_file(path)?;
        set_owner_only_file(&path.with_extension("sqlite-wal"))?;
        set_owner_only_file(&path.with_extension("sqlite-shm"))?;

        let mut tx = pool.begin_with("BEGIN IMMEDIATE").await?;
        sqlx::raw_sql(include_str!("../migrations/001_wallet.sql"))
            .execute(&mut *tx)
            .await?;

        // Seamless forward schema migration for existing v1 SQLite databases.
        ensure_column(&mut tx, "agents", "version_id", "TEXT NOT NULL DEFAULT ''").await?;
        ensure_column(&mut tx, "agents", "auth_keys", "TEXT NOT NULL DEFAULT '{}'").await?;
        ensure_column(
            &mut tx,
            "agents",
            "deactivated",
            "INTEGER NOT NULL DEFAULT 0",
        )
        .await?;
        ensure_column(
            &mut tx,
            "agents",
            "pre_rotation",
            "INTEGER NOT NULL DEFAULT 0",
        )
        .await?;
        ensure_column(&mut tx, "agents", "portable", "INTEGER NOT NULL DEFAULT 0").await?;
        ensure_column(
            &mut tx,
            "grants",
            "approval_ttl",
            "INTEGER NOT NULL DEFAULT 300",
        )
        .await?;
        ensure_column(&mut tx, "grants", "daily_limit", "INTEGER").await?;
        ensure_column(&mut tx, "attempts", "result_json", "TEXT").await?;
        ensure_column(&mut tx, "attempts", "idempotency_key", "TEXT").await?;
        ensure_column(&mut tx, "attempts", "resource_key", "TEXT").await?;
        ensure_column(&mut tx, "attempts", "amount_minor", "INTEGER").await?;
        ensure_column(
            &mut tx,
            "attempts",
            "created_day",
            "INTEGER NOT NULL DEFAULT 0",
        )
        .await?;
        sqlx::query(
            "CREATE UNIQUE INDEX IF NOT EXISTS idx_attempts_grant_idem
             ON attempts(grant_id, idempotency_key) WHERE idempotency_key IS NOT NULL",
        )
        .execute(&mut *tx)
        .await?;

        sqlx::query("INSERT OR IGNORE INTO settings VALUES('wallet',?)")
            .bind(&wallet)
            .execute(&mut *tx)
            .await?;
        let existing: String = sqlx::query_scalar("SELECT value FROM settings WHERE key='wallet'")
            .fetch_one(&mut *tx)
            .await?;
        ensure!(
            existing == wallet,
            "wallet identity does not match stored identity"
        );

        let uncached =
            sqlx::query("SELECT did, history, refreshed FROM agents WHERE version_id = ''")
                .fetch_all(&mut *tx)
                .await?;
        for r in uncached {
            let did: String = r.get("did");
            let history: String = r.get("history");
            let refreshed: i64 = r.get("refreshed");
            let hist = identity::validate_history(&did, &history)?;
            let proj = hist.projection(refreshed)?;
            sqlx::query(
                "UPDATE agents SET version_id=?, auth_keys=?, deactivated=?, pre_rotation=?, portable=? WHERE did=?",
            )
            .bind(&proj.version_id)
            .bind(serde_json::to_string(&proj.auth_keys)?)
            .bind(proj.deactivated)
            .bind(proj.pre_rotation)
            .bind(proj.portable)
            .bind(&did)
            .execute(&mut *tx)
            .await?;
        }

        tx.commit().await?;
        set_owner_only_file(path)?;
        Ok(Self { pool, wallet })
    }

    pub async fn challenge(&self, did: &str) -> Result<String> {
        self.create_challenge(did).await
    }

    pub async fn enroll(&self, proof: &str, raw: &str) -> Result<()> {
        self.enroll_agent(proof, raw).await.map(|_| ())
    }

    pub async fn refresh(&self, did: &str, raw: &str) -> Result<()> {
        self.refresh_agent(did, raw).await.map(|_| ())
    }

    pub async fn grant(&self, g: &Grant) -> Result<String> {
        self.create_grant(g, &ProviderRegistry::default_registry())
            .await
    }

    pub async fn revoke(&self, id: &str) -> Result<()> {
        self.revoke_grant(id).await
    }

    pub async fn authorize(&self, token: &str, tool: &str, args: &Value) -> Result<Authorized> {
        match self
            .authorize_intent(token, tool, args, &ProviderRegistry::default_registry())
            .await?
        {
            AuthorizeDecision::Fresh(a) => Ok(a),
            _ => bail!("duplicate idempotency key"),
        }
    }

    pub async fn approve(&self, id: &str) -> Result<()> {
        self.approve_attempt(id).await.map(|_| ())
    }

    pub async fn claim(&self, id: &str) -> Result<u64> {
        Ok(self.claim_attempt(id, None).await?.remaining_seconds)
    }

    pub async fn finish(&self, id: &str, outcome: &str, status: Option<u16>) -> Result<()> {
        self.finish_attempt(id, outcome, status, None).await
    }
}

fn projection_from_row(row: &sqlx::sqlite::SqliteRow) -> Result<AgentProjection> {
    let auth_keys: BTreeMap<String, String> = serde_json::from_str(row.get("auth_keys"))?;
    Ok(AgentProjection {
        did: row.get("did"),
        version_id: row.get("version_id"),
        auth_keys,
        deactivated: row.get("deactivated"),
        pre_rotation: row.get("pre_rotation"),
        portable: row.get("portable"),
        refreshed: row.get("refreshed"),
    })
}

fn attempt_summary_from_row(
    r: &sqlx::sqlite::SqliteRow,
    registry: &ProviderRegistry,
) -> AttemptSummary {
    let op: String = r.get("op");
    let raw_args: Option<String> = r.get("pending_args");
    let parsed_args = raw_args.and_then(|s| {
        let val: Value = serde_json::from_str(&s).ok()?;
        registry
            .get(&op)
            .ok()
            .and_then(|a| a.summarize_args(&val).ok())
            .or(Some(val))
    });
    let result: Option<Value> = r
        .get::<Option<String>, _>("result_json")
        .and_then(|s| serde_json::from_str(&s).ok());
    let expires: i64 = r.get("expires");
    let decided_at: i64 = r.get("decided_at");
    let approved_at: Option<i64> = r.get("approved_at");
    let provider_status: Option<u16> = r
        .get::<Option<i64>, _>("provider_status")
        .and_then(|c| u16::try_from(c).ok());
    AttemptSummary {
        id: r.get("id"),
        agent: r.get("agent"),
        grant_id: r.get("grant_id"),
        credential: r.get("credential"),
        op,
        state: r.get("state"),
        expires,
        expires_utc: format_utc(expires),
        decided_at,
        decided_at_utc: format_utc(decided_at),
        approved_at,
        approved_at_utc: approved_at.map(format_utc),
        provider_status,
        parsed_args,
        result,
    }
}

#[async_trait]
impl PolicyStore for SqlitePolicyStore {
    fn wallet_did(&self) -> &str {
        &self.wallet
    }

    async fn create_challenge(&self, did: &str) -> Result<String> {
        didwebvh_rs::url::WebVHURL::parse_did_url(did)?;
        let now = identity::now();
        let n = identity::nonce();
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        sqlx::query("DELETE FROM challenges WHERE expires<=?")
            .bind(now)
            .execute(&mut *tx)
            .await?;
        sqlx::query("INSERT INTO challenges VALUES(?,?,?)")
            .bind(&n)
            .bind(did)
            .bind(now + 300)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(n)
    }

    async fn has_challenge(&self, nonce: &str, did: &str) -> Result<bool> {
        let exists: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM challenges WHERE nonce=? AND did=? AND expires>?)",
        )
        .bind(nonce)
        .bind(did)
        .bind(identity::now())
        .fetch_one(&self.pool)
        .await?;
        Ok(exists)
    }

    async fn enroll_agent(&self, proof: &str, raw_history: &str) -> Result<AgentSummary> {
        let (hdr, p) = identity::inspect::<Enrollment>(proof)?;
        let hist = identity::validate_history(&p.iss, raw_history)?;
        identity::verify_enrollment(proof, &hdr, &hist)?;
        let now = identity::now();
        ensure!(
            p.purpose == "agent-authentication"
                && p.aud == self.wallet
                && p.iat <= now + 5
                && p.exp > now
                && (1..=300).contains(&p.exp.saturating_sub(p.iat)),
            "invalid enrollment proof"
        );
        let proj = hist.projection(now)?;
        let auth_json = serde_json::to_string(&proj.auth_keys)?;

        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let used = sqlx::query("DELETE FROM challenges WHERE nonce=? AND did=? AND expires>?")
            .bind(&p.nonce)
            .bind(&p.iss)
            .bind(now)
            .execute(&mut *tx)
            .await?;
        ensure!(used.rows_affected() == 1, "unknown or expired enrollment");

        // Standards fix: if this DID was previously enrolled, enforce the exact same monotonic
        // log continuity and non-deactivation check as `refresh_agent`—never overwrite pinned
        // history with a forked or rolled-back log on re-enrollment!
        let existing_raw: Option<String> =
            sqlx::query_scalar("SELECT history FROM agents WHERE did=?")
                .bind(&p.iss)
                .fetch_optional(&mut *tx)
                .await?;
        if let Some(old_raw) = existing_raw {
            let previous = identity::validate_history(&p.iss, &old_raw)?;
            ensure!(
                hist.versions.starts_with(&previous.versions) && !previous.deactivated,
                "history discontinuity or inactive agent on re-enrollment"
            );
            sqlx::query(
                "UPDATE agents SET history=?, refreshed=?, version_id=?, auth_keys=?, deactivated=?, pre_rotation=?, portable=? WHERE did=?",
            )
            .bind(raw_history)
            .bind(now)
            .bind(&proj.version_id)
            .bind(&auth_json)
            .bind(proj.deactivated)
            .bind(proj.pre_rotation)
            .bind(proj.portable)
            .bind(&p.iss)
            .execute(&mut *tx)
            .await?;
        } else {
            sqlx::query(
                "INSERT INTO agents(did,history,refreshed,version_id,auth_keys,deactivated,pre_rotation,portable)
                 VALUES(?,?,?,?,?,?,?,?)",
            )
            .bind(&p.iss)
            .bind(raw_history)
            .bind(now)
            .bind(&proj.version_id)
            .bind(&auth_json)
            .bind(proj.deactivated)
            .bind(proj.pre_rotation)
            .bind(proj.portable)
            .execute(&mut *tx)
            .await?;
        }
        tx.commit().await?;

        Ok(AgentSummary {
            domain: identity::domain_of_did(&proj.did),
            did: proj.did,
            version_id: proj.version_id,
            pre_rotation: proj.pre_rotation,
            portable: proj.portable,
            deactivated: proj.deactivated,
            refreshed: now,
            refreshed_utc: format_utc(now),
        })
    }

    async fn refresh_agent(&self, did: &str, raw_history: &str) -> Result<AgentProjection> {
        let next = identity::validate_history(did, raw_history)?;
        let now = identity::now();
        let proj = next.projection(now)?;
        let auth_json = serde_json::to_string(&proj.auth_keys)?;

        let existing_raw: String = sqlx::query_scalar("SELECT history FROM agents WHERE did=?")
            .bind(did)
            .fetch_one(&self.pool)
            .await?;
        let previous = identity::validate_history(did, &existing_raw)?;
        ensure!(
            next.versions.starts_with(&previous.versions) && !previous.deactivated,
            "history discontinuity or inactive agent"
        );

        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let current_ver: String = sqlx::query_scalar("SELECT version_id FROM agents WHERE did=?")
            .bind(did)
            .fetch_one(&mut *tx)
            .await?;
        let prev_ver = previous.versions.last().map(String::as_str).unwrap_or("");
        ensure!(
            current_ver == prev_ver || current_ver.is_empty(),
            "concurrent history update"
        );
        sqlx::query(
            "UPDATE agents SET history=?, refreshed=?, version_id=?, auth_keys=?, deactivated=?, pre_rotation=?, portable=? WHERE did=?",
        )
        .bind(raw_history)
        .bind(now)
        .bind(&proj.version_id)
        .bind(auth_json)
        .bind(proj.deactivated)
        .bind(proj.pre_rotation)
        .bind(proj.portable)
        .bind(did)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(proj)
    }

    async fn pinned_projection(&self, did: &str) -> Result<AgentProjection> {
        let row = sqlx::query(
            "SELECT did, version_id, auth_keys, deactivated, pre_rotation, portable, refreshed FROM agents WHERE did=?",
        )
        .bind(did)
        .fetch_one(&self.pool)
        .await?;
        projection_from_row(&row)
    }

    async fn list_agents(&self) -> Result<Vec<AgentSummary>> {
        let rows = sqlx::query(
            "SELECT did, version_id, pre_rotation, portable, deactivated, refreshed FROM agents ORDER BY did",
        )
        .fetch_all(&self.pool)
        .await?;
        Ok(rows
            .into_iter()
            .map(|r| {
                let did: String = r.get("did");
                let refreshed: i64 = r.get("refreshed");
                AgentSummary {
                    domain: identity::domain_of_did(&did),
                    did,
                    version_id: r.get("version_id"),
                    pre_rotation: r.get("pre_rotation"),
                    portable: r.get("portable"),
                    deactivated: r.get("deactivated"),
                    refreshed,
                    refreshed_utc: format_utc(refreshed),
                }
            })
            .collect())
    }

    async fn create_grant(&self, g: &Grant, registry: &ProviderRegistry) -> Result<String> {
        ensure!(
            g.limit > 0
                && g.daily_limit.is_none_or(|d| d > 0)
                && g.expires > identity::now()
                && (1..=MAX_APPROVAL_TTL_SECS).contains(&g.approval_ttl),
            "invalid grant limits"
        );
        let adapter = registry.get(&g.op)?;
        adapter.validate_grant_target(&g.target)?;

        let id = identity::nonce();
        sqlx::query(
            "INSERT INTO grants(id,agent,credential,op,target,expires,step,approval_ttl,allowance,daily_limit)
             VALUES(?,?,?,?,?,?,?,?,?,?)",
        )
        .bind(&id)
        .bind(&g.agent)
        .bind(&g.credential)
        .bind(&g.op)
        .bind(g.target.to_string())
        .bind(g.expires)
        .bind(g.step_up)
        .bind(g.approval_ttl)
        .bind(g.limit)
        .bind(g.daily_limit)
        .execute(&self.pool)
        .await?;
        Ok(id)
    }

    async fn list_grants(&self) -> Result<Vec<GrantSummary>> {
        let rows = sqlx::query(
            "SELECT id, agent, credential, op, target, expires, step, approval_ttl, allowance, daily_limit, revoked, version
             FROM grants ORDER BY rowid DESC LIMIT 200",
        )
        .fetch_all(&self.pool)
        .await?;
        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            let expires: i64 = r.get("expires");
            out.push(GrantSummary {
                id: r.get("id"),
                agent: r.get("agent"),
                credential: r.get("credential"),
                op: r.get("op"),
                target: serde_json::from_str(r.get("target"))?,
                expires,
                expires_utc: format_utc(expires),
                step_up: r.get("step"),
                approval_ttl: r.get("approval_ttl"),
                allowance_remaining: r.get("allowance"),
                daily_limit: r.get("daily_limit"),
                revoked: r.get("revoked"),
                version: r.get("version"),
            });
        }
        Ok(out)
    }

    async fn revoke_grant(&self, id: &str) -> Result<()> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        ensure!(
            sqlx::query("UPDATE grants SET revoked=1,version=version+1 WHERE id=? AND revoked=0")
                .bind(id)
                .execute(&mut *tx)
                .await?
                .rows_affected()
                == 1,
            "inactive grant"
        );
        sqlx::query(
            "UPDATE attempts SET state='revoked',pending_args=NULL WHERE grant_id=? AND state IN ('pending','ready')",
        )
        .bind(id)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(())
    }

    /// Standards fix: disconnecting a credential handle atomically revokes every active grant
    /// and cancels any pending/ready attempts tied to that handle so a newly connected account
    /// reusing the same handle name can never inherit old authorizations.
    async fn revoke_grants_for_credential(&self, credential_handle: &str) -> Result<u64> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        sqlx::query(
            "UPDATE attempts SET state='revoked', pending_args=NULL
             WHERE state IN ('pending','ready')
             AND grant_id IN (SELECT id FROM grants WHERE credential=? AND revoked=0)",
        )
        .bind(credential_handle)
        .execute(&mut *tx)
        .await?;
        let res = sqlx::query(
            "UPDATE grants SET revoked=1, version=version+1 WHERE credential=? AND revoked=0",
        )
        .bind(credential_handle)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(res.rows_affected())
    }

    async fn authorize_intent(
        &self,
        token: &str,
        tool: &str,
        args: &Value,
        registry: &ProviderRegistry,
    ) -> Result<AuthorizeDecision> {
        let (hdr, p) = identity::inspect::<Intent>(token)?;
        let adapter = registry.get(tool)?;
        adapter.validate_args(args)?;

        let now = identity::now();
        p.check(&self.wallet, tool, args, now)?;

        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let grant_row = sqlx::query(
            "SELECT g.*, a.did, a.version_id, a.auth_keys, a.deactivated, a.pre_rotation, a.portable, a.refreshed
             FROM grants g JOIN agents a ON a.did=g.agent
             WHERE g.id=? AND g.agent=? AND g.op=?",
        )
        .bind(&p.sub)
        .bind(&p.iss)
        .bind(tool)
        .fetch_one(&mut *tx)
        .await?;

        let proj = projection_from_row(&grant_row)?;
        ensure!(proj.refreshed >= now - 300, "stale identity");
        identity::verify_with_keys(
            token,
            &hdr,
            &[INTENT_TYP],
            &proj.did,
            proj.deactivated,
            &proj.auth_keys,
        )?;

        let grant_target: Value = serde_json::from_str(grant_row.get("target"))?;
        let decision = adapter.evaluate_grant(&grant_target, args)?;

        // Idempotent retry recovery (Spec finding #3):
        // If the caller supplied a logical `idempotency_key` (e.g. retrying after a lost HTTP response
        // with a fresh `jti`), deduplicate on `(grant_id, idempotency_key)` BEFORE consuming allowance
        // so a retry recovers the existing receipt or pending handle without creating a second refund!
        if let Some(idem_key) = &decision.idempotency_key {
            let existing = sqlx::query(
                "SELECT id, jti, state, expires, pending_args, result_json, amount_minor, resource_key
                 FROM attempts WHERE grant_id=? AND idempotency_key=?",
            )
            .bind(&p.sub)
            .bind(idem_key)
            .fetch_optional(&mut *tx)
            .await?;

            if let Some(prev) = existing {
                let prev_jti: String = prev.get("jti");
                ensure!(prev_jti != p.jti, "replayed intent jti");
                // Record the retry's `(iss, jti)` in challenges so the retry JWS itself cannot be replayed.
                let retry_key = format!("retry:{}:{}", p.iss, p.jti);
                let recorded = sqlx::query("INSERT OR IGNORE INTO challenges VALUES(?,?,?)")
                    .bind(&retry_key)
                    .bind(&p.iss)
                    .bind(p.exp + 5)
                    .execute(&mut *tx)
                    .await?;
                ensure!(recorded.rows_affected() == 1, "replayed retry jti");

                // Ensure the retry did not mutate the resource or amount under the same idempotency_key.
                ensure!(
                    prev.get::<Option<String>, _>("resource_key") == decision.resource_key
                        && prev.get::<Option<i64>, _>("amount_minor") == decision.amount_minor,
                    "idempotency_key reused with different parameters"
                );

                let prev_id: String = prev.get("id");
                let prev_state: String = prev.get("state");
                match prev_state.as_str() {
                    "executed" | "capability_issued" => {
                        let result = prev
                            .get::<Option<String>, _>("result_json")
                            .and_then(|s| serde_json::from_str::<Value>(&s).ok())
                            .ok_or_else(|| anyhow!("previous result unavailable"))?;
                        tx.commit().await?;
                        return Ok(AuthorizeDecision::ExistingCompleted {
                            attempt_id: prev_id,
                            state: prev_state,
                            result,
                        });
                    }
                    "pending" | "dispatching" => {
                        let expires_at: i64 = prev.get("expires");
                        tx.commit().await?;
                        return Ok(AuthorizeDecision::ExistingPending {
                            attempt_id: prev_id,
                            expires_at,
                        });
                    }
                    "ready" => {
                        let grant_expires: i64 = grant_row.get("expires");
                        let revoked: bool = grant_row.get("revoked");
                        ensure!(
                            !revoked && grant_expires > now,
                            "grant inactive before completing retry"
                        );
                        sqlx::query(
                            "UPDATE attempts SET state='dispatching', pending_args=NULL WHERE id=?",
                        )
                        .bind(&prev_id)
                        .execute(&mut *tx)
                        .await?;
                        tx.commit().await?;
                        return Ok(AuthorizeDecision::ExistingReady(ClaimedAttempt {
                            id: prev_id,
                            credential: grant_row.get("credential"),
                            op: tool.to_owned(),
                            grant_target,
                            args: args.clone(),
                            remaining_seconds: (grant_expires - now) as u64,
                        }));
                    }
                    other => bail!("previous attempt with idempotency_key ended in {other}"),
                }
            }
        }

        // Enforce active grant status, lifetime allowance, optional daily replenishing limit,
        // and cumulative per-resource (e.g. per-charge) financial cap!
        let revoked: bool = grant_row.get("revoked");
        let allowance: i64 = grant_row.get("allowance");
        let grant_expires: i64 = grant_row.get("expires");
        ensure!(
            !revoked && allowance > 0 && grant_expires > now,
            "grant inactive, expired, or allowance exhausted"
        );

        let today = utc_day_bucket(now);
        if let Some(daily_cap) = grant_row.get::<Option<i64>, _>("daily_limit") {
            let used_today: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM attempts
                 WHERE grant_id=? AND created_day=? AND state NOT IN ('denied','revoked','expired','provider_rejected')",
            )
            .bind(&p.sub)
            .bind(today)
            .fetch_one(&mut *tx)
            .await?;
            ensure!(used_today < daily_cap, "daily call limit exhausted");
        }

        if let (Some(res_key), Some(amt), Some(max_res)) = (
            &decision.resource_key,
            decision.amount_minor,
            decision.max_resource_minor,
        ) {
            let prior_sum: i64 = sqlx::query_scalar(
                "SELECT COALESCE(SUM(amount_minor), 0) FROM attempts
                 WHERE grant_id=? AND resource_key=? AND state NOT IN ('denied','revoked','expired','provider_rejected')",
            )
            .bind(&p.sub)
            .bind(res_key)
            .fetch_one(&mut *tx)
            .await?;
            ensure!(
                prior_sum.saturating_add(amt) <= max_res,
                "cumulative amount for resource exceeds grant ceiling"
            );
        }

        let pending = grant_row.get::<bool, _>("step") || decision.dynamic_step_up;
        let approval_ttl: i64 = grant_row.get("approval_ttl");
        let attempt_expires = if pending {
            (now + approval_ttl).min(grant_expires)
        } else {
            p.exp.min(grant_expires)
        };

        // Deterministic, caller-recoverable attempt_id derived from `(iss, jti)`.
        let id = identity::attempt_id_for(&p.iss, &p.jti);
        sqlx::query(
            "INSERT INTO attempts(
               id,agent,jti,grant_id,version,expires,state,pending_args,result_json,
               idempotency_key,resource_key,amount_minor,created_day
             ) VALUES(?,?,?,?,?,?,?,?,NULL,?,?,?,?)",
        )
        .bind(&id)
        .bind(&p.iss)
        .bind(&p.jti)
        .bind(&p.sub)
        .bind(grant_row.get::<i64, _>("version"))
        .bind(attempt_expires)
        .bind(if pending { "pending" } else { "ready" })
        .bind(pending.then(|| args.to_string()))
        .bind(&decision.idempotency_key)
        .bind(&decision.resource_key)
        .bind(decision.amount_minor)
        .bind(today)
        .execute(&mut *tx)
        .await?;

        sqlx::query(
            "INSERT INTO attempt_evidence(attempt_id,identity_version,decided_at) VALUES(?,?,?)",
        )
        .bind(&id)
        .bind(&proj.version_id)
        .bind(now)
        .execute(&mut *tx)
        .await?;

        sqlx::query("UPDATE grants SET allowance=allowance-1 WHERE id=?")
            .bind(&p.sub)
            .execute(&mut *tx)
            .await?;

        tx.commit().await?;
        Ok(AuthorizeDecision::Fresh(Authorized {
            id,
            agent: p.iss,
            grant_id: p.sub,
            credential: grant_row.get("credential"),
            op: tool.to_owned(),
            grant_target,
            args: args.clone(),
            pending,
            expires: attempt_expires,
        }))
    }

    async fn approve_attempt(&self, id: &str) -> Result<AttemptSummary> {
        let now = identity::now();
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        // Spec finding #4 fix:
        // 1. Require the agent's cached identity to STILL be fresh (`refreshed >= now - 300`),
        //    active (`!deactivated`), and on the same `version_id` BEFORE transitioning `pending -> ready`
        //    (`WalletService::approve_attempt` refreshes the DID projection first if stale!).
        // 2. Also accept `state IN ('pending','ready')` so retrying `approve` on a `ready` Mode A
        //    attempt after a transient network error can never get permanently stuck!
        let res = sqlx::query(
            "UPDATE attempts SET state='ready'
             WHERE id=? AND state IN ('pending','ready') AND expires>?
             AND EXISTS(
               SELECT 1 FROM grants g
               JOIN agents p ON p.did=attempts.agent
               JOIN attempt_evidence e ON e.attempt_id=attempts.id
               WHERE g.id=attempts.grant_id
                 AND g.revoked=0
                 AND g.version=attempts.version
                 AND g.expires>?
                 AND p.deactivated=0
                 AND p.refreshed>=?
                 AND p.version_id=e.identity_version
             )",
        )
        .bind(id)
        .bind(now)
        .bind(now)
        .bind(now - 300)
        .execute(&mut *tx)
        .await?;
        ensure!(
            res.rows_affected() == 1,
            "approval expired, revoked, or agent identity changed/stale"
        );

        sqlx::query(
            "UPDATE attempt_evidence SET approved_at=COALESCE(approved_at, ?) WHERE attempt_id=?",
        )
        .bind(now)
        .bind(id)
        .execute(&mut *tx)
        .await?;

        let row = sqlx::query(
            "SELECT a.id, a.agent, a.grant_id, a.state, a.expires, a.pending_args, a.result_json,
                    g.credential, g.op, e.decided_at, e.approved_at, e.provider_status
             FROM attempts a
             JOIN grants g ON g.id=a.grant_id
             JOIN attempt_evidence e ON e.attempt_id=a.id
             WHERE a.id=?",
        )
        .bind(id)
        .fetch_one(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(attempt_summary_from_row(
            &row,
            &ProviderRegistry::default_registry(),
        ))
    }

    async fn deny_attempt(&self, id: &str) -> Result<()> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let res = sqlx::query(
            "UPDATE attempts SET state='denied', pending_args=NULL WHERE id=? AND state='pending'",
        )
        .bind(id)
        .execute(&mut *tx)
        .await?;
        ensure!(res.rows_affected() == 1, "attempt is not pending");
        tx.commit().await?;
        Ok(())
    }

    async fn expire_attempt(&self, id: &str) -> Result<()> {
        sqlx::query(
            "UPDATE attempts SET state='expired', pending_args=NULL
             WHERE id=? AND state IN ('pending','ready') AND expires<=?",
        )
        .bind(id)
        .bind(identity::now())
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn sweep_expired(&self) -> Result<()> {
        let now = identity::now();
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        sqlx::query("DELETE FROM challenges WHERE expires<=?")
            .bind(now)
            .execute(&mut *tx)
            .await?;
        sqlx::query(
            "UPDATE attempts SET state='expired', pending_args=NULL
             WHERE state IN ('pending','ready') AND expires<=?",
        )
        .bind(now)
        .execute(&mut *tx)
        .await?;
        sqlx::query(
            "UPDATE access_requests SET status='expired' WHERE status='pending' AND expires_at<=?",
        )
        .bind(now)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(())
    }

    async fn list_attempts(&self, registry: &ProviderRegistry) -> Result<Vec<AttemptSummary>> {
        self.sweep_expired().await?;
        let rows = sqlx::query(
            "SELECT a.id, a.agent, a.grant_id, a.state, a.expires, a.pending_args, a.result_json,
                    g.credential, g.op, e.decided_at, e.approved_at, e.provider_status
             FROM attempts a
             JOIN grants g ON g.id=a.grant_id
             JOIN attempt_evidence e ON e.attempt_id=a.id
             ORDER BY a.rowid DESC LIMIT 100",
        )
        .fetch_all(&self.pool)
        .await?;
        Ok(rows
            .iter()
            .map(|r| attempt_summary_from_row(r, registry))
            .collect())
    }

    async fn get_attempt(&self, id: &str, registry: &ProviderRegistry) -> Result<AttemptSummary> {
        self.expire_attempt(id).await?;
        let row = sqlx::query(
            "SELECT a.id, a.agent, a.grant_id, a.state, a.expires, a.pending_args, a.result_json,
                    g.credential, g.op, e.decided_at, e.approved_at, e.provider_status
             FROM attempts a
             JOIN grants g ON g.id=a.grant_id
             JOIN attempt_evidence e ON e.attempt_id=a.id
             WHERE a.id=?",
        )
        .bind(id)
        .fetch_one(&self.pool)
        .await?;
        Ok(attempt_summary_from_row(&row, registry))
    }

    async fn claim_attempt(
        &self,
        id: &str,
        fallback_args: Option<&Value>,
    ) -> Result<ClaimedAttempt> {
        let now = identity::now();
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let row = sqlx::query(
            "SELECT g.expires, g.credential, g.op, g.target, a.pending_args,
                    p.did, p.version_id, p.auth_keys, p.deactivated, p.pre_rotation, p.portable, p.refreshed,
                    e.identity_version
             FROM grants g
             JOIN attempts a ON a.grant_id=g.id
             JOIN agents p ON p.did=a.agent
             JOIN attempt_evidence e ON e.attempt_id=a.id
             WHERE a.id=? AND a.state='ready' AND a.expires>? AND g.expires>? AND g.version=a.version AND g.revoked=0",
        )
        .bind(id)
        .bind(now)
        .bind(now)
        .fetch_one(&mut *tx)
        .await?;

        let proj = projection_from_row(&row)?;
        ensure!(
            !proj.deactivated
                && proj.refreshed >= now - 300
                && proj.version_id == row.get::<&str, _>("identity_version"),
            "agent identity changed before dispatch"
        );

        let args = match row.get::<Option<String>, _>("pending_args") {
            Some(raw) => serde_json::from_str::<Value>(&raw)?,
            None => fallback_args
                .cloned()
                .unwrap_or_else(|| Value::Object(Default::default())),
        };
        let grant_target: Value = serde_json::from_str(row.get("target"))?;

        let expiry: i64 = row.get("expires");
        sqlx::query("UPDATE attempts SET state='dispatching', pending_args=NULL WHERE id=?")
            .bind(id)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;

        Ok(ClaimedAttempt {
            id: id.to_owned(),
            credential: row.get("credential"),
            op: row.get("op"),
            grant_target,
            args,
            remaining_seconds: (expiry - now) as u64,
        })
    }

    async fn finish_attempt(
        &self,
        id: &str,
        outcome: &str,
        status: Option<u16>,
        result: Option<&Value>,
    ) -> Result<()> {
        let result_str = result.map(Value::to_string);
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        sqlx::query(
            "UPDATE attempts SET state=?, pending_args=NULL, result_json=? WHERE id=? AND state='dispatching'",
        )
        .bind(outcome)
        .bind(result_str)
        .bind(id)
        .execute(&mut *tx)
        .await?;
        sqlx::query("UPDATE attempt_evidence SET provider_status=? WHERE attempt_id=?")
            .bind(status.map(i64::from))
            .bind(id)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(())
    }

    async fn verify_and_inspect_attempt(
        &self,
        attempt_id: &str,
        query_jws: &str,
        registry: &ProviderRegistry,
    ) -> Result<AttemptStateView> {
        let (hdr, q) = identity::inspect::<AttemptQuery>(query_jws)?;
        let now = identity::now();
        q.check(&self.wallet, attempt_id, now)?;

        self.expire_attempt(attempt_id).await?;

        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let row = sqlx::query(
            "SELECT a.state, a.expires, a.pending_args, a.result_json, a.grant_id, a.version,
                    g.credential, g.op, g.target, g.expires AS grant_expires, g.revoked, g.version AS grant_version,
                    p.did, p.version_id, p.auth_keys, p.deactivated, p.pre_rotation, p.portable, p.refreshed,
                    e.identity_version
             FROM attempts a
             JOIN grants g ON g.id=a.grant_id
             JOIN agents p ON p.did=a.agent
             JOIN attempt_evidence e ON e.attempt_id=a.id
             WHERE a.id=? AND a.agent=?",
        )
        .bind(attempt_id)
        .bind(&q.iss)
        .fetch_one(&mut *tx)
        .await?;

        let proj = projection_from_row(&row)?;
        ensure!(proj.refreshed >= now - 300, "stale identity");
        identity::verify_with_keys(
            query_jws,
            &hdr,
            &[RESULT_TYP],
            &proj.did,
            proj.deactivated,
            &proj.auth_keys,
        )?;

        let replay_key = format!("query:{}:{}", q.iss, q.jti);
        let inserted = sqlx::query("INSERT OR IGNORE INTO challenges VALUES(?,?,?)")
            .bind(&replay_key)
            .bind(&q.iss)
            .bind(q.exp + 5)
            .execute(&mut *tx)
            .await?;
        ensure!(inserted.rows_affected() == 1, "replayed attempt query");

        let state: String = row.get("state");
        let op: String = row.get("op");
        let _adapter = registry.get(&op)?;

        match state.as_str() {
            "pending" | "dispatching" => {
                let expires_at: i64 = row.get("expires");
                tx.commit().await?;
                Ok(AttemptStateView::Pending { expires_at })
            }
            // Spec finding #4 fix: allow signed retrieval (`resume_attempt`) to claim and complete
            // ANY `ready` attempt (both Mode A and Mode B!), so a `ready` Mode A attempt can never
            // be stranded either!
            "ready" => {
                let grant_expires: i64 = row.get("grant_expires");
                let attempt_expires: i64 = row.get("expires");
                let revoked: bool = row.get("revoked");
                let grant_ver: i64 = row.get("grant_version");
                let attempt_ver: i64 = row.get("version");
                ensure!(
                    !revoked
                        && grant_ver == attempt_ver
                        && attempt_expires > now
                        && grant_expires > now
                        && proj.version_id == row.get::<&str, _>("identity_version"),
                    "grant revoked or expired before dispatch"
                );
                let args: Value = serde_json::from_str(
                    &row.get::<Option<String>, _>("pending_args")
                        .ok_or_else(|| anyhow!("missing approved arguments"))?,
                )?;
                let grant_target: Value = serde_json::from_str(row.get("target"))?;
                sqlx::query(
                    "UPDATE attempts SET state='dispatching', pending_args=NULL WHERE id=?",
                )
                .bind(attempt_id)
                .execute(&mut *tx)
                .await?;
                tx.commit().await?;
                Ok(AttemptStateView::ReadyToExecute(ClaimedAttempt {
                    id: attempt_id.to_owned(),
                    credential: row.get("credential"),
                    op,
                    grant_target,
                    args,
                    remaining_seconds: (grant_expires - now) as u64,
                }))
            }
            "executed" | "capability_issued" => {
                let result = row
                    .get::<Option<String>, _>("result_json")
                    .and_then(|s| serde_json::from_str::<Value>(&s).ok())
                    .ok_or_else(|| anyhow!("result unavailable or already consumed"))?;
                if state == "capability_issued" || adapter_is_mode_b(&op, registry) {
                    sqlx::query("UPDATE attempts SET result_json=NULL WHERE id=?")
                        .bind(attempt_id)
                        .execute(&mut *tx)
                        .await?;
                }
                tx.commit().await?;
                Ok(AttemptStateView::Completed { state, result })
            }
            _ => {
                tx.commit().await?;
                bail!("attempt terminated in state {state}");
            }
        }
    }

    async fn create_host(&self, label: &str) -> Result<CreatedHost> {
        let trimmed = label.trim();
        ensure!(
            !trimmed.is_empty() && trimmed.len() <= 100,
            "invalid host label"
        );
        let id = identity::nonce();
        let raw_token = format!("sgh_{}{}", identity::nonce(), identity::nonce());
        let token_hash = identity::sha256_hex(raw_token.as_bytes());
        let now = identity::now();
        sqlx::query("INSERT INTO hosts(id,label,token_hash,created_at,revoked) VALUES(?,?,?,?,0)")
            .bind(&id)
            .bind(trimmed)
            .bind(&token_hash)
            .bind(now)
            .execute(&self.pool)
            .await?;
        Ok(CreatedHost {
            id,
            label: trimmed.to_owned(),
            token: raw_token,
            created_at: now,
            created_at_utc: format_utc(now),
        })
    }

    async fn list_hosts(&self) -> Result<Vec<HostSummary>> {
        let rows = sqlx::query(
            "SELECT id, label, created_at, revoked FROM hosts ORDER BY rowid DESC LIMIT 200",
        )
        .fetch_all(&self.pool)
        .await?;
        Ok(rows
            .into_iter()
            .map(|r| {
                let created_at: i64 = r.get("created_at");
                HostSummary {
                    id: r.get("id"),
                    label: r.get("label"),
                    created_at,
                    created_at_utc: format_utc(created_at),
                    revoked: r.get("revoked"),
                }
            })
            .collect())
    }

    async fn revoke_host(&self, id: &str) -> Result<()> {
        let now = identity::now();
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let res = sqlx::query("UPDATE hosts SET revoked=1 WHERE id=? AND revoked=0")
            .bind(id)
            .execute(&mut *tx)
            .await?;
        ensure!(res.rows_affected() == 1, "unknown or already revoked host");
        sqlx::query(
            "UPDATE access_requests SET status='revoked', decided_at=? WHERE host_id=? AND status='pending'",
        )
        .bind(now)
        .bind(id)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(())
    }

    async fn authenticate_host(&self, raw_token: &str) -> Result<HostSummary> {
        ensure!(
            raw_token.starts_with("sgh_") && raw_token.len() <= 128,
            "invalid host token"
        );
        let hash = identity::sha256_hex(raw_token.as_bytes());
        let row = sqlx::query(
            "SELECT id, label, created_at, revoked FROM hosts WHERE token_hash=? AND revoked=0",
        )
        .bind(&hash)
        .fetch_one(&self.pool)
        .await?;
        let created_at: i64 = row.get("created_at");
        Ok(HostSummary {
            id: row.get("id"),
            label: row.get("label"),
            created_at,
            created_at_utc: format_utc(created_at),
            revoked: row.get("revoked"),
        })
    }

    async fn submit_access_request(
        &self,
        host_id: &str,
        proof_jws: &str,
        registry: &ProviderRegistry,
        max_pending: i64,
        denial_cooldown_secs: i64,
    ) -> Result<SubmitAccessRequestResult> {
        let (hdr, claims) = identity::inspect::<AccessRequestClaims>(proof_jws)?;
        let now = identity::now();
        claims.check(&self.wallet, host_id, now)?;
        let adapter = registry.get(&claims.op)?;
        adapter.validate_grant_target(&claims.target)?;
        let content_hash = claims.canonical_content_hash()?;
        let target_hash = claims.canonical_target_hash()?;

        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;

        // Verify host is still active.
        let host_label: String =
            sqlx::query_scalar("SELECT label FROM hosts WHERE id=? AND revoked=0")
                .bind(host_id)
                .fetch_one(&mut *tx)
                .await?;

        // Verify agent is enrolled, fresh, active, and actually signed this access request!
        let agent_row = sqlx::query(
            "SELECT did, version_id, auth_keys, deactivated, pre_rotation, portable, refreshed
             FROM agents WHERE did=?",
        )
        .bind(&claims.iss)
        .fetch_one(&mut *tx)
        .await?;
        let proj = projection_from_row(&agent_row)?;
        ensure!(proj.refreshed >= now - 300, "stale identity");
        identity::verify_with_keys(
            proof_jws,
            &hdr,
            &[ACCESS_REQUEST_TYP],
            &proj.did,
            proj.deactivated,
            &proj.auth_keys,
        )?;

        // Expire stale pending requests before checking caps or idempotency.
        sqlx::query(
            "UPDATE access_requests SET status='expired' WHERE status='pending' AND expires_at<=?",
        )
        .bind(now)
        .execute(&mut *tx)
        .await?;

        // Idempotency by `(host_id, client_request_id)` with strict content-hash verification!
        let existing = sqlx::query(
            "SELECT r.*, h.label AS host_label, a.pre_rotation AS agent_pre_rotation
             FROM access_requests r
             JOIN hosts h ON h.id=r.host_id
             JOIN agents a ON a.did=r.agent
             WHERE r.host_id=? AND r.client_request_id=?",
        )
        .bind(host_id)
        .bind(&claims.request_id)
        .fetch_optional(&mut *tx)
        .await?;

        if let Some(prev) = existing {
            let prev_hash: String = prev.get("content_hash");
            if prev_hash != content_hash {
                return Err(AccessRequestConflict.into());
            }
            let summary = access_request_summary_from_row(&prev)?;
            let view = host_poll_view_from_summary(&summary);
            tx.commit().await?;
            return Ok(SubmitAccessRequestResult {
                created: false,
                view,
                summary,
            });
        }

        // Prevent replaying the same JWS `jti` across different client_request_ids.
        let replay_key = format!("ar:{}:{}", claims.iss, claims.jti);
        let inserted = sqlx::query("INSERT OR IGNORE INTO challenges VALUES(?,?,?)")
            .bind(&replay_key)
            .bind(&claims.iss)
            .bind(claims.exp + 5)
            .execute(&mut *tx)
            .await?;
        ensure!(inserted.rows_affected() == 1, "replayed access request jti");

        // Post-denial cooldown check for `(host_id, agent, op, target_hash)`.
        if denial_cooldown_secs > 0 {
            let recently_denied: bool = sqlx::query_scalar(
                "SELECT EXISTS(
                   SELECT 1 FROM access_requests
                   WHERE host_id=? AND agent=? AND op=? AND target_hash=?
                     AND status='denied' AND decided_at>?
                 )",
            )
            .bind(host_id)
            .bind(&claims.iss)
            .bind(&claims.op)
            .bind(&target_hash)
            .bind(now - denial_cooldown_secs)
            .fetch_one(&mut *tx)
            .await?;
            if recently_denied {
                return Err(AccessRequestRateLimited(
                    "recently denied for this target; cooldown active",
                )
                .into());
            }
        }

        // Concurrent pending request cap per host (anti-approval-fatigue).
        let pending_count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM access_requests WHERE host_id=? AND status='pending' AND expires_at>?",
        )
        .bind(host_id)
        .bind(now)
        .fetch_one(&mut *tx)
        .await?;
        if pending_count >= max_pending {
            return Err(AccessRequestRateLimited("too many pending access requests").into());
        }

        let id = identity::nonce();
        let expires_at = now + DEFAULT_ACCESS_REQUEST_TTL_SECS;
        sqlx::query(
            "INSERT INTO access_requests(
               id, host_id, client_request_id, content_hash, agent, op,
               requested_target, target_hash, requested_limit, requested_daily_limit,
               requested_expires_in, requested_step_up, status, grant_id, effective_grant,
               created_at, expires_at, decided_at
             ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?, 'pending', NULL, NULL, ?, ?, NULL)",
        )
        .bind(&id)
        .bind(host_id)
        .bind(&claims.request_id)
        .bind(&content_hash)
        .bind(&claims.iss)
        .bind(&claims.op)
        .bind(claims.target.to_string())
        .bind(&target_hash)
        .bind(claims.limit)
        .bind(claims.daily_limit)
        .bind(claims.expires_in)
        .bind(claims.step_up)
        .bind(now)
        .bind(expires_at)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;

        let summary = AccessRequestSummary {
            id: id.clone(),
            host_id: host_id.to_owned(),
            host_label,
            client_request_id: claims.request_id,
            agent_domain: identity::domain_of_did(&claims.iss),
            agent: claims.iss,
            agent_pre_rotation: proj.pre_rotation,
            action_prompt: describe_access_request(&claims.op, &claims.target, claims.limit),
            op: claims.op,
            requested_target: claims.target,
            requested_limit: claims.limit,
            requested_daily_limit: claims.daily_limit,
            requested_expires_in: claims.expires_in,
            requested_step_up: claims.step_up,
            status: "pending".into(),
            grant_id: None,
            effective_grant: None,
            created_at: now,
            created_at_utc: format_utc(now),
            expires_at,
            expires_at_utc: format_utc(expires_at),
            decided_at: None,
            decided_at_utc: None,
        };
        let view = host_poll_view_from_summary(&summary);
        Ok(SubmitAccessRequestResult {
            created: true,
            view,
            summary,
        })
    }

    async fn get_host_access_request(&self, host_id: &str, id: &str) -> Result<HostPollView> {
        self.sweep_expired().await?;
        let row = sqlx::query(
            "SELECT r.*, h.label AS host_label, a.pre_rotation AS agent_pre_rotation
             FROM access_requests r
             JOIN hosts h ON h.id=r.host_id
             JOIN agents a ON a.did=r.agent
             WHERE r.id=? AND r.host_id=? AND h.revoked=0",
        )
        .bind(id)
        .bind(host_id)
        .fetch_one(&self.pool)
        .await?;
        let summary = access_request_summary_from_row(&row)?;
        Ok(host_poll_view_from_summary(&summary))
    }

    async fn list_access_requests(&self) -> Result<Vec<AccessRequestSummary>> {
        self.sweep_expired().await?;
        let rows = sqlx::query(
            "SELECT r.*, h.label AS host_label, a.pre_rotation AS agent_pre_rotation
             FROM access_requests r
             JOIN hosts h ON h.id=r.host_id
             JOIN agents a ON a.did=r.agent
             ORDER BY r.rowid DESC LIMIT 100",
        )
        .fetch_all(&self.pool)
        .await?;
        rows.iter().map(access_request_summary_from_row).collect()
    }

    async fn get_access_request(&self, id: &str) -> Result<AccessRequestSummary> {
        self.sweep_expired().await?;
        let row = sqlx::query(
            "SELECT r.*, h.label AS host_label, a.pre_rotation AS agent_pre_rotation
             FROM access_requests r
             JOIN hosts h ON h.id=r.host_id
             JOIN agents a ON a.did=r.agent
             WHERE r.id=?",
        )
        .bind(id)
        .fetch_one(&self.pool)
        .await?;
        access_request_summary_from_row(&row)
    }

    async fn approve_access_request(
        &self,
        id: &str,
        approval: &AccessRequestApproval,
        registry: &ProviderRegistry,
    ) -> Result<AccessRequestSummary> {
        let now = identity::now();
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let row = sqlx::query(
            "SELECT r.*, h.label AS host_label, h.revoked AS host_revoked,
                    a.deactivated AS agent_deactivated, a.pre_rotation AS agent_pre_rotation
             FROM access_requests r
             JOIN hosts h ON h.id=r.host_id
             JOIN agents a ON a.did=r.agent
             WHERE r.id=? AND r.status='pending' AND r.expires_at>?",
        )
        .bind(id)
        .bind(now)
        .fetch_one(&mut *tx)
        .await?;

        ensure!(!row.get::<bool, _>("host_revoked"), "host was revoked");
        ensure!(
            !row.get::<bool, _>("agent_deactivated"),
            "agent is deactivated"
        );

        let agent: String = row.get("agent");
        let op: String = row.get("op");
        let req_target: Value = serde_json::from_str(row.get("requested_target"))?;
        let req_limit: i64 = row.get("requested_limit");
        let req_daily: Option<i64> = row.get("requested_daily_limit");
        let req_expires_in: i64 = row.get("requested_expires_in");
        let req_step_up: Option<bool> = row.get("requested_step_up");

        let effective_target = approval
            .target
            .clone()
            .unwrap_or_else(|| req_target.clone());
        let adapter = registry.get(&op)?;
        adapter.validate_grant_target(&effective_target)?;

        // Owner may approve or narrow—never widen beyond requested bounds.
        let effective_limit = approval.limit.unwrap_or(req_limit);
        ensure!(
            (1..=req_limit).contains(&effective_limit),
            "approved limit must be between 1 and requested limit"
        );
        let effective_daily = match (approval.daily_limit, req_daily) {
            (Some(d), Some(r)) => {
                ensure!((1..=r).contains(&d), "approved daily_limit exceeds request");
                Some(d)
            }
            (Some(d), None) => {
                ensure!(d > 0, "invalid daily_limit");
                Some(d)
            }
            (None, r) => r,
        };
        let effective_expires_in = approval.expires_in.unwrap_or(req_expires_in);
        ensure!(
            (1..=req_expires_in).contains(&effective_expires_in),
            "approved expires_in must not exceed requested duration"
        );
        if op == STRIPE_REFUND {
            let req_max = req_target["max_amount_cents"].as_u64().unwrap_or(0);
            let eff_max = effective_target["max_amount_cents"].as_u64().unwrap_or(0);
            ensure!(
                eff_max <= req_max,
                "approved Stripe ceiling cannot exceed requested max_amount_cents"
            );
            ensure!(
                effective_target["currency"] == req_target["currency"],
                "approved currency must match requested currency"
            );
        }

        // ADR-0006 Point 3: Approve once (`step_up: false`) by default ONLY when the approved
        // operation is exact and single-use (`limit == 1` + exact target), unless the owner
        // explicitly overrides `step_up`.
        let effective_step_up = match approval.step_up {
            Some(explicit) => explicit,
            None => {
                let exact_single = is_exact_single_action(&op, &effective_target, effective_limit);
                !(exact_single && req_step_up != Some(true))
            }
        };
        let effective_approval_ttl = approval.approval_ttl.unwrap_or(DEFAULT_APPROVAL_TTL_SECS);
        ensure!(
            (1..=MAX_APPROVAL_TTL_SECS).contains(&effective_approval_ttl),
            "invalid approval_ttl"
        );

        let grant_id = identity::nonce();
        let grant_expires = now + effective_expires_in;
        sqlx::query(
            "INSERT INTO grants(id,agent,credential,op,target,expires,step,approval_ttl,allowance,daily_limit)
             VALUES(?,?,?,?,?,?,?,?,?,?)",
        )
        .bind(&grant_id)
        .bind(&agent)
        .bind(&approval.credential)
        .bind(&op)
        .bind(effective_target.to_string())
        .bind(grant_expires)
        .bind(effective_step_up)
        .bind(effective_approval_ttl)
        .bind(effective_limit)
        .bind(effective_daily)
        .execute(&mut *tx)
        .await?;

        let effective_grant = EffectiveGrant {
            grant_id: grant_id.clone(),
            agent: agent.clone(),
            op: op.clone(),
            target: effective_target,
            expires: grant_expires,
            expires_utc: format_utc(grant_expires),
            limit: effective_limit,
            daily_limit: effective_daily,
            step_up: effective_step_up,
            approval_ttl: effective_approval_ttl,
        };
        let effective_json = serde_json::to_string(&effective_grant)?;

        sqlx::query(
            "UPDATE access_requests SET status='approved', grant_id=?, effective_grant=?, decided_at=?
             WHERE id=? AND status='pending'",
        )
        .bind(&grant_id)
        .bind(&effective_json)
        .bind(now)
        .bind(id)
        .execute(&mut *tx)
        .await?;

        let updated = sqlx::query(
            "SELECT r.*, h.label AS host_label, a.pre_rotation AS agent_pre_rotation
             FROM access_requests r
             JOIN hosts h ON h.id=r.host_id
             JOIN agents a ON a.did=r.agent
             WHERE r.id=?",
        )
        .bind(id)
        .fetch_one(&mut *tx)
        .await?;
        tx.commit().await?;
        access_request_summary_from_row(&updated)
    }

    async fn deny_access_request(&self, id: &str) -> Result<AccessRequestSummary> {
        let now = identity::now();
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let res = sqlx::query(
            "UPDATE access_requests SET status='denied', decided_at=? WHERE id=? AND status='pending'",
        )
        .bind(now)
        .bind(id)
        .execute(&mut *tx)
        .await?;
        ensure!(res.rows_affected() == 1, "access request is not pending");
        let updated = sqlx::query(
            "SELECT r.*, h.label AS host_label, a.pre_rotation AS agent_pre_rotation
             FROM access_requests r
             JOIN hosts h ON h.id=r.host_id
             JOIN agents a ON a.did=r.agent
             WHERE r.id=?",
        )
        .bind(id)
        .fetch_one(&mut *tx)
        .await?;
        tx.commit().await?;
        access_request_summary_from_row(&updated)
    }
}

fn is_exact_single_action(op: &str, target: &Value, limit: i64) -> bool {
    if limit != 1 {
        return false;
    }
    match op {
        GET | COMMENT => true,
        STRIPE_REFUND => {
            target["charge"].as_str().is_some()
                && target["max_amount_cents"].as_u64().is_some()
                && target["currency"].as_str().is_some()
        }
        _ => false,
    }
}

fn describe_access_request(op: &str, target: &Value, limit: i64) -> String {
    match op {
        GET => {
            let bucket = target["bucket"].as_str().unwrap_or("?");
            let key = target["key"].as_str().unwrap_or("?");
            if limit == 1 {
                format!("Issue one download link for {bucket}/{key}")
            } else {
                format!("Issue up to {limit} download links for {bucket}/{key}")
            }
        }
        COMMENT => {
            let owner = target["owner"].as_str().unwrap_or("?");
            let repo = target["repo"].as_str().unwrap_or("?");
            let issue = target["issue"].as_u64().unwrap_or(0);
            format!("Post up to {limit} comment(s) on {owner}/{repo}#{issue}")
        }
        STRIPE_REFUND => {
            let max = target["max_amount_cents"].as_u64().unwrap_or(0);
            let cur = target["currency"]
                .as_str()
                .unwrap_or("usd")
                .to_ascii_uppercase();
            if let Some(charge) = target["charge"].as_str() {
                format!("Refund up to {max} minor {cur} on {charge} (max {limit} call(s))")
            } else {
                format!("Refund up to {max} minor {cur} per charge (max {limit} call(s))")
            }
        }
        _ => format!("Authorize {op} (max {limit} call(s))"),
    }
}

fn access_request_summary_from_row(r: &sqlx::sqlite::SqliteRow) -> Result<AccessRequestSummary> {
    let op: String = r.get("op");
    let agent: String = r.get("agent");
    let requested_target: Value = serde_json::from_str(r.get("requested_target"))?;
    let requested_limit: i64 = r.get("requested_limit");
    let created_at: i64 = r.get("created_at");
    let expires_at: i64 = r.get("expires_at");
    let decided_at: Option<i64> = r.get("decided_at");
    let effective_grant: Option<EffectiveGrant> = r
        .get::<Option<String>, _>("effective_grant")
        .and_then(|s| serde_json::from_str(&s).ok());
    Ok(AccessRequestSummary {
        id: r.get("id"),
        host_id: r.get("host_id"),
        host_label: r.get("host_label"),
        client_request_id: r.get("client_request_id"),
        agent_domain: identity::domain_of_did(&agent),
        agent,
        agent_pre_rotation: r.get("agent_pre_rotation"),
        action_prompt: describe_access_request(&op, &requested_target, requested_limit),
        op,
        requested_target,
        requested_limit,
        requested_daily_limit: r.get("requested_daily_limit"),
        requested_expires_in: r.get("requested_expires_in"),
        requested_step_up: r.get("requested_step_up"),
        status: r.get("status"),
        grant_id: r.get("grant_id"),
        effective_grant,
        created_at,
        created_at_utc: format_utc(created_at),
        expires_at,
        expires_at_utc: format_utc(expires_at),
        decided_at,
        decided_at_utc: decided_at.map(format_utc),
    })
}

fn host_poll_view_from_summary(s: &AccessRequestSummary) -> HostPollView {
    HostPollView {
        id: s.id.clone(),
        client_request_id: s.client_request_id.clone(),
        status: s.status.clone(),
        grant_id: s.grant_id.clone(),
        effective_grant: s.effective_grant.clone(),
        expires_at: s.expires_at,
        expires_at_utc: s.expires_at_utc.clone(),
        decided_at: s.decided_at,
        decided_at_utc: s.decided_at_utc.clone(),
    }
}

fn adapter_is_mode_b(op: &str, registry: &ProviderRegistry) -> bool {
    registry
        .get(op)
        .is_ok_and(|a| a.mode() == ExecutionKind::ModeBCapability)
}

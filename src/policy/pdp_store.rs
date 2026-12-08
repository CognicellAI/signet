use super::*;
use crate::{
    pdp::{PdpDecision, PdpVerdict, PolicyEvaluation, PolicySettings, StoredPolicy, label_token},
    providers::{CapabilityAdapter, PolicyDecision as GrantDecision},
};
use chrono::{Datelike, Timelike};
use sqlx::{Connection as _, SqliteConnection, sqlite::SqliteRow};

pub(super) struct PolicyState {
    pub revision: i64,
    pub settings: PolicySettings,
    pub policies: Vec<StoredPolicy>,
}

#[derive(Debug)]
pub(crate) struct AuthorizationChanged;

impl std::fmt::Display for AuthorizationChanged {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("authorization changed while evaluating policy")
    }
}
impl std::error::Error for AuthorizationChanged {}

pub(super) type Candidate = (GrantSummary, GrantDecision);

pub(super) struct Candidates {
    pub eligible: Vec<Candidate>,
    pub explicit: Option<GrantSummary>,
    pub denial: String,
}

impl Candidates {
    pub fn versions(&self) -> Vec<(&str, i64)> {
        self.eligible
            .iter()
            .map(|(g, _)| (g.id.as_str(), g.version))
            .collect()
    }
}

fn stored_policy(row: &SqliteRow) -> Result<StoredPolicy> {
    Ok(StoredPolicy {
        policy_id: row.try_get("policy_id")?,
        policy_revision: row.try_get("policy_revision")?,
        source: row.try_get("source")?,
        enabled: row.try_get("enabled")?,
        created_at: row.try_get("created_at")?,
        updated_at: row.try_get("updated_at")?,
    })
}

pub(super) async fn policy_revision(conn: &mut SqliteConnection) -> Result<i64> {
    let value: Option<String> =
        sqlx::query_scalar("SELECT value FROM settings WHERE key='authorization_revision'")
            .fetch_optional(conn)
            .await?;
    value
        .as_deref()
        .unwrap_or("0")
        .parse()
        .context("invalid policy revision")
}

pub(super) async fn bump_policy_revision(conn: &mut SqliteConnection) -> Result<()> {
    let revision = policy_revision(conn)
        .await?
        .checked_add(1)
        .context("policy revision exhausted")?;
    sqlx::query("INSERT OR REPLACE INTO settings(key,value) VALUES('authorization_revision',?1)")
        .bind(revision.to_string())
        .execute(conn)
        .await?;
    Ok(())
}

pub(super) async fn policy_state(
    conn: &mut SqliteConnection,
    wallet_scid: &str,
) -> Result<PolicyState> {
    let raw: Option<String> =
        sqlx::query_scalar("SELECT value FROM settings WHERE key='authorization_settings'")
            .fetch_optional(&mut *conn)
            .await?;
    let settings = raw
        .as_deref()
        .map(serde_json::from_str)
        .transpose()?
        .unwrap_or_default();
    let policies =
        sqlx::query("SELECT * FROM policies WHERE wallet_scid=?1 AND enabled=1 ORDER BY policy_id")
            .bind(wallet_scid)
            .fetch_all(&mut *conn)
            .await?
            .iter()
            .map(stored_policy)
            .collect::<Result<Vec<_>>>()?;
    Ok(PolicyState {
        revision: policy_revision(conn).await?,
        settings,
        policies,
    })
}

async fn open_policy_reader(path: &Path) -> Result<SqliteConnection> {
    let options = SqliteConnectOptions::new()
        .filename(path)
        .read_only(true)
        .busy_timeout(std::time::Duration::from_secs(5));
    Ok(SqliteConnection::connect_with(&options).await?)
}

async fn read_local_policy_state(conn: &mut SqliteConnection) -> Result<(String, PolicyState)> {
    let wallet_scid: String =
        sqlx::query_scalar("SELECT value FROM settings WHERE key='wallet_scid'")
            .fetch_one(&mut *conn)
            .await?;
    let state = policy_state(conn, &wallet_scid).await?;
    Ok((wallet_scid, state))
}

impl SqlitePolicyStore {
    /// Read authorization state without opening custody or running database migrations.
    pub async fn read_policy_snapshot(
        path: &Path,
    ) -> Result<(String, PolicySettings, Vec<StoredPolicy>)> {
        let mut conn = open_policy_reader(path).await?;
        let mut tx = conn.begin().await?;
        let (wallet_scid, state) = read_local_policy_state(&mut tx).await?;
        tx.commit().await?;
        Ok((wallet_scid, state.settings, state.policies))
    }

    /// Build sample facts from the same wallet snapshot as the installed operation.
    pub async fn read_policy_sample(path: &Path, op: &str, args: Option<Value>) -> Result<Value> {
        use crate::providers::declarative::DeclarativeAdapter;

        let mut conn = open_policy_reader(path).await?;
        let mut tx = conn.begin().await?;
        let (wallet_scid, state) = read_local_policy_state(&mut tx).await?;
        let row = sqlx::query(
            "SELECT document, manifest_sha256, version FROM manifests WHERE operation=?",
        )
        .bind(op)
        .fetch_optional(&mut *tx)
        .await?;
        tx.commit().await?;

        let mut registry = CapabilityRegistry::default_registry();
        if let Some(row) = row {
            let adapter = DeclarativeAdapter::parse(row.try_get("document")?)?;
            ensure!(
                adapter.operation() == op
                    && adapter.version() == row.try_get::<u32, _>("version")?
                    && adapter.manifest_digest() == Some(row.try_get("manifest_sha256")?),
                "manifest_drift"
            );
            registry.register_manifest(adapter);
        }
        crate::pdp::sample_input(
            &wallet_scid,
            &state.settings,
            registry.get(op)?.as_ref(),
            args,
        )
    }

    pub async fn validate_policy_restore(&self) -> Result<()> {
        let mut conn = self.pool.begin().await?;
        let state = policy_state(&mut conn, &self.wallet_scid).await?;
        validate_settings(&state.settings)?;
        for p in self.read_policies(&mut conn).await? {
            p.validate()?;
        }
        Ok(())
    }

    pub(super) async fn read_policies(
        &self,
        conn: &mut SqliteConnection,
    ) -> Result<Vec<StoredPolicy>> {
        let rows = sqlx::query("SELECT * FROM policies WHERE wallet_scid=?1 ORDER BY policy_id")
            .bind(&self.wallet_scid)
            .fetch_all(conn)
            .await?;
        rows.iter().map(stored_policy).collect()
    }

    pub(super) async fn write_policy(
        &self,
        id: &str,
        source: &str,
        enabled: bool,
    ) -> Result<StoredPolicy> {
        ensure!(
            label_token(id) && id != "builtin" && id != "remote",
            "invalid policy identifier"
        );
        crate::pdp::validate_rego(source)?;
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let existing: Option<i64> = sqlx::query_scalar(
            "SELECT created_at FROM policies WHERE wallet_scid=?1 AND policy_id=?2",
        )
        .bind(&self.wallet_scid)
        .bind(id)
        .fetch_optional(&mut *tx)
        .await?;
        if existing.is_none() {
            let count: i64 =
                sqlx::query_scalar("SELECT COUNT(*) FROM policies WHERE wallet_scid=?1")
                    .bind(&self.wallet_scid)
                    .fetch_one(&mut *tx)
                    .await?;
            ensure!(
                count < crate::pdp::MAX_POLICIES,
                "wallet policy limit reached"
            );
        }
        let now = identity::now();
        let created_at = existing.unwrap_or(now);
        let revision = identity::sha256_hex(source.as_bytes());
        sqlx::query(
            "INSERT INTO policies(wallet_scid,policy_id,policy_revision,source,enabled,created_at,updated_at)
             VALUES(?1,?2,?3,?4,?5,?6,?7)
             ON CONFLICT(wallet_scid,policy_id) DO UPDATE SET
             policy_revision=excluded.policy_revision,source=excluded.source,
             enabled=excluded.enabled,updated_at=excluded.updated_at",
        )
        .bind(&self.wallet_scid).bind(id).bind(&revision).bind(source)
        .bind(enabled).bind(created_at).bind(now).execute(&mut *tx).await?;
        bump_policy_revision(&mut tx).await?;
        tx.commit().await?;
        Ok(StoredPolicy {
            policy_id: id.into(),
            policy_revision: revision,
            source: source.into(),
            enabled,
            created_at,
            updated_at: now,
        })
    }

    pub(super) async fn remove_policy(&self, id: &str) -> Result<bool> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let result = sqlx::query("DELETE FROM policies WHERE wallet_scid=?1 AND policy_id=?2")
            .bind(&self.wallet_scid)
            .bind(id)
            .execute(&mut *tx)
            .await?;
        if result.rows_affected() > 0 {
            bump_policy_revision(&mut tx).await?;
        }
        tx.commit().await?;
        Ok(result.rows_affected() > 0)
    }

    pub(super) async fn connected_agent(
        conn: &mut SqliteConnection,
        did: &str,
    ) -> Result<AgentRecord> {
        let row = sqlx::query("SELECT * FROM agents WHERE did=?1")
            .bind(did)
            .fetch_optional(conn)
            .await?
            .ok_or_else(|| PolicyDenied("unconnected agent".into()))?;
        let agent = Self::row_to_agent(&row)?;
        if !agent.summary.connected || agent.summary.deactivated {
            return Err(PolicyDenied("agent disconnected or deactivated".into()).into());
        }
        Ok(agent)
    }

    pub(super) async fn verify_write_snapshot(
        conn: &mut SqliteConnection,
        expected_revision: i64,
        previous: &AgentRecord,
    ) -> Result<AgentRecord> {
        let current = Self::connected_agent(conn, &previous.summary.did).await?;
        if policy_revision(conn).await? != expected_revision
            || previous.summary.version_id != current.summary.version_id
            || previous.summary.app_origin != current.summary.app_origin
            || previous.denial_count != current.denial_count
            || previous.cooldown_until != current.cooldown_until
        {
            return Err(AuthorizationChanged.into());
        }
        Ok(current)
    }

    pub(super) async fn candidate_grants(
        &self,
        tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
        input: &CreateTaskInput,
        adapter: &dyn CapabilityAdapter,
        args: &Value,
        now: i64,
    ) -> Result<Candidates> {
        let op = adapter.operation();
        let rows = if let Some(gid) = &input.grant_id {
            sqlx::query("SELECT * FROM grants WHERE id=?1 AND wallet_scid=?2 AND agent_did=?3")
                .bind(gid)
                .bind(&self.wallet_scid)
                .bind(&input.iss)
                .fetch_all(&mut **tx)
                .await?
        } else {
            sqlx::query(
                "SELECT * FROM grants WHERE wallet_scid=?1 AND agent_did=?2 AND op=?3
                 AND revoked=0 AND expires_at>?4 AND used_calls < limit_calls ORDER BY created_at, id",
            ).bind(&self.wallet_scid).bind(&input.iss).bind(op).bind(now).fetch_all(&mut **tx).await?
        };
        let mut result = Candidates {
            eligible: vec![],
            explicit: None,
            denial: "no matching active grant".into(),
        };
        for row in &rows {
            let grant = Self::row_to_grant(row)?;
            if input.grant_id.is_some() {
                result.explicit = Some(grant.clone());
            }
            let denied = if grant.revoked {
                Some("grant_revoked")
            } else if grant.expires_at <= now {
                Some("grant_expired")
            } else if grant.used_calls >= grant.limit_calls {
                Some("grant_quota_exhausted")
            } else if grant.op != op {
                Some("operation_mismatch")
            } else if grant
                .pinned_kid
                .as_ref()
                .is_some_and(|kid| kid != &input.caller_kid)
            {
                Some("pinned_kid_mismatch")
            } else {
                None
            };
            if let Some(reason) = denied {
                result.denial = reason.into();
                continue;
            }
            if let Err(error) = self
                .verify_pin(
                    tx,
                    op,
                    adapter.manifest_digest(),
                    grant.manifest_sha256.as_deref(),
                )
                .await
            {
                // A grant with a changed manifest cannot be used. Earlier eligible
                // grants still apply in the same order as the standing-grant path.
                if result.eligible.is_empty() {
                    return Err(error.context(DeniedGrant {
                        grant,
                        reason: "manifest_drift".into(),
                    }));
                }
                break;
            }
            match adapter.evaluate_grant(&grant.target, args) {
                Ok(decision)
                    if grant
                        .budget_spent
                        .checked_add(decision.budget_amount)
                        .is_some_and(|spent| spent <= grant.budget_max.unwrap_or(i64::MAX)) =>
                {
                    result.eligible.push((grant, decision));
                }
                Ok(_) => result.denial = "grant_budget_exceeded".into(),
                Err(err) => result.denial = err.to_string(),
            }
        }
        Ok(result)
    }
}

pub(super) fn validate_settings(settings: &PolicySettings) -> Result<()> {
    crate::pdp::validate_labels(&settings.wallet_labels)?;
    ensure!(
        settings.agent_labels.len() <= 64,
        "too many agent label sets"
    );
    for (did, labels) in &settings.agent_labels {
        ensure!(
            did.starts_with("did:webvh:") && did.len() <= 512,
            "invalid agent label DID"
        );
        crate::pdp::validate_labels(labels)?;
    }
    if let Some(authzen) = &settings.authzen {
        authzen.validate()?;
    }
    Ok(())
}

pub(super) struct PolicyFacts<'a> {
    pub agent: &'a AgentRecord,
    pub caller_kid: Option<&'a str>,
    pub request_id: &'a str,
    pub digest: &'a str,
    pub phase: &'a str,
    pub args: &'a Value,
    pub adapter: &'a dyn CapabilityAdapter,
    pub owner_approved: bool,
    pub now: i64,
}

fn grant_facts(grant: &GrantSummary) -> Value {
    json!({
        "grant_id": grant.id, "grant_version": grant.version, "used_calls": grant.used_calls,
        "remaining_calls": (grant.limit_calls - grant.used_calls).max(0), "limit_calls": grant.limit_calls,
        "budget_spent": grant.budget_spent, "budget_remaining": grant.budget_max.map(|v| (v - grant.budget_spent).max(0)),
        "budget_max": grant.budget_max, "expires_at": grant.expires_at, "step_up": grant.step_up,
    })
}

impl PolicyFacts<'_> {
    pub async fn evaluate(
        &self,
        evaluator: &PolicyEvaluation<'_>,
        state: &PolicyState,
        wallet_scid: &str,
        grant: Value,
        target: Option<&Value>,
        grant_decision: Option<&GrantDecision>,
    ) -> PdpDecision {
        let date = chrono::DateTime::from_timestamp(self.now, 0).unwrap_or_default();
        let target_ref = if self.phase == "request_grant" {
            self.adapter.audit_target(self.args)
        } else {
            self.adapter.audit_execution_target(self.args)
        };
        let input = json!({
            "subject": {"agent_did":self.agent.summary.did, "caller_kid":self.caller_kid,
                "agent_scid":self.agent.summary.scid, "app_origin":self.agent.summary.app_origin,
                "denial_count":self.agent.denial_count},
            "action": {"op":self.adapter.operation(), "provider":self.adapter.provider_kind(),
                "manifest_sha256":self.adapter.manifest_digest(), "enforcement_boundary":self.adapter.meta().boundary,
                "phase":self.phase, "dynamic_step_up":grant_decision.is_some_and(|d| d.dynamic_step_up)},
            "resource": {"target_ref":target_ref, "args":self.args, "grant_target":target,
                "budget_amount":grant_decision.map(|d| d.budget_amount)},
            "grant":grant,
            "context": {"wallet_scid":wallet_scid, "request_id":self.request_id, "canonical_request_digest":self.digest,
                "occurred_at":self.now, "weekday_utc":date.weekday().num_days_from_monday(), "hour_utc":date.hour(),
                "wallet_labels":state.settings.wallet_labels,
                "agent_labels":state.settings.agent_labels.get(&self.agent.summary.did),
                "owner_approved":self.owner_approved},
        });
        evaluator
            .check(&state.settings, &state.policies, &input)
            .await
    }

    pub async fn existing(
        &self,
        evaluator: &PolicyEvaluation<'_>,
        state: &PolicyState,
        wallet_scid: &str,
        grant: &GrantSummary,
        grant_decision: &GrantDecision,
    ) -> Result<PdpDecision> {
        let decision = self
            .evaluate(
                evaluator,
                state,
                wallet_scid,
                grant_facts(grant),
                Some(&grant.target),
                Some(grant_decision),
            )
            .await;
        enforce(&decision, grant.used_calls, grant_decision.budget_amount)?;
        Ok(decision)
    }
}

pub(super) fn enforce(decision: &PdpDecision, used_calls: i64, budget_amount: i64) -> Result<()> {
    if decision.verdict == PdpVerdict::Deny {
        return Err(PolicyDenied(decision.reason_code.clone()).into());
    }
    if !decision.obligations.permits(used_calls, budget_amount) {
        return Err(PolicyDenied("pdp_obligation_exceeded".into()).into());
    }
    Ok(())
}

impl SqlitePolicyStore {
    pub(super) async fn existing_task(
        conn: &mut SqliteConnection,
        input: &CreateTaskInput,
    ) -> Result<Option<TaskRecord>> {
        let existing = sqlx::query("SELECT * FROM tasks WHERE iss=?1 AND request_id=?2")
            .bind(&input.iss)
            .bind(&input.request_id)
            .fetch_optional(conn)
            .await?;
        let Some(row) = existing else { return Ok(None) };
        let task = Self::row_to_task(&row)?;
        if task.canonical_request_digest != input.canonical_request_digest {
            return Err(RequestConflict.into());
        }
        Ok(Some(task))
    }

    pub(super) async fn store_task_policy_facts(
        conn: &mut SqliteConnection,
        id: &str,
        kid: &str,
        ttl: Option<u64>,
    ) -> Result<()> {
        sqlx::query("UPDATE tasks SET caller_kid=?1,effective_ttl_secs=?2 WHERE id=?3")
            .bind(kid)
            .bind(ttl.map(|v| v.min(i64::MAX as u64) as i64))
            .bind(id)
            .execute(conn)
            .await?;
        Ok(())
    }
}

impl SqlitePolicyStore {
    pub(super) fn approval_grant(
        task: &TaskRecord,
        approval: &TaskApproval,
        registry: &CapabilityRegistry,
        adapter: &dyn CapabilityAdapter,
        now: i64,
    ) -> Result<NewGrant> {
        let cred_handle = approval
            .credential_handle
            .as_deref()
            .ok_or_else(|| anyhow!("credential_handle required to approve new grant"))?;
        let requested_args = task
            .payload
            .get("args")
            .ok_or_else(|| anyhow!("task missing args"))?;
        let default_target = if task.action == "request_grant" {
            requested_args.clone()
        } else {
            adapter.invocation_target(requested_args)?
        };
        let target = approval
            .target
            .clone()
            .unwrap_or_else(|| default_target.clone());
        adapter.validate_approval_target(&default_target, &target)?;
        let jit = task.jit_grant.as_ref();
        let req_limit = jit.map(|j| j.requested_limit).unwrap_or(1);
        let req_ttl = jit
            .map(|j| j.requested_ttl_secs)
            .unwrap_or(DEFAULT_JIT_TTL_SECS);
        let limit_calls = approval.limit_calls.unwrap_or(req_limit);
        ensure!(
            limit_calls > 0 && limit_calls <= req_limit,
            "approved limit_calls cannot exceed requested limit"
        );
        let budget_max = match (
            approval.budget_max,
            jit.and_then(|j| j.requested_budget_max),
        ) {
            (Some(a), Some(r)) => {
                ensure!(
                    a > 0 && a <= r,
                    "approved budget_max cannot exceed requested budget"
                );
                Some(a)
            }
            (a, r) => a.or(r),
        };
        let expires_in = approval.expires_in.unwrap_or(req_ttl);
        ensure!(
            expires_in > 0 && expires_in <= req_ttl,
            "approved expiry cannot exceed requested TTL"
        );
        // Only the owner's approval can enable unattended recurring use.
        let step_up = approval
            .step_up
            .unwrap_or_else(|| limit_calls > 1 || jit.and_then(|j| j.step_up).unwrap_or(false));
        let approval_ttl = approval.approval_ttl.unwrap_or(DEFAULT_APPROVAL_TTL_SECS);
        let expires_at = now + expires_in;
        let new_grant = NewGrant {
            agent_did: task.iss.clone(),
            pinned_kid: None,
            credential_handle: cred_handle.to_owned(),
            op: adapter.operation().to_owned(),
            target: target.clone(),
            limit_calls,
            budget_max,
            expires_at,
            step_up,
            approval_ttl,
        };
        Self::validate_new_grant(&new_grant, registry)?;
        Ok(new_grant)
    }
}

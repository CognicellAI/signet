use super::*;
use crate::pdp::{Binding, LocalDecision, rules, schema};
use crate::providers::CapabilityAdapter;
use sqlx::{Connection as _, SqliteConnection, sqlite::SqliteRow};

pub(super) struct PolicyState {
    pub revision: i64,
    pub settings: PolicySettings,
    pub policies: Vec<StoredPolicy>,
}

#[derive(Debug)]
pub(crate) struct ReferencedPolicy;

impl std::fmt::Display for ReferencedPolicy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("cannot delete a referenced policy")
    }
}
impl std::error::Error for ReferencedPolicy {}

#[derive(Debug)]
pub(crate) struct AuthorizationChanged;

impl std::fmt::Display for AuthorizationChanged {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("authorization changed while evaluating policy")
    }
}
impl std::error::Error for AuthorizationChanged {}

fn stored_policy(row: &SqliteRow) -> Result<StoredPolicy> {
    Ok(StoredPolicy {
        policy_id: row.try_get("policy_id")?,
        policy_revision: row.try_get("policy_revision")?,
        source: row.try_get("source")?,
        source_digest: row.try_get("source_digest")?,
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

pub(crate) async fn bump_policy_revision(conn: &mut SqliteConnection) -> Result<()> {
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
    candidates: Option<&[GrantSummary]>,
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
    let policies = match candidates {
        Some(rows) => {
            applicable_policies(
                conn,
                wallet_scid,
                rows.iter().flat_map(|g| &g.attachments).collect(),
            )
            .await?
        }
        None => all_policies(conn, wallet_scid).await?,
    };
    Ok(PolicyState {
        revision: policy_revision(conn).await?,
        settings,
        policies,
    })
}

pub(super) async fn all_policies(
    conn: &mut SqliteConnection,
    scid: &str,
) -> Result<Vec<StoredPolicy>> {
    let rows = sqlx::query(
        "SELECT * FROM policies WHERE wallet_scid=? ORDER BY policy_id,policy_revision",
    )
    .bind(scid)
    .fetch_all(conn)
    .await?;
    rows.iter().map(stored_policy).collect()
}

// Use the active index and exact primary keys. Archived sources need only
// be loaded by history, simulation and restore. UNION deduplicates shared pins.
pub(super) async fn applicable_policies(
    conn: &mut SqliteConnection,
    scid: &str,
    pins: Vec<&Binding>,
) -> Result<Vec<StoredPolicy>> {
    let rows = sqlx::query(
        "SELECT * FROM policies WHERE wallet_scid=?1 AND enabled=1
         UNION
         SELECT p.* FROM json_each(?2) b JOIN policies p
           ON p.wallet_scid=?1 AND p.policy_id=json_extract(b.value,'$.policy_id')
             AND p.policy_revision=json_extract(b.value,'$.policy_revision')
         ORDER BY policy_id,policy_revision",
    )
    .bind(scid)
    .bind(serde_json::to_string(&pins)?)
    .fetch_all(conn)
    .await?;
    rows.iter().map(stored_policy).collect()
}

pub(super) async fn open_policy_reader(path: &Path) -> Result<SqliteConnection> {
    let options = SqliteConnectOptions::new()
        .filename(path)
        .read_only(true)
        .busy_timeout(std::time::Duration::from_secs(5));
    let mut reader = SqliteConnection::connect_with(&options).await?;
    let version: i64 = sqlx::query_scalar("PRAGMA user_version")
        .fetch_one(&mut reader)
        .await?;
    ensure!(
        version == 21,
        "incompatible policy database (expected schema 21). Wallet data left intact"
    );
    sqlx::query("SELECT agent_version FROM tasks LIMIT 0")
        .execute(&mut reader)
        .await
        .context(
            "incompatible policy database (missing task identity binding). Wallet data left intact",
        )?;
    Ok(reader)
}

async fn read_local_policy_state(conn: &mut SqliteConnection) -> Result<(String, PolicyState)> {
    let wallet_scid: String =
        sqlx::query_scalar("SELECT value FROM settings WHERE key='wallet_scid'")
            .fetch_one(&mut *conn)
            .await?;
    let state = policy_state(conn, &wallet_scid, None).await?;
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

    pub async fn read_registry(path: &Path) -> Result<CapabilityRegistry> {
        let mut conn = open_policy_reader(path).await?;
        let mut registry = CapabilityRegistry::default_registry();
        for row in sqlx::query("SELECT * FROM manifests")
            .fetch_all(&mut conn)
            .await?
        {
            let adapter =
                crate::providers::declarative::DeclarativeAdapter::parse(row.try_get("document")?)?;
            ensure!(
                adapter.operation() == row.try_get::<&str, _>("operation")?
                    && adapter.manifest_digest() == Some(row.try_get("manifest_sha256")?),
                "manifest_drift"
            );
            registry.register_manifest(adapter);
        }
        Ok(registry)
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
        let jit = task.jit_grant.as_ref().context("missing grant request")?;
        fn narrow(request: Option<i64>, chosen: Option<i64>) -> Result<Option<i64>> {
            if let Some(n) = chosen {
                ensure!(
                    n > 0 && request.is_none_or(|cap| n <= cap),
                    "approval cannot exceed requested limit"
                );
            }
            Ok(chosen.or(request))
        }
        let limit_calls = narrow(jit.requested_limit, approval.limit_calls)?;
        let budget_max = narrow(jit.requested_budget_max, approval.budget_max)?;
        let ttl = narrow(jit.requested_ttl_secs, approval.expires_in)?;
        let consent = approval
            .consent
            .as_ref()
            .context("review pending grant before approval")?;
        ensure!(
            consent.reviewed_at >= task.created_at && consent.reviewed_at <= now,
            "invalid review time"
        );
        let expected = required_acknowledgements(
            limit_calls,
            ttl,
            budget_max,
            adapter.meta().budget_field.is_some(),
        );
        ensure!(
            approval
                .clone()
                .reviewed(task, consent.reviewed_at, expected)?
                .consent
                .as_ref()
                == Some(consent),
            "invalid grant consent"
        );
        let expires_at = ttl
            .map(|secs| {
                consent
                    .reviewed_at
                    .checked_add(secs)
                    .context("invalid expiry")
            })
            .transpose()?;
        let step_up = approval
            .step_up
            .unwrap_or(limit_calls != Some(1) || jit.step_up == Some(true));
        let approval_ttl = approval.approval_ttl.unwrap_or(DEFAULT_APPROVAL_TTL_SECS);
        let new_grant = NewGrant {
            attachments: approval.attachments.clone(),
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

impl GrantSummary {
    pub(crate) fn synthesize(
        scid: &str,
        id: String,
        g: &NewGrant,
        adapter: &dyn CapabilityAdapter,
    ) -> Result<Self> {
        let mut grant = Self {
            id,
            wallet_scid: scid.into(),
            agent_did: g.agent_did.clone(),
            pinned_kid: g.pinned_kid.clone(),
            credential_handle: g.credential_handle.clone(),
            op: g.op.clone(),
            target: g.target.clone(),
            manifest_sha256: adapter.manifest_digest().map(str::to_owned),
            limit_calls: g.limit_calls,
            used_calls: 0,
            budget_max: g.budget_max,
            budget_spent: 0,
            budget_unit: adapter.budget_unit(&g.target)?,
            expires_at: g.expires_at,
            expires_utc: g.expires_at.map(format_utc),
            approval_ttl: g.approval_ttl,
            step_up: g.step_up,
            revoked: false,
            version: 1,
            usage_version: 0,
            attachments: g.attachments.clone(),
            permit_source: String::new(),
            permit_digest: String::new(),
        };
        grant.compile_permit(adapter)?;
        Ok(grant)
    }

    pub(crate) fn compile_permit(&mut self, adapter: &dyn CapabilityAdapter) -> Result<()> {
        self.permit_source = rules::permit_source(self, adapter)?;
        self.permit_digest = identity::sha256_hex(self.permit_source.as_bytes());
        schema::validate(
            &schema::action_schema(&self.op, &adapter.input_schema())?,
            &rules::main_rules(self, adapter)?,
        )
    }

    pub(super) async fn insert(&self, conn: &mut SqliteConnection, now: i64) -> Result<()> {
        sqlx::query("INSERT INTO grants (id,wallet_scid,agent_did,pinned_kid,credential_handle,op,target_json,limit_calls,budget_max,step_up,approval_ttl,expires_at,created_at,updated_at,manifest_sha256,budget_unit,permit_source,permit_digest,attachments)
            VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?13,?14,?15,?16,?17,?18)")
            .bind(&self.id).bind(&self.wallet_scid).bind(&self.agent_did).bind(&self.pinned_kid)
            .bind(&self.credential_handle).bind(&self.op).bind(serde_json::to_string(&self.target)?)
            .bind(self.limit_calls).bind(self.budget_max).bind(self.step_up).bind(self.approval_ttl)
            .bind(self.expires_at).bind(now).bind(&self.manifest_sha256).bind(&self.budget_unit)
            .bind(&self.permit_source).bind(&self.permit_digest).bind(serde_json::to_string(&self.attachments)?)
            .execute(conn).await?;
        Ok(())
    }
}

impl SqlitePolicyStore {
    pub async fn validate_policy_restore(&self) -> Result<()> {
        let registry = self.capability_registry().await?;
        let schema = schema::registry_schema(&registry)?;
        let mut conn = self.pool.begin().await?;
        let state = policy_state(&mut conn, &self.wallet_scid, None).await?;
        validate_settings(&state.settings)?;
        for p in &state.policies {
            rules::validate_restriction(&schema, p)?;
        }
        let gap:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM grants g WHERE
            g.version <> 1 + (SELECT count(*) FROM grant_revisions r WHERE r.id=g.id AND r.wallet_scid=g.wallet_scid))
            OR EXISTS(SELECT 1 FROM grant_revisions r LEFT JOIN grants g ON g.id=r.id
                WHERE g.id IS NULL OR r.version<1 OR r.version>=g.version OR r.wallet_scid<>g.wallet_scid)")
            .fetch_one(&mut *conn).await?;
        ensure!(!gap, "incomplete grant revision history");
        for row in sqlx::query("SELECT * FROM grants UNION ALL SELECT * FROM grant_revisions")
            .fetch_all(&mut *conn)
            .await?
        {
            let mut g = Self::row_to_grant(&row)?;
            ensure!(g.wallet_scid == self.wallet_scid, "foreign grant");
            let adapter = registry.get(&g.op)?;
            // Only unit tests can register a synthetic adapter without a manifest.
            ensure!(
                g.manifest_sha256.is_some() || (cfg!(test) && adapter.manifest_digest().is_none()),
                "cannot restore grant history without a pinned operation manifest"
            );
            validate_limits(
                g.limit_calls,
                g.budget_max,
                g.expires_at,
                adapter.meta().budget_field.is_some(),
            )?;
            ensure!(
                g.manifest_sha256.as_deref() == adapter.manifest_digest(),
                "manifest_drift"
            );
            // Revocation increments the lifecycle revision and preserves the last issued permit.
            if g.revoked {
                g.version = g.version.checked_sub(1).context("invalid revision")?;
            }
            schema::validate(
                &schema::action_schema(&g.op, &adapter.input_schema())?,
                &rules::main_rules(&g, adapter.as_ref())?,
            )?;
            validate_bindings(&g.attachments, &state.policies)?;
        }
        Ok(())
    }

    pub(super) async fn write_policy(
        &self,
        id: &str,
        revision: Option<&str>,
        source: &str,
        enabled: bool,
    ) -> Result<StoredPolicy> {
        let now = identity::now();
        let digest = identity::sha256_hex(source.as_bytes());
        let record = StoredPolicy {
            policy_id: id.into(),
            policy_revision: revision.unwrap_or(&digest).into(),
            source: source.into(),
            source_digest: digest,
            enabled,
            created_at: now,
            updated_at: now,
        };
        rules::validate_restriction(
            &schema::registry_schema(&self.capability_registry().await?)?,
            &record,
        )?;
        let (mut tx, _lease) = self.begin_write().await?;
        ensure!(
            Self::read_binding(&mut tx).await?.is_none(),
            crate::decisions::OwnerConsentError::Required
        );
        let existing: Option<(String, bool)> = sqlx::query_as(
            "SELECT source,enabled FROM policies
             WHERE wallet_scid=? AND policy_id=? AND policy_revision=?",
        )
        .bind(&self.wallet_scid)
        .bind(id)
        .bind(&record.policy_revision)
        .fetch_optional(&mut *tx)
        .await?;
        if let Some((prior, _)) = &existing {
            ensure!(prior == source, "policy revision is immutable");
        }
        if enabled {
            sqlx::query("UPDATE policies SET enabled=0 WHERE wallet_scid=? AND policy_id=?")
                .bind(&self.wallet_scid)
                .bind(id)
                .execute(&mut *tx)
                .await?;
        }
        sqlx::query("INSERT INTO policies(wallet_scid,policy_id,policy_revision,source,source_digest,enabled,created_at,updated_at)
            VALUES (?1,?2,?3,?4,?5,?6,?7,?7) ON CONFLICT(wallet_scid,policy_id,policy_revision) DO UPDATE SET enabled=excluded.enabled,updated_at=excluded.updated_at")
            .bind(&self.wallet_scid).bind(id).bind(&record.policy_revision).bind(source).bind(&record.source_digest).bind(enabled).bind(now)
            .execute(&mut *tx).await?;
        if enabled || existing.is_some_and(|(_, wide)| wide) {
            bump_policy_revision(&mut tx).await?;
        }
        tx.commit().await?;
        Ok(record)
    }

    pub(super) async fn remove_policy(&self, id: &str, revision: Option<&str>) -> Result<bool> {
        let (mut tx, _lease) = self.begin_write().await?;
        ensure!(
            Self::read_binding(&mut tx).await?.is_none(),
            crate::decisions::OwnerConsentError::Required
        );
        let referenced: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM
            (SELECT wallet_scid,attachments FROM grants UNION ALL SELECT wallet_scid,attachments FROM grant_revisions) g,
            json_each(g.attachments) b WHERE g.wallet_scid=?1 AND json_extract(b.value,'$.policy_id')=?2
            AND (?3 IS NULL OR json_extract(b.value,'$.policy_revision')=?3))")
            .bind(&self.wallet_scid).bind(id).bind(revision).fetch_one(&mut *tx).await?;
        ensure!(!referenced, ReferencedPolicy);
        let result = sqlx::query("DELETE FROM policies WHERE wallet_scid=?1 AND policy_id=?2 AND (?3 IS NULL OR policy_revision=?3)")
            .bind(&self.wallet_scid)
            .bind(id).bind(revision)
            .execute(&mut *tx)
            .await?;
        if result.rows_affected() > 0 {
            bump_policy_revision(&mut tx).await?;
        }
        tx.commit().await?;
        Ok(result.rows_affected() > 0)
    }

    pub(super) async fn rebind(
        &self,
        changes: &[GrantRebind],
        registry: &CapabilityRegistry,
    ) -> Result<Vec<GrantSummary>> {
        ensure!(!changes.is_empty(), "empty rebind");
        let (mut tx, _lease) = self.begin_write().await?;
        ensure!(
            Self::read_binding(&mut tx).await?.is_none(),
            crate::decisions::OwnerConsentError::Required
        );
        let pins = changes
            .iter()
            .flat_map(|change| &change.attachments)
            .collect();
        let policies = applicable_policies(&mut tx, &self.wallet_scid, pins).await?;
        let mut results = Vec::new();
        let mut seen = std::collections::BTreeSet::new();
        for change in changes {
            ensure!(seen.insert(&change.grant_id), "duplicate grant");
            validate_bindings(&change.attachments, &policies)?;
            let row = sqlx::query("SELECT * FROM grants WHERE wallet_scid=? AND id=?")
                .bind(&self.wallet_scid)
                .bind(&change.grant_id)
                .fetch_one(&mut *tx)
                .await?;
            let mut grant = Self::row_to_grant(&row)?;
            ensure!(
                grant.version == change.grant_revision
                    && !grant.revoked
                    && grant.expires_at.is_some_and(|e| e > identity::now())
                    && grant.limit_calls.is_some()
                    && (grant.budget_max.is_some()
                        || registry.get(&grant.op)?.meta().budget_field.is_none()),
                "stale grant"
            );
            let adapter = registry.get(&grant.op)?;
            self.verify_pin(
                &mut tx,
                &grant.op,
                adapter.manifest_digest(),
                grant.manifest_sha256.as_deref(),
            )
            .await?;
            grant.attachments = change.attachments.clone();
            grant.version = grant.version.checked_add(1).context("revision overflow")?;
            grant.compile_permit(adapter.as_ref())?;
            sqlx::query("UPDATE grants SET version=?,attachments=?,permit_source=?,permit_digest=?,updated_at=? WHERE wallet_scid=? AND id=?")
                .bind(grant.version).bind(serde_json::to_string(&grant.attachments)?).bind(&grant.permit_source)
                .bind(&grant.permit_digest).bind(identity::now()).bind(&self.wallet_scid).bind(&grant.id).execute(&mut *tx).await?;
            results.push(grant);
        }
        tx.commit().await?;
        Ok(results)
    }

    pub(super) async fn grant_epoch(
        &self,
        conn: &mut SqliteConnection,
        did: &str,
        op: &str,
    ) -> Result<i64> {
        Ok(sqlx::query_scalar("SELECT epoch FROM subject_op_grant_epochs WHERE wallet_scid=? AND agent_did=? AND op=?")
            .bind(&self.wallet_scid).bind(did).bind(op).fetch_optional(conn).await?.unwrap_or(0))
    }
    pub(super) async fn candidates(
        &self,
        conn: &mut SqliteConnection,
        did: &str,
        op: &str,
        id: Option<&str>,
    ) -> Result<Vec<GrantSummary>> {
        sqlx::query("SELECT * FROM grants WHERE wallet_scid=?1 AND agent_did=?2 AND ((?3 IS NULL AND op=?4) OR id=?3) ORDER BY id")
            .bind(&self.wallet_scid).bind(did).bind(id).bind(op).fetch_all(conn).await?.iter().map(Self::row_to_grant).collect()
    }

    pub(super) async fn verify_decision(
        &self,
        tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
        agent: &AgentRecord,
        adapter: &dyn CapabilityAdapter,
        decision: &LocalDecision,
        grant: Option<&GrantSummary>,
    ) -> Result<()> {
        Self::verify_write_snapshot(tx, decision.wallet_policy_epoch, agent).await?;
        // Reject clock rollback across process restarts and wallet transfers.
        let now = identity::now();
        let last: Option<String> =
            sqlx::query_scalar("SELECT value FROM settings WHERE key='utc_high_water'")
                .fetch_optional(&mut **tx)
                .await?;
        ensure!(
            now >= last.as_deref().unwrap_or("0").parse::<i64>()?,
            "wallet clock behind last authorization"
        );
        let epoch = self
            .grant_epoch(tx, &agent.summary.did, adapter.operation())
            .await?;
        if epoch != decision.subject_op_grant_epoch || identity::now() >= decision.valid_until {
            return Err(AuthorizationChanged.into());
        }
        if let Some(g) = grant {
            let current: Option<(i64, i64)> = sqlx::query_as(
                "SELECT version,usage_version FROM grants WHERE id=? AND wallet_scid=?",
            )
            .bind(&g.id)
            .bind(&self.wallet_scid)
            .fetch_optional(&mut **tx)
            .await?;
            if current != Some((g.version, g.usage_version))
                || g.expires_at.is_some_and(|e| identity::now() >= e)
            {
                return Err(AuthorizationChanged.into());
            }
        }
        let pin = adapter.manifest_digest();
        self.verify_pin(
            tx,
            adapter.operation(),
            pin,
            grant.map_or(pin, |g| g.manifest_sha256.as_deref()),
        )
        .await?;
        sqlx::query("INSERT OR REPLACE INTO settings(key,value) VALUES('utc_high_water',?)")
            .bind(now.to_string())
            .execute(&mut **tx)
            .await?;
        Ok(())
    }
}

pub(super) fn validate_bindings(bindings: &[Binding], policies: &[StoredPolicy]) -> Result<()> {
    let mut seen = std::collections::BTreeSet::new();
    for b in bindings {
        ensure!(seen.insert(&b.policy_id), "duplicate policy attachment");
        let p = policies
            .iter()
            .find(|p| p.key() == b.key())
            .context("missing policy revision")?;
        rules::restriction(p)?;
    }
    Ok(())
}

pub(super) async fn reserve(
    conn: &mut SqliteConnection,
    g: &GrantSummary,
    amount: i64,
    now: i64,
) -> Result<()> {
    ensure!(amount >= 0, "negative reservation");
    let updated=sqlx::query("UPDATE grants SET used_calls=used_calls+1,budget_spent=budget_spent+?1,usage_version=usage_version+1,updated_at=?2
        WHERE id=?3 AND wallet_scid=?4 AND version=?5 AND usage_version=?6 AND revoked=0 AND (expires_at IS NULL OR expires_at>?2) AND (limit_calls IS NULL OR used_calls<limit_calls)
        AND (budget_max IS NULL OR ?1<=budget_max-budget_spent) AND typeof(used_calls+1)='integer' AND typeof(usage_version+1)='integer' AND typeof(budget_spent+?1)='integer' AND used_calls>=0 AND budget_spent>=0")
        .bind(amount).bind(now).bind(&g.id).bind(&g.wallet_scid).bind(g.version).bind(g.usage_version).execute(conn).await?;
    ensure!(updated.rows_affected() == 1, AuthorizationChanged);
    Ok(())
}

impl PolicyState {
    pub(super) fn snapshot<'a>(
        &'a self,
        scid: &'a str,
        grants: &'a [GrantSummary],
        epoch: i64,
    ) -> crate::pdp::WalletSnapshot<'a> {
        crate::pdp::WalletSnapshot {
            wallet_scid: scid,
            grants,
            settings: &self.settings,
            policies: &self.policies,
            wallet_policy_epoch: self.revision,
            subject_op_grant_epoch: epoch,
        }
    }
}

pub(super) fn operation_facts(
    adapter: &dyn CapabilityAdapter,
    action: &str,
    args: &Value,
) -> Result<crate::providers::OperationFacts> {
    match action {
        "invoke" => adapter.extract_facts(args),
        "request_grant" => {
            adapter.validate_grant_target(args)?;
            Ok(crate::providers::OperationFacts {
                normalized_arguments: args.clone(),
                policy_arguments: None,
                target_ref: adapter.audit_target(args),
                budget_amount: 0,
                budget_unit: adapter.budget_unit(args)?,
            })
        }
        _ => bail!("unsupported operation phase"),
    }
}

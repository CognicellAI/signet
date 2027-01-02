//! Owner-only changes. Build a candidate without writing, then persist that
//! exact projection only after comparing the review under the writer lock.
use super::*;
use crate::pdp::{CedarPdp, PolicyDecisionPoint, WalletSnapshot, rules, schema};
use cedar_policy::ActionConstraint;
use std::collections::BTreeSet;

#[derive(Debug, Serialize)]
pub struct Diagnostic {
    pub message: String,
    pub byte_offset: Option<usize>,
    pub byte_length: Option<usize>,
}
impl Diagnostic {
    pub(crate) fn cedar(error: &dyn miette::Diagnostic) -> Self {
        let label = error
            .labels()
            .and_then(|mut labels| labels.next())
            .or_else(|| {
                error
                    .related()?
                    .find_map(|related| related.labels()?.next())
            });
        Self {
            message: error.to_string(),
            byte_offset: label.as_ref().map(|l| l.offset()),
            byte_length: label.map(|l| l.len()),
        }
    }
    pub fn from_error(error: &anyhow::Error) -> Value {
        if let Some(d) = error.downcast_ref::<Self>() {
            json!(d)
        } else if error.is::<sqlx::Error>() {
            json!({"message":"wallet data unavailable"})
        } else {
            json!({"message":error.to_string()})
        }
    }
}
impl std::fmt::Display for Diagnostic {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}
impl std::error::Error for Diagnostic {}

#[derive(Deserialize, Serialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct Publication {
    pub policy_id: String,
    pub policy_revision: Option<String>,
    pub source: String,
    #[serde(default)]
    pub enabled: bool,
}

impl Publication {
    pub fn validate(&self, registry: &CapabilityRegistry) -> Result<StoredPolicy> {
        let digest = identity::sha256_hex(self.source.as_bytes());
        let record = StoredPolicy {
            policy_id: self.policy_id.clone(),
            policy_revision: self
                .policy_revision
                .clone()
                .unwrap_or_else(|| digest.clone()),
            source: self.source.clone(),
            source_digest: digest,
            enabled: self.enabled,
            created_at: 0,
            updated_at: 0,
        };
        let rule = rules::restriction(&record)?;
        schema::validate(
            &schema::registry_schema(registry)?,
            &cedar_policy::PolicySet::from_policies([rule.clone()])?,
        )?;
        for key in ["max_response_bytes", "max_artifact_ttl"] {
            if rule.annotation(key).is_none() {
                continue;
            }
            let actions = match rule.action_constraint() {
                ActionConstraint::Any => {
                    registry.specs().into_iter().map(|s| s.operation).collect()
                }
                ActionConstraint::Eq(id) => vec![AsRef::<str>::as_ref(id.id()).to_owned()],
                ActionConstraint::In(ids) => ids
                    .iter()
                    .map(|id| AsRef::<str>::as_ref(id.id()).to_owned())
                    .collect(),
            };
            for op in actions {
                ensure!(
                    registry.get(&op)?.supported_obligations().contains(&key),
                    "{op} cannot enforce {key}"
                );
            }
        }
        Ok(record)
    }
    pub(crate) fn project(
        &self,
        registry: &CapabilityRegistry,
        policies: &mut Vec<StoredPolicy>,
    ) -> Result<StoredPolicy> {
        let mut record = self.validate(registry)?;
        if let Some(existing) = policies.iter().find(|p| p.key() == record.key()) {
            ensure!(
                existing.source == record.source,
                "policy revision is immutable"
            );
            record.created_at = existing.created_at;
        }
        if record.enabled {
            for p in policies
                .iter_mut()
                .filter(|p| p.policy_id == record.policy_id)
            {
                p.enabled = false;
            }
        }
        policies.retain(|p| p.key() != record.key());
        policies.push(record.clone());
        policies.sort_by_key(StoredPolicy::key);
        Ok(record)
    }
}

pub fn describe(registry: &CapabilityRegistry) -> Result<Value> {
    let mut operations = vec![];
    for spec in registry.specs() {
        let adapter = registry.get(&spec.operation)?;
        let mut description = json!(spec);
        description["cedar_schema"] =
            schema::description([(spec.operation.as_str(), &spec.input_schema)])?;
        description["manifest_sha256"] = json!(adapter.manifest_digest());
        description["obligations"] = json!(adapter.supported_obligations());
        description["sample"] = json!(adapter.sample_arguments());
        description["inspection"] = json!(adapter.inspection());
        description["unit"] = json!(adapter.budget_unit(&json!({})).ok());
        description["money"] = adapter.money_metadata();
        operations.push(description);
    }
    operations.sort_by_key(|v| v["operation"].as_str().unwrap_or_default().to_owned());
    let mut description = json!({"version":1,"operations":operations,"annotations":{"reason":"label","effect":["step_up"],"max_response_bytes":"positive integer","max_artifact_ttl":"positive seconds"}});
    description["description_digest"] = json!(digest(&description)?);
    Ok(description)
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Narrow {
    pub grant_id: String,
    pub grant_revision: i64,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "narrow_ceiling"
    )]
    pub limit_calls: Option<i64>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "narrow_ceiling"
    )]
    pub budget_max: Option<i64>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "narrow_ceiling"
    )]
    pub expires_at: Option<i64>,
}

#[derive(Serialize, Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
pub struct Change {
    pub policy: Option<Publication>,
    pub grant: Option<NewGrant>,
    pub rebind: Vec<GrantRebind>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub narrow: Option<Narrow>,
    pub delete: Option<String>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Confirmation {
    pub proof: Option<Value>,
    pub change: Change,
    pub review_digest: String,
    pub confirm_delete: Option<String>,
    #[serde(default)]
    pub acknowledgements: BTreeMap<String, Vec<String>>,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Scenario {
    pub name: Option<String>,
    pub grant_id: Option<String>,
    pub agent_did: Option<String>,
    pub op: Option<String>,
    pub caller_kid: Option<String>,
    pub args: Value,
    pub occurred_at: Option<i64>,
    pub used_calls: Option<i64>,
    pub budget_spent: Option<i64>,
    #[serde(default)]
    pub if_approved: bool,
    pub expected: Option<BTreeMap<String, Value>>,
}
pub struct ContextData<'a> {
    pub registry: &'a CapabilityRegistry,
    pub accounts: &'a BTreeMap<String, String>,
}
struct Projection {
    review: Value,
    before: pdp_store::PolicyState,
    after: Vec<StoredPolicy>,
    current: Vec<GrantSummary>,
    candidate: Vec<GrantSummary>,
    changed: Vec<GrantSummary>,
    issued: Option<GrantSummary>,
    publication: Option<StoredPolicy>,
    wide_changed: bool,
}
fn digest(data: &impl Serialize) -> Result<String> {
    Ok(identity::sha256_hex(&serde_json::to_vec(data)?))
}
type Tx<'a> = sqlx::Transaction<'a, sqlx::Sqlite>;

/// Storage boundary for reviewed owner changes. Preparation and simulation
/// must be read-only. Confirmation must reproject under a single writer.
#[async_trait]
pub trait AuthoringStore: Send + Sync {
    async fn prepare(&self, ctx: &ContextData<'_>, change: &Change) -> Result<Value>;
    async fn preview(
        &self,
        ctx: &ContextData<'_>,
        change: &Change,
        cases: &[Scenario],
    ) -> Result<Value>;
    async fn confirm(&self, ctx: &ContextData<'_>, req: &Confirmation) -> Result<(bool, Value)>;
    async fn approval_current(
        &self,
        task: &TaskRecord,
        registry: &CapabilityRegistry,
    ) -> Result<bool>;
}

#[async_trait]
impl AuthoringStore for SqlitePolicyStore {
    /// Advisory for the approval UI only. The live transition always rechecks
    /// the signed invocation, consent and all mutable authorization facts.
    async fn approval_current(
        &self,
        task: &TaskRecord,
        registry: &CapabilityRegistry,
    ) -> Result<bool> {
        let Some(previous) = &task.decision else {
            return Ok(false);
        };
        let Some(op) = task.op.as_deref() else {
            return Ok(false);
        };
        let adapter = registry.get(op)?;
        let args = &task.payload["args"];
        let now = identity::now();
        let operation = operation_facts(adapter.as_ref(), &task.action, args)?;
        if task.expires_at <= now
            || task.canonical_request_digest != previous.request_digest
            || previous.verdict != PdpVerdict::StepUp
            || Some(&operation.normalized_arguments) != task.normalized_args.as_ref()
        {
            return Ok(false);
        }
        let mut tx = self.pool.begin().await?;
        let agent = Self::connected_agent(&mut tx, &task.iss).await?;
        let kid = task.caller_kid.as_deref().context("missing caller key")?;
        if !agent.projection.auth_keys.contains_key(kid)
            || task.agent_version != agent.summary.version_id
            || previous.wallet_policy_epoch != pdp_store::policy_revision(&mut tx).await?
        {
            return Ok(false);
        }
        if let Some(id) = &task.grant_id {
            let grants = self.candidates(&mut tx, &task.iss, op, Some(id)).await?;
            let Some(grant) = grants.first() else {
                return Ok(false);
            };
            if Some(grant.version) != previous.grant_revision
                || previous.selected_grant_id.as_ref() != Some(id)
                || grant.manifest_sha256.as_deref() != adapter.manifest_digest()
            {
                return Ok(false);
            }
            let epoch = self.grant_epoch(&mut tx, &task.iss, op).await?;
            let state = policy_state(&mut tx, &self.wallet_scid, Some(&grants)).await?;
            // Preview the exact pending consent against current usage. No remote
            // check or reservation here. Confirmation still reauthorizes independently.
            let decision = CedarPdp.evaluate(
                &RequestFacts {
                    agent_did: &task.iss,
                    caller_kid: kid,
                    app_origin: agent.summary.app_origin.as_deref(),
                    request_id: &task.request_id,
                    digest: &task.canonical_request_digest,
                    adapter: adapter.as_ref(),
                    operation: &operation,
                    phase: &task.action,
                    grant_id: Some(id),
                    now,
                    owner_approved: true,
                    approved_step_ups: &previous.step_up_policy_ids,
                },
                &state.snapshot(&self.wallet_scid, &grants, epoch),
            );
            return Ok(decision.verdict == PdpVerdict::Allow
                && decision.applicable_policy_revisions == previous.applicable_policy_revisions);
        }
        Ok(previous.subject_op_grant_epoch == self.grant_epoch(&mut tx, &task.iss, op).await?)
    }

    async fn prepare(&self, ctx: &ContextData<'_>, change: &Change) -> Result<Value> {
        ensure!(
            change.grant.is_some()
                || change.policy.is_some()
                || change.delete.is_some()
                || change.narrow.is_some()
                || !change.rebind.is_empty(),
            "empty change"
        );
        let (mut tx, _lease) = self.begin_write().await?;
        let mut review = self.project(&mut tx, ctx, change).await?.review;
        authorization_proof::challenge(&mut tx, &self.wallet_scid, &mut review).await?;
        tx.commit().await?;
        Ok(review)
    }
    async fn confirm(&self, ctx: &ContextData<'_>, req: &Confirmation) -> Result<(bool, Value)> {
        let (mut tx, _lease) = self.begin_write().await?;
        let decision = authorization_proof::verify(&mut tx, &self.wallet_scid, req).await?;
        if let authorization_proof::Checked::Recovered(claims) = decision {
            return Ok((true, json!({"recovered":true,"receipt_claims":claims})));
        }
        let mut plan = self.project(&mut tx, ctx, &req.change).await?;
        if plan.review["review_digest"] != req.review_digest || plan.review["errors"] != json!([]) {
            return Ok((false, plan.review));
        }
        ensure!(
            json!(req.acknowledgements) == plan.review["required_acknowledgements"],
            "confirm each unlimited grant dimension"
        );
        ensure!(
            req.change.delete == req.confirm_delete,
            "type the exact policy ID to delete"
        );
        ensure!(
            req.change.delete.is_some()
                || plan.publication.is_some()
                || plan.issued.is_some()
                || !plan.changed.is_empty(),
            "empty change"
        );
        let now = identity::now();
        if let Some(id) = &req.change.delete {
            sqlx::query("DELETE FROM policies WHERE wallet_scid=? AND policy_id=?")
                .bind(&self.wallet_scid)
                .bind(id)
                .execute(&mut *tx)
                .await?;
        }
        if let Some(p) = &mut plan.publication {
            if p.enabled {
                sqlx::query("UPDATE policies SET enabled=0 WHERE wallet_scid=? AND policy_id=?")
                    .bind(&self.wallet_scid)
                    .bind(&p.policy_id)
                    .execute(&mut *tx)
                    .await?;
            }
            sqlx::query("INSERT INTO policies(wallet_scid,policy_id,policy_revision,source,source_digest,enabled,created_at,updated_at)
                VALUES (?1,?2,?3,?4,?5,?6,?7,?7) ON CONFLICT(wallet_scid,policy_id,policy_revision) DO UPDATE SET enabled=excluded.enabled,updated_at=excluded.updated_at")
                .bind(&self.wallet_scid).bind(&p.policy_id).bind(&p.policy_revision).bind(&p.source).bind(&p.source_digest).bind(p.enabled).bind(now).execute(&mut *tx).await?;
            p.updated_at = now;
            if p.created_at == 0 {
                p.created_at = now;
            }
            plan.review["published"] = json!(p);
        }
        if plan.wide_changed {
            pdp_store::bump_policy_revision(&mut tx).await?;
        }
        if let Some(g) = plan.issued {
            ensure!(g.expires_at.is_none_or(|e| e > now), "expired grant");
            g.insert(&mut tx, now).await?;
        }
        for g in plan.changed {
            let rows=sqlx::query("UPDATE grants SET version=?,limit_calls=?,budget_max=?,expires_at=?,attachments=?,permit_source=?,permit_digest=?,updated_at=? WHERE wallet_scid=? AND id=? AND version=? AND (expires_at IS NULL OR expires_at>?) AND revoked=0")
                .bind(g.version).bind(g.limit_calls).bind(g.budget_max).bind(g.expires_at).bind(serde_json::to_string(&g.attachments)?).bind(&g.permit_source).bind(&g.permit_digest).bind(now).bind(&self.wallet_scid).bind(&g.id).bind(g.version-1).bind(now).execute(&mut *tx).await?;
            ensure!(rows.rows_affected() == 1, "stale grant");
        }
        sqlx::query("INSERT OR REPLACE INTO settings(key,value) VALUES('owner_change_sequence',?)")
            .bind(identity::nonce())
            .execute(&mut *tx)
            .await?;
        if let authorization_proof::Checked::Signed(claims) = decision {
            authorization_proof::reserve(&mut tx, claims, &mut plan.review).await?;
        }
        tx.commit().await?;
        Ok((true, plan.review))
    }

    async fn preview(
        &self,
        ctx: &ContextData<'_>,
        change: &Change,
        cases: &[Scenario],
    ) -> Result<Value> {
        ensure!(
            !cases.is_empty()
                && serde_json::to_vec(cases)?.len() <= crate::pdp::MAX_SIMULATION_INPUT_BYTES,
            "provide scenarios up to 64 KiB"
        );
        let mut tx = self.pool.begin().await?;
        let plan = self.project(&mut tx, ctx, change).await?;
        ensure!(
            plan.review["errors"] == json!([]),
            "resolve review errors first"
        );
        let now = identity::now();
        let mut results = vec![];
        for case in cases {
            let result = self.compare(&mut tx, ctx, &plan, case, now).await;
            let mut result = match result {
                Ok(value) => value,
                Err(e) if !e.is::<sqlx::Error>() => {
                    json!({"current":{"verdict":"invalid"},"candidate":{"verdict":"invalid"},"diagnostic":Diagnostic::from_error(&e)})
                }
                Err(e) => return Err(e),
            };
            result["name"] = json!(case.name);
            if let Some(expected) = &case.expected {
                let diff = expected
                    .iter()
                    .filter(|(k, v)| result["candidate"].get(*k) != Some(*v))
                    .map(|(k, v)| json!({"field":k,"expected":v,"actual":result["candidate"][k]}))
                    .collect::<Vec<_>>();
                result["mismatches"] = json!(diff);
            }
            results.push(result);
        }
        Ok(
            json!({"description_digest":plan.review["description_digest"],"review_digest":plan.review["review_digest"],"authzen_skipped":plan.before.settings.authzen.is_some(),"results":results}),
        )
    }
}

impl SqlitePolicyStore {
    async fn project(
        &self,
        tx: &mut Tx<'_>,
        ctx: &ContextData<'_>,
        change: &Change,
    ) -> Result<Projection> {
        let now = identity::now();
        let registry = ctx.registry;
        let before = policy_state(tx, &self.wallet_scid, None).await?;
        let sequence: Option<String> =
            sqlx::query_scalar("SELECT value FROM settings WHERE key='owner_change_sequence'")
                .fetch_optional(&mut **tx)
                .await?;
        let current = sqlx::query("SELECT * FROM grants WHERE wallet_scid=? ORDER BY id")
            .bind(&self.wallet_scid)
            .fetch_all(&mut **tx)
            .await?
            .iter()
            .map(Self::row_to_grant)
            .collect::<Result<Vec<_>>>()?;
        if change.narrow.is_some() {
            ensure!(
                change.grant.is_none()
                    && change.policy.is_none()
                    && change.delete.is_none()
                    && change.rebind.is_empty(),
                "review a reduction separately"
            );
        }
        let mut candidate = current.clone();
        let mut after = before.policies.clone();
        let mut warnings = vec![];
        let mut errors = vec![];
        let mut history = vec![];
        let mut agent = None;
        let publication = change
            .policy
            .as_ref()
            .map(|p| p.project(registry, &mut after))
            .transpose()?;
        if let Some(id) = &change.delete {
            ensure!(
                publication.is_none() && change.grant.is_none() && change.rebind.is_empty(),
                "review deletion separately"
            );
            ensure!(after.iter().any(|p| &p.policy_id == id), "unknown policy");
            after.retain(|p| &p.policy_id != id);
            history=sqlx::query_as::<_,(String,i64,String)>("SELECT g.id,g.version,json_extract(b.value,'$.policy_revision') FROM (SELECT wallet_scid,id,version,attachments FROM grants UNION ALL SELECT wallet_scid,id,version,attachments FROM grant_revisions) g,json_each(g.attachments) b WHERE wallet_scid=? AND json_extract(b.value,'$.policy_id')=? ORDER BY g.id,g.version,3").bind(&self.wallet_scid).bind(id).fetch_all(&mut **tx).await?;
            if !history.is_empty() {
                errors.push("Current or historical pins prevent deletion");
            }
        }
        let wide = |rows: &[StoredPolicy]| {
            rows.iter()
                .filter(|p| p.enabled)
                .map(StoredPolicy::key)
                .collect::<BTreeSet<_>>()
        };
        let wide_changed = wide(&before.policies) != wide(&after);
        if wide_changed {
            warnings.push("Wallet-wide change affects current and future grants");
        }
        let mut changed = vec![];
        if let Some(n) = &change.narrow {
            let g = candidate
                .iter_mut()
                .find(|g| g.id == n.grant_id)
                .context("unknown grant")?;
            ensure!(
                g.version == n.grant_revision && !g.revoked && g.expires_at.is_none_or(|e| e > now),
                "stale or inactive grant"
            );
            let adapter = registry.get(&g.op)?;
            self.verify_pin(
                tx,
                &g.op,
                adapter.manifest_digest(),
                g.manifest_sha256.as_deref(),
            )
            .await?;
            validate_limits(
                n.limit_calls,
                n.budget_max,
                n.expires_at,
                adapter.meta().budget_field.is_some(),
            )?;
            ensure!(
                n.limit_calls.is_some() || n.budget_max.is_some() || n.expires_at.is_some(),
                "supply a lower ceiling"
            );
            for (new, old, minimum) in [
                (n.limit_calls, &mut g.limit_calls, g.used_calls),
                (n.budget_max, &mut g.budget_max, g.budget_spent),
                (n.expires_at, &mut g.expires_at, now + 1),
            ] {
                if let Some(value) = new {
                    ensure!(
                        value >= minimum && old.is_none_or(|v| value < v),
                        "each ceiling must be lower, respect usage and leave expiry in the future"
                    );
                    *old = Some(value);
                }
            }
            g.expires_utc = g.expires_at.map(format_utc);
            g.version = g.version.checked_add(1).context("revision overflow")?;
            g.compile_permit(adapter.as_ref())?;
            changed.push(g.clone());
            warnings.push("Usage is retained. Rules that inspect limits or revision may change decisions. Check effective policies before confirming.");
        }
        let mut seen = BTreeSet::new();
        for row in &change.rebind {
            ensure!(seen.insert(&row.grant_id), "duplicate grant");
            let grant = candidate
                .iter_mut()
                .find(|g| g.id == row.grant_id)
                .context("unknown grant")?;
            if grant.version != row.grant_revision
                || grant.revoked
                || grant.expires_at.is_some_and(|e| e <= now)
            {
                errors.push(
                    "Grant revision changed, expired or revoked. Select active grants again.",
                );
                continue;
            }
            pdp_store::validate_bindings(&row.attachments, &after)?;
            if grant.attachments.iter().collect::<BTreeSet<_>>() == row.attachments.iter().collect()
            {
                continue;
            }
            let adapter = registry.get(&grant.op)?;
            self.verify_pin(
                tx,
                &grant.op,
                adapter.manifest_digest(),
                grant.manifest_sha256.as_deref(),
            )
            .await?;
            grant.attachments = row.attachments.clone();
            grant.version = grant.version.checked_add(1).context("revision overflow")?;
            grant.compile_permit(adapter.as_ref())?;
            changed.push(grant.clone());
        }
        let issued = if let Some(g) = &change.grant {
            Self::validate_new_grant(g, registry)?;
            crate::providers::validate_provider_operation(
                registry,
                ctx.accounts
                    .get(&g.credential_handle)
                    .context("unknown account")?,
                &g.op,
            )?;
            let adapter = registry.get(&g.op)?;
            ensure!(
                g.budget_max.is_none() || adapter.meta().budget_field.is_some(),
                "operation cannot enforce a budget"
            );
            self.verify_pin(
                tx,
                &g.op,
                adapter.manifest_digest(),
                adapter.manifest_digest(),
            )
            .await?;
            let row =
                sqlx::query("SELECT * FROM agents WHERE did=? AND connected=1 AND deactivated=0")
                    .bind(&g.agent_did)
                    .fetch_optional(&mut **tx)
                    .await?
                    .context("agent is not connected")?;
            let record = Self::row_to_agent(&row)?;
            ensure!(
                g.pinned_kid
                    .as_ref()
                    .is_none_or(|k| record.projection.auth_keys.contains_key(k)),
                "unknown agent key"
            );
            agent = Some(record.summary);
            pdp_store::validate_bindings(&g.attachments, &after)?;
            let id = format!("grt_{}", &digest(&(&self.wallet_scid, &sequence, g))?[..32]);
            let grant = GrantSummary::synthesize(&self.wallet_scid, id, g, adapter.as_ref())?;
            if current.iter().any(|prior| {
                prior.agent_did == g.agent_did
                    && prior.op == g.op
                    && !prior.revoked
                    && prior.expires_at.is_none_or(|e| e > now)
            }) {
                warnings.push("Overlapping grants. The caller must select a grant ID. Balances cannot be combined.");
            }
            candidate.push(grant.clone());
            Some(grant)
        } else {
            None
        };
        if let Some(p) = &publication
            && !p.enabled
        {
            let pinned = |g: &GrantSummary| g.attachments.iter().any(|b| b.key() == p.key());
            if issued.as_ref().is_some_and(|g| !pinned(g)) {
                warnings.push("Published revision does not apply to this grant. Pin it to protect this grant.");
            } else if !candidate.iter().any(pinned) {
                warnings.push("Unattached revision provides no protection");
            }
        }
        let affected = candidate
            .iter()
            .filter(|g| {
                !g.revoked
                    && g.expires_at.is_none_or(|e| e > now)
                    && (wide_changed
                        || changed.iter().any(|r| r.id == g.id)
                        || issued.as_ref().is_some_and(|i| i.id == g.id))
            })
            .map(|g| &g.id)
            .collect::<BTreeSet<_>>();
        let pending=sqlx::query_as::<_,(String,Option<String>,String,String)>("SELECT id,grant_id,iss,coalesce(op,'') FROM tasks WHERE wallet_scid=? AND state=? AND expires_at>? ORDER BY id").bind(&self.wallet_scid).bind(STATE_AUTH_REQUIRED).bind(now).fetch_all(&mut **tx).await?;
        let tasks = pending
            .iter()
            .filter(|(_, id, did, op)| {
                wide_changed
                    || candidate.iter().any(|g| {
                        affected.contains(&g.id)
                            && (id.as_ref() == Some(&g.id)
                                || (id.is_none() && &g.agent_did == did && &g.op == op))
                    })
            })
            .map(|t| &t.0)
            .collect::<Vec<_>>();
        let inactive = current
            .iter()
            .filter(|g| g.revoked || g.expires_at.is_some_and(|e| e <= now))
            .map(|g| &g.id)
            .collect::<Vec<_>>();
        let identities=sqlx::query_as::<_,(String,String,bool,bool,Option<String>,Option<String>)>(
            "SELECT did,projection_json,connected,deactivated,app_origin,account_label FROM agents ORDER BY did"
        ).fetch_all(&mut **tx).await?;
        let mut required = BTreeMap::new();
        let mut limits = Vec::new();
        for (position, g) in issued.iter().chain(changed.iter()).enumerate() {
            let meta = registry.get(&g.op)?.meta();
            let metered = meta.budget_field.is_some();
            let acks =
                required_acknowledgements(g.limit_calls, g.expires_at, g.budget_max, metered);
            if !acks.is_empty() {
                required.insert(position.to_string(), acks);
            }
            limits.push(json!({"position":position,"grant_id":g.id,"calls":g.limit_calls.map_or(json!("No call limit"),|v|json!(v)),
                "expiry":g.expires_utc.as_ref().map_or(json!("Until revoked"),|v|json!(v)),
                "budget":g.budget_max.map_or(if metered{json!("No budget limit")}else{json!("Not metered")},|v|json!(v)),
                "boundary":meta.boundary}));
        }
        if !required.is_empty() {
            warnings.push("Uncapped access can repeat until another limit intervenes or you revoke it. Revocation cannot undo writes or recall issued artifacts.");
        }
        let mut review = json!({
            "required_acknowledgements":required,"limit_review":limits,
            "change":change, "agent":agent,
            "before":{"policies":before.policies,"grants":current},
            "after":{"policies":after,"grants":candidate},
            "affected_grants":affected, "inactive_grants":inactive,
            "pending_tasks":tasks, "references":history,
            "warnings":warnings, "errors":errors,
            "external_check":before.settings.authzen.is_some(),
            "issued":issued, "rebound":changed, "published":publication
        });
        if let Some(grant) = &issued {
            review["authority"] = guided::review_facts(grant, &after, &current, now);
            review["inspection"] = json!(registry.get(&grant.op)?.inspection());
        }
        review["description_digest"] = describe(registry)?["description_digest"].take();
        review["prior_snapshot_digest"] = json!(digest(&(
            &self.wallet_scid,
            &sequence,
            &identities,
            before.revision,
            &before.settings,
            ctx.accounts,
            &review["before"]
        ))?);
        let hash = digest(&(
            &self.wallet_scid,
            sequence,
            identities,
            before.revision,
            &before.settings,
            ctx.accounts,
            &review,
        ))?;
        review["review_digest"] = json!(hash);
        Ok(Projection {
            review,
            before,
            after,
            current,
            candidate,
            changed,
            issued,
            publication,
            wide_changed,
        })
    }
    async fn compare(
        &self,
        tx: &mut Tx<'_>,
        ctx: &ContextData<'_>,
        plan: &Projection,
        case: &Scenario,
        now: i64,
    ) -> Result<Value> {
        let id = match case.grant_id.as_deref() {
            Some("$new") => Some(
                plan.issued
                    .as_ref()
                    .context("no proposed grant")?
                    .id
                    .as_str(),
            ),
            id => id,
        };
        let selected = plan.candidate.iter().find(|g| Some(g.id.as_str()) == id);
        let did = case
            .agent_did
            .as_deref()
            .or_else(|| selected.map(|g| g.agent_did.as_str()))
            .context("specify an agent")?;
        let op = case
            .op
            .as_deref()
            .or_else(|| selected.map(|g| g.op.as_str()))
            .context("specify an operation")?;
        let row = sqlx::query("SELECT * FROM agents WHERE did=? AND connected=1 AND deactivated=0")
            .bind(did)
            .fetch_optional(&mut **tx)
            .await?
            .context("inactive agent")?;
        let agent = Self::row_to_agent(&row)?;
        let keys = &agent.projection.auth_keys;
        let key = case
            .caller_kid
            .as_ref()
            .or_else(|| selected.and_then(|g| g.pinned_kid.as_ref()))
            .or_else(|| keys.keys().next())
            .context("missing key")?;
        ensure!(keys.contains_key(key), "unknown key");
        let adapter = ctx.registry.get(op)?.as_ref();
        let operation = adapter.extract_facts(&case.args)?;
        let epoch = self.grant_epoch(tx, did, op).await?;
        let at = case.occurred_at.unwrap_or(now);
        ensure!(
            adapter
                .request_deadline(&case.args)
                .is_none_or(|deadline| at < deadline),
            "request expired"
        );
        let advances = plan
            .changed
            .iter()
            .chain(plan.issued.iter())
            .filter(|g| g.agent_did == did && g.op == op)
            .count() as i64;
        let hash = digest(&(did, op, id, key, &case.args))?;
        let run = |future: bool| -> Result<Value> {
            let mut grants = if future {
                plan.candidate.clone()
            } else {
                plan.current.clone()
            };
            if case.used_calls.is_some() || case.budget_spent.is_some() {
                ensure!(selected.is_some(), "select a grant for usage overrides");
                ensure!(
                    case.used_calls.unwrap_or(0) >= 0 && case.budget_spent.unwrap_or(0) >= 0,
                    "negative usage"
                );
                if let Some(g) = grants.iter_mut().find(|g| Some(g.id.as_str()) == id) {
                    g.used_calls = case.used_calls.unwrap_or(g.used_calls);
                    g.budget_spent = case.budget_spent.unwrap_or(g.budget_spent);
                }
            }
            let snapshot = WalletSnapshot {
                wallet_scid: &self.wallet_scid,
                settings: &plan.before.settings,
                policies: if future {
                    &plan.after
                } else {
                    &plan.before.policies
                },
                grants: &grants,
                wallet_policy_epoch: plan.before.revision + i64::from(future && plan.wide_changed),
                subject_op_grant_epoch: epoch + if future { advances } else { 0 },
            };
            let evaluate = |approvals: &BTreeSet<String>| {
                CedarPdp.evaluate(
                    &RequestFacts {
                        adapter,
                        operation: &operation,
                        agent_did: did,
                        caller_kid: key,
                        app_origin: agent.summary.app_origin.as_deref(),
                        phase: "invoke",
                        request_id: "simulation",
                        digest: &hash,
                        now: at,
                        grant_id: id,
                        owner_approved: !approvals.is_empty(),
                        approved_step_ups: approvals,
                    },
                    &snapshot,
                )
            };
            let decision = evaluate(&BTreeSet::new());
            let mut outcome = json!(decision);
            if let Some(facts) = &decision.evidence
                && let Some(max) = facts.budget_max
                && facts.unit == facts.grant_unit
                && let Some(money) = &facts.money
                && money.digits <= 9
            {
                let excess =
                    i128::from(facts.cost) + i128::from(facts.budget_spent) - i128::from(max);
                if excess > 0 {
                    let scale = 10i128.pow(u32::from(money.digits));
                    let whole = excess / scale;
                    let fraction = if scale == 1 {
                        String::new()
                    } else {
                        format!(".{:0width$}", excess % scale, width = money.digits as usize)
                    };
                    outcome["budget_warning"] = json!(format!(
                        "Approval cannot cover the extra {whole}{fraction} {}.",
                        money.currency
                    ));
                }
            }
            if case.if_approved && decision.verdict == PdpVerdict::StepUp {
                outcome["if_approved"] = json!(evaluate(&decision.step_up_policy_ids));
            }
            Ok(outcome)
        };
        Ok(json!({"current":run(false)?,"candidate":run(true)?,"occurred_at":at,"caller_kid":key}))
    }
}

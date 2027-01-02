//! Pure evaluation. Inputs contain the authenticated principal, normalized
//! operation and one immutable view of the wallet. No host callbacks.
use super::*;
use crate::{
    policy::{GrantSummary, format_utc},
    providers::{CapabilityAdapter, OperationFacts},
};
use cedar_policy::{
    Authorizer, Context as CedarContext, Decision, Effect, Entities, EntityUid, PolicySet, Request,
};
use cedar_policy::{Entity, RestrictedExpression as Expr};
use chrono::{Datelike, Timelike};

pub struct RequestFacts<'a> {
    pub adapter: &'a dyn CapabilityAdapter,
    pub operation: &'a OperationFacts,
    pub agent_did: &'a str,
    pub caller_kid: &'a str,
    pub app_origin: Option<&'a str>,
    pub phase: &'a str,
    pub request_id: &'a str,
    pub digest: &'a str,
    pub now: i64,
    pub grant_id: Option<&'a str>,
    pub owner_approved: bool,
    pub approved_step_ups: &'a BTreeSet<String>,
}
pub struct WalletSnapshot<'a> {
    pub wallet_scid: &'a str,
    pub settings: &'a PolicySettings,
    pub policies: &'a [StoredPolicy],
    pub grants: &'a [GrantSummary],
    pub wallet_policy_epoch: i64,
    pub subject_op_grant_epoch: i64,
}

pub trait PolicyDecisionPoint: Send + Sync {
    fn evaluate(&self, facts: &RequestFacts<'_>, wallet: &WalletSnapshot<'_>) -> LocalDecision;
}
pub struct CedarPdp;
impl PolicyDecisionPoint for CedarPdp {
    fn evaluate(&self, f: &RequestFacts<'_>, w: &WalletSnapshot<'_>) -> LocalDecision {
        let mut result = LocalDecision {
            request_digest: f.digest.into(),
            wallet_policy_epoch: w.wallet_policy_epoch,
            subject_op_grant_epoch: w.subject_op_grant_epoch,
            valid_until: f.now.saturating_add(3),
            ..Default::default()
        };
        if evaluate(f, w, &mut result).is_err() {
            result.deny("policy_evaluation_error");
        }
        match serde_json::to_vec(&(
            &result,
            f.agent_did,
            f.request_id,
            f.caller_kid,
            f.phase,
            f.now,
            f.operation,
            f.approved_step_ups,
        )) {
            Ok(material) => result.decision_id = identity::sha256_hex(&material),
            Err(_) => result.deny("invalid_decision"),
        }
        result
    }
}

fn labels(map: Option<&Labels>) -> Expr {
    Expr::new_set(
        map.into_iter()
            .flatten()
            .map(|(k, v)| Expr::new_string(format!("{k}={v}"))),
    )
}

// Build literals directly. Caller-controlled object keys never select a
// Cedar JSON extension or entity escape.
fn literal(v: &Value) -> Result<Expr> {
    Ok(match v {
        Value::String(s) => Expr::new_string(s.clone()),
        Value::Bool(b) => Expr::new_bool(*b),
        Value::Number(n) => Expr::new_long(n.as_i64().context("expected signed long")?),
        Value::Object(map) => Expr::new_record(
            map.iter()
                .map(|(k, v)| Ok((k.clone(), literal(v)?)))
                .collect::<Result<Vec<_>>>()?,
        )?,
        Value::Array(values) => {
            Expr::new_set(values.iter().map(literal).collect::<Result<Vec<_>>>()?)
        }
        _ => anyhow::bail!("invalid policy fact"),
    })
}

// Project exactly one complete record at a time. Never zip sets, truncate
// a batch or hold all Cedar requests in memory. The schema enforces one axis.
struct Arguments<'a> {
    base: &'a Value,
    rows: Option<(&'a str, &'a [Value])>,
}

impl<'a> Arguments<'a> {
    fn new(shape: &'a Value, op: &'a OperationFacts) -> Result<Self> {
        let base = op
            .policy_arguments
            .as_ref()
            .unwrap_or(&op.normalized_arguments);
        let mut rows = None;
        for (name, field) in shape["properties"]
            .as_object()
            .context("expected operation fields")?
        {
            if field["type"] == "array" {
                let values = op.normalized_arguments[name]
                    .as_array()
                    .context("missing collection")?;
                ensure!(
                    rows.is_none() && !values.is_empty() && values.len() <= 1024,
                    "invalid collection"
                );
                rows = Some((name.as_str(), values.as_slice()));
            }
        }
        Ok(Self { base, rows })
    }

    fn len(&self) -> usize {
        self.rows.map_or(1, |(_, values)| values.len())
    }

    fn at(&self, index: usize) -> Result<Expr> {
        let Some((name, values)) = self.rows else {
            return literal(self.base);
        };
        let mut fields = self
            .base
            .as_object()
            .context("expected operation record")?
            .iter()
            .filter(|(k, _)| k.as_str() != name)
            .map(|(k, v)| Ok((k.clone(), literal(v)?)))
            .collect::<Result<Vec<_>>>()?;
        fields.extend([
            (format!("{name}_count"), Expr::new_long(values.len() as i64)),
            (format!("{name}_index"), Expr::new_long(index as i64)),
            (format!("{name}_item"), literal(&values[index])?),
        ]);
        Ok(Expr::new_record(fields)?)
    }
}

#[derive(PartialEq)]
struct Sources {
    permit: Option<String>,
    restrictions: Vec<(String, String, String, String)>,
}

struct Compiled {
    main: PolicySet,
    obligations: PolicySet,
    clock_interval: Option<i64>,
}

// Read only direct context accesses in Cedar's expression tree. A policy
// reading the entire context may depend on now through an indirect access.
fn clock_interval(expr: &Value) -> Option<i64> {
    match expr {
        Value::Object(fields) => {
            if let Some(access) = fields.get(".")
                && access["left"]["Var"] == "context"
            {
                return match access["attr"].as_str() {
                    Some("now") => Some(1),
                    Some("hour_utc") => Some(3600),
                    Some("weekday_utc") => Some(86400),
                    _ => None,
                };
            }
            if expr["Var"] == "context" {
                return Some(1);
            }
            fields.values().filter_map(clock_interval).min()
        }
        Value::Array(items) => items.iter().filter_map(clock_interval).min(),
        _ => None,
    }
}

// Only memoize syntax. Inputs include every source byte and revision and
// the generated grant policy is verified on every call. Never cache facts,
// counters, evaluated conditions or decisions.
fn compiled(
    grant: Option<&GrantSummary>,
    adapter: &dyn CapabilityAdapter,
    policies: &[&StoredPolicy],
) -> Result<std::rc::Rc<Compiled>> {
    struct Entry {
        sources: Sources,
        sets: std::rc::Rc<Compiled>,
    }
    thread_local! {static LAST:std::cell::RefCell<Option<Entry>>=const{std::cell::RefCell::new(None)};}
    let permit = if let Some(g) = grant {
        let source = rules::permit_source(g, adapter)?;
        ensure!(
            g.permit_source == source && g.permit_digest == identity::sha256_hex(source.as_bytes()),
            "invalid grant policy pin"
        );
        // Source includes a digest of the complete reviewed target and approval flag.
        Some(source)
    } else {
        None
    };
    let sources = Sources {
        permit,
        restrictions: policies
            .iter()
            .map(|p| {
                (
                    p.policy_id.clone(),
                    p.policy_revision.clone(),
                    p.source_digest.clone(),
                    p.source.clone(),
                )
            })
            .collect(),
    };
    LAST.with_borrow_mut(|last| {
        if let Some(entry) = last
            && entry.sources == sources
        {
            return Ok(entry.sets.clone());
        }
        let mut main = match grant {
            Some(g) => rules::main_rules(g, adapter)?,
            None => PolicySet::new(),
        };
        let mut obligations = PolicySet::new();
        for p in policies {
            let rule = rules::restriction(p)?;
            match rule.effect() {
                Effect::Permit if grant.is_some() => obligations.add(rule)?,
                Effect::Forbid if grant.is_some() || rule.annotation("effect").is_none() => {
                    main.add(rule)?
                }
                _ => {}
            }
        }
        // Grant expiry is tracked separately. Only user rules can
        // impose an additional clock boundary.
        let mut interval = None;
        for rule in main.policies().chain(obligations.policies()) {
            if rule.id().to_string() != "grant" {
                let dep = clock_interval(&rule.to_json()?["conditions"]);
                interval = interval.into_iter().chain(dep).min();
            }
        }
        let sets = std::rc::Rc::new(Compiled {
            main,
            obligations,
            clock_interval: interval,
        });
        *last = Some(Entry {
            sources,
            sets: sets.clone(),
        });
        Ok(sets)
    })
}

fn evaluate(f: &RequestFacts<'_>, w: &WalletSnapshot<'_>, out: &mut LocalDecision) -> Result<()> {
    ensure!(
        matches!(f.phase, "invoke" | "request_grant"),
        "invalid evaluation phase"
    );
    ensure!(
        f.owner_approved || f.approved_step_ups.is_empty(),
        "unconfirmed approvals"
    );
    let op = f.adapter.operation();
    let mut matching = w.grants.iter().filter(|g| {
        g.wallet_scid == w.wallet_scid
            && g.agent_did == f.agent_did
            && match f.grant_id {
                Some(id) => g.id == id,
                None => g.op == op && !g.revoked && g.expires_at.is_none_or(|e| f.now < e),
            }
    });
    let review = f.phase == "request_grant";
    let Some(g) = matching.next() else {
        out.deny("no_matching_grant");
        return Ok(());
    };
    if matching.next().is_some() {
        out.deny("ambiguous_grant_selection");
        return Ok(());
    }
    out.selected_grant_id = Some(g.id.clone());
    out.grant_revision = Some(g.version);
    out.usage_version = Some(g.usage_version);
    out.evidence = Some(DecisionEvidence {
        metered: f.adapter.meta().budget_field.is_some(),
        evaluated_at: f.now,
        money: f.adapter.money_display(&f.operation.budget_unit),
        cost: f.operation.budget_amount,
        unit: f.operation.budget_unit.clone(),
        grant_unit: g.budget_unit.clone(),
        used_calls: g.used_calls,
        limit_calls: g.limit_calls,
        budget_spent: g.budget_spent,
        budget_max: g.budget_max,
        expires_at: g.expires_at,
    });
    if let Some(e) = g.expires_at {
        out.valid_until = out.valid_until.min(e);
    }
    if g.op != op {
        out.deny("operation_mismatch");
        return Ok(());
    }
    if g.revoked {
        out.deny("grant_revoked");
        out.cause = Some(super::DecisionCause::Revoked);
        return Ok(());
    }
    if g.manifest_sha256.as_deref() != f.adapter.manifest_digest() {
        out.deny("manifest_drift");
        return Ok(());
    }
    let mut policies = Vec::new();
    let mut attached = BTreeSet::new();
    for binding in &g.attachments {
        ensure!(attached.insert(binding.key()), "duplicate policy binding");
    }
    for stored in w.policies {
        let key = stored.key();
        if !attached.remove(&key) && !stored.enabled {
            continue;
        }
        ensure!(
            out.applicable_policy_revisions.insert(key),
            "duplicate policy"
        );
        policies.push(stored);
    }
    ensure!(attached.is_empty(), "missing policy binding");
    let now = chrono::DateTime::from_timestamp(f.now, 0).context("invalid time")?;
    // Grant-only review supplies a complete resource but never loads an
    // execution permit or evaluates approval/obligation rules.
    let sets = compiled((!review).then_some(g), f.adapter, &policies)?;
    let Compiled {
        main,
        obligations,
        clock_interval,
    } = sets.as_ref();
    if let Some(interval) = *clock_interval {
        let remaining = interval - f.now.rem_euclid(interval);
        out.valid_until = out.valid_until.min(f.now.saturating_add(remaining));
    }
    let shape = if review {
        f.adapter.grant_target_schema()
    } else {
        f.adapter.input_schema()
    };
    let schema = schema::action_schema(op, &shape)?;
    let resource = EntityUid::from_type_name_and_id("Grant".parse()?, g.id.parse()?);
    let arguments = Arguments::new(&shape, f.operation)?;
    let request_at = |index| -> Result<Request> {
        let ctx = CedarContext::from_pairs([
            ("wallet_scid".into(), Expr::new_string(w.wallet_scid.into())),
            ("caller_kid".into(), Expr::new_string(f.caller_kid.into())),
            (
                "app_origin".into(),
                Expr::new_string(f.app_origin.unwrap_or("").into()),
            ),
            ("now".into(), Expr::new_datetime(format_utc(f.now))),
            ("hour_utc".into(), Expr::new_long(now.hour().into())),
            (
                "weekday_utc".into(),
                Expr::new_long(now.weekday().num_days_from_monday().into()),
            ),
            ("args".into(), arguments.at(index)?),
            ("phase".into(), Expr::new_string(f.phase.into())),
            (
                "cost".into(),
                Expr::new_record([
                    (
                        "unit".into(),
                        Expr::new_string(f.operation.budget_unit.clone()),
                    ),
                    ("amount".into(), Expr::new_long(f.operation.budget_amount)),
                ])?,
            ),
            (
                "manifest_sha256".into(),
                Expr::new_string(f.adapter.manifest_digest().unwrap_or("").into()),
            ),
            (
                "approved_step_ups".into(),
                Expr::new_set(f.approved_step_ups.iter().cloned().map(Expr::new_string)),
            ),
            (
                "wallet_labels".into(),
                labels(Some(&w.settings.wallet_labels)),
            ),
            (
                "agent_labels".into(),
                labels(w.settings.agent_labels.get(f.agent_did)),
            ),
        ])?;
        Ok(Request::new(
            EntityUid::from_type_name_and_id("Agent".parse()?, f.agent_did.parse()?),
            EntityUid::from_type_name_and_id("Action".parse()?, op.parse()?),
            resource.clone(),
            ctx,
            Some(&schema),
        )?)
    };
    let mut attrs = std::collections::HashMap::from([
        ("revoked".to_string(), Expr::new_bool(g.revoked)),
        ("used_calls".into(), Expr::new_long(g.used_calls)),
        ("budget_spent".into(), Expr::new_long(g.budget_spent)),
        ("revision".into(), Expr::new_long(g.version)),
    ]);
    if let Some(v) = g.limit_calls {
        attrs.insert("limit_calls".into(), Expr::new_long(v));
    }
    if let Some(v) = g.budget_max {
        attrs.insert("budget_max".into(), Expr::new_long(v));
    }
    if let Some(v) = g.expires_at {
        attrs.insert("expires_at".into(), Expr::new_datetime(format_utc(v)));
    }
    ensure!(
        g.usage_version >= 0
            && g.usage_version.checked_add(1).is_some()
            && g.used_calls >= 0
            && g.used_calls.checked_add(1).is_some()
            && g.budget_spent >= 0
            && g.budget_spent
                .checked_add(f.operation.budget_amount)
                .is_some(),
        "invalid usage counters"
    );
    let entities = Entities::from_entities(
        [Entity::new(resource.clone(), attrs, Default::default())?],
        Some(&schema),
    )?;
    let auth = Authorizer::new();
    // Only record revisions in passes actually submitted to Cedar.
    let record = |set: &PolicySet, evaluated: &mut BTreeSet<String>| {
        evaluated.extend(
            set.policies()
                .map(|p| p.id().to_string())
                .filter(|id| out.applicable_policy_revisions.contains(id)),
        );
    };
    record(main, &mut out.evaluated_policy_revisions);
    let mut hard = BTreeMap::new();
    let mut review_reasons = BTreeMap::new();
    let mut permit = true;
    let mut denied = false;
    for index in 0..arguments.len() {
        let request = request_at(index)?;
        // A concrete Deny's reasons omit satisfied permits. Obtain that evidence
        // from the same evaluation before converting the response to diagnostics.
        let pass = auth.is_authorized_partial(&request, main, &entities);
        ensure!(
            pass.decision().is_some() && pass.nontrivial_residuals().next().is_none(),
            "incomplete Cedar evaluation"
        );
        permit &= pass
            .definitely_satisfied()
            .any(|p| p.effect() == Effect::Permit && p.id().to_string() == "grant");
        let result = pass.concretize();
        ensure!(
            result.diagnostics().errors().next().is_none(),
            "Cedar evaluation failed"
        );
        denied |= result.decision() == Decision::Deny;
        for id in result.diagnostics().reason() {
            let key = id.to_string();
            out.firing_policy_ids.insert(key.clone());
            let rule = main.policy(id).context("unknown matching rule")?;
            if rule.effect() == Effect::Forbid {
                if rule.annotation("effect") == Some("step_up") {
                    if let Some(reason) = rule.annotation("reason") {
                        review_reasons.insert(key.clone(), reason);
                    }
                    out.step_up_policy_ids.insert(key);
                } else {
                    hard.insert(key, rule.annotation("reason").unwrap_or("policy_denied"));
                }
            }
        }
    }
    if !review && !permit {
        // Explain the failed permit only after Cedar has denied it.
        out.deny(if g.expires_at.is_some_and(|e| f.now >= e) {
            "grant_expired"
        } else if g
            .pinned_kid
            .as_deref()
            .is_some_and(|kid| kid != f.caller_kid)
        {
            "grant_key_mismatch"
        } else if g.limit_calls.is_some_and(|n| g.used_calls >= n) {
            "grant_calls_exhausted"
        } else if g.budget_unit != f.operation.budget_unit {
            "grant_unit_mismatch"
        } else if g
            .budget_spent
            .checked_add(f.operation.budget_amount)
            .is_none_or(|total| g.budget_max.is_some_and(|cap| total > cap))
        {
            out.deny("grant_budget_exceeded");
            out.cause = Some(super::DecisionCause::Budget);
            return Ok(());
        } else {
            "grant_scope_mismatch"
        });
        return Ok(());
    }
    if let Some(reason) = hard.values().next() {
        out.deny(reason);
        out.cause = Some(super::DecisionCause::Policy);
        return Ok(());
    }
    if review {
        // This verdict only opens the approval queue. It never permits execution.
        out.verdict = PdpVerdict::StepUp;
        out.reason_code = "grant_review".into();
        return Ok(());
    }
    ensure!(permit, "missing grant permit");
    if denied {
        ensure!(
            !out.step_up_policy_ids.is_empty(),
            "unexplained Cedar denial"
        );
        out.verdict = PdpVerdict::StepUp;
        out.reason_code = review_reasons
            .values()
            .next()
            .copied()
            .unwrap_or("step_up")
            .into();
        return Ok(());
    }
    record(obligations, &mut out.evaluated_policy_revisions);
    let bounds = &mut out.mandatory_bounds;
    if !obligations.is_empty() {
        for index in 0..arguments.len() {
            let request = request_at(index)?;
            let second = auth.is_authorized(&request, obligations, &entities);
            ensure!(
                second.diagnostics().errors().next().is_none(),
                "Cedar obligation error"
            );
            for id in second.diagnostics().reason() {
                out.firing_policy_ids.insert(id.to_string());
                for (k, v) in obligations
                    .policy(id)
                    .context("unknown obligation")?
                    .annotations()
                {
                    if k == "reason" {
                        continue;
                    }
                    ensure!(
                        f.adapter.supported_obligations().contains(&k),
                        "unsupported obligation"
                    );
                    match k {
                        "max_response_bytes" => {
                            bounds.max_response_bytes = Some(
                                v.parse::<usize>()?
                                    .min(bounds.max_response_bytes.unwrap_or(usize::MAX)),
                            )
                        }
                        "max_artifact_ttl" => {
                            bounds.max_artifact_ttl = Some(
                                v.parse::<u64>()?
                                    .min(bounds.max_artifact_ttl.unwrap_or(u64::MAX)),
                            )
                        }
                        _ => anyhow::bail!("unsupported obligation"),
                    }
                }
            }
        }
    }
    // Preserve the obligation set for enforcement and expose the additional
    // dispatch ceilings that are already known at the instant of evaluation.
    let mut effective = bounds.clone();
    match f.adapter.meta().boundary {
        crate::providers::EnforcementBoundary::TargetEnforced { max_ttl_secs } => {
            let mut ttl = max_ttl_secs;
            if let Some(e) = g.expires_at {
                ttl = ttl.min(u64::try_from(
                    e.checked_sub(f.now).context("invalid lifetime")?,
                )?);
            }
            if let Some(max) = bounds.max_artifact_ttl {
                ttl = ttl.min(max);
            }
            ensure!(ttl > 0, "zero artifact lifetime");
            effective.max_artifact_ttl = Some(ttl);
        }
        crate::providers::EnforcementBoundary::WalletExecuted => {
            effective.max_response_bytes = Some(
                crate::providers::RESPONSE_LIMIT
                    .min(bounds.max_response_bytes.unwrap_or(usize::MAX)),
            );
        }
    }
    out.effective_bounds = Some(effective);
    out.verdict = PdpVerdict::Allow;
    out.reason_code = "allow".into();
    Ok(())
}

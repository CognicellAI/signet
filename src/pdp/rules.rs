//! Compile owner intent into disjoint Cedar sets. Only the wallet synthesizes
//! a positive permission in the main set.
use super::{MAX_POLICY_BYTES, StoredPolicy, label_token, schema};
use crate::{identity, policy::GrantSummary, providers::CapabilityAdapter};
use anyhow::{Context, Result, bail, ensure};
use cedar_policy::{Effect, Policy, PolicySet, Schema};
use serde_json::Value;

pub(crate) fn policy(id: &str, source: &str) -> Result<Policy> {
    ensure!(
        !source.is_empty() && source.len() <= MAX_POLICY_BYTES,
        "invalid policy size"
    );
    Policy::parse(Some(id.parse()?), source)
        .map_err(|e| crate::policy::authoring::Diagnostic::cedar(&e).into())
}

fn quoted(value: &str) -> String {
    cedar_policy::Expression::new_string(value.to_owned()).to_string()
}

fn guard(key: &str) -> String {
    format!("!context.approved_step_ups.contains({})", quoted(key))
}

// Compare parsed expressions. A guard buried in an OR, a comment or an
// inverted condition must not count as a required conjunct.
fn conjunct(expr: &Value, expected: &Value) -> bool {
    expr == expected
        || expr.get("&&").is_some_and(|and| {
            conjunct(&and["left"], expected) || conjunct(&and["right"], expected)
        })
}

pub(crate) fn restriction(stored: &StoredPolicy) -> Result<Policy> {
    ensure!(
        label_token(&stored.policy_id)
            && label_token(&stored.policy_revision)
            && !matches!(
                stored.policy_id.as_str(),
                "builtin" | "remote" | "grant" | "mandatory" | "threshold"
            ),
        "invalid policy identity"
    );
    ensure!(
        identity::sha256_hex(stored.source.as_bytes()) == stored.source_digest,
        "stored policy digest mismatch"
    );
    let key = stored.key();
    let rule = policy(&key, &stored.source)?;
    let mut bounds = false;
    for (k, v) in rule.annotations() {
        match k {
            "reason" => ensure!(label_token(v), "invalid reason"),
            "effect" => ensure!(
                v == "step_up" && rule.effect() == Effect::Forbid,
                "invalid restriction effect"
            ),
            "max_response_bytes" | "max_artifact_ttl" => {
                ensure!(
                    rule.effect() == Effect::Permit
                        && v.bytes().all(|b| b.is_ascii_digit())
                        && v.parse::<i64>()? > 0,
                    "invalid bound"
                );
                bounds = true;
            }
            _ => bail!("unsupported policy annotation"),
        }
    }
    ensure!(
        rule.effect() == Effect::Forbid || bounds,
        "owner rules cannot grant authority"
    );
    if rule.annotation("effect").is_some() {
        let template = policy(
            "guard",
            &format!(
                "forbid(principal,action,resource) when {{ {} }};",
                guard(&key)
            ),
        )?
        .to_json()?;
        let expected = &template["conditions"][0]["body"];
        ensure!(
            !expected.is_null()
                && rule.to_json()?["conditions"]
                    .as_array()
                    .context("missing conditions")?
                    .iter()
                    .any(|c| c["kind"] == "when" && conjunct(&c["body"], expected)),
            "missing revision-bound approval guard"
        );
    }
    Ok(rule)
}

pub(crate) fn validate_restriction(schema: &Schema, stored: &StoredPolicy) -> Result<()> {
    schema::validate(schema, &PolicySet::from_policies([restriction(stored)?])?)
}

pub(crate) fn permit_source(g: &GrantSummary, adapter: &dyn CapabilityAdapter) -> Result<String> {
    ensure!(adapter.operation() == g.op, "operation mismatch");
    adapter.validate_grant_target(&g.target)?;
    let mut conditions = vec![
        "!resource.revoked".to_owned(),
        "(if resource has limit_calls then resource.used_calls < resource.limit_calls else true)".into(),
        "(if resource has expires_at then context.now < resource.expires_at else true)".into(),
        "context.cost.amount >= 0".into(),
        "(if resource has budget_max then resource.budget_spent + context.cost.amount <= resource.budget_max else true)".into(),
        format!("context.cost.unit == {}", quoted(&g.budget_unit)),
        format!("context.wallet_scid == {}", quoted(&g.wallet_scid)),
        format!(
            "context.manifest_sha256 == {}",
            quoted(g.manifest_sha256.as_deref().unwrap_or(""))
        ),
        format!("resource.revision == {}", g.version),
    ];
    if let Some(kid) = &g.pinned_kid {
        conditions.push(format!("context.caller_kid == {}", quoted(kid)));
    }
    let input = adapter.input_schema();
    let threshold = adapter.approval_threshold(&g.target)?;
    for (field, value) in g.target.as_object().context("invalid grant scope")? {
        if threshold.is_some_and(|t| t.field == field) {
            continue;
        }
        let (arg, op) = if input["properties"].get(field).is_some() {
            (field.as_str(), "==")
        } else {
            let amount = adapter.meta().budget_field.context("unknown scope field")?;
            ensure!(field == &format!("max_{amount}"), "unknown scope field");
            conditions.push(format!(
                "context.cost.amount <= {}",
                value.as_i64().context("invalid amount cap")?
            ));
            continue;
        };
        let literal = match value {
            Value::String(s) => quoted(s),
            Value::Bool(_) => value.to_string(),
            Value::Number(n) if n.is_i64() => n.to_string(),
            _ => bail!("unsupported scope value"),
        };
        let arg = quoted(arg);
        conditions.push(format!(
            "context.args has {arg} && context.args[{arg}] {op} {literal}"
        ));
    }
    // Pin the owner-reviewed values that live on the Grant entity or in
    // generated restrictions too. Usage counters change on every reservation.
    let intent = identity::sha256_hex(&serde_json::to_vec(&(
        &g.credential_handle,
        &g.target,
        g.limit_calls,
        g.budget_max,
        g.expires_at,
        g.step_up,
        g.approval_ttl,
        &g.attachments,
    ))?);
    Ok(format!(
        r#"// Reviewed grant SHA-256 {intent}
@grant_id({})
@grant_revision("{}")
permit(principal == Agent::{}, action == Action::{}, resource == Grant::{})
when {{ {} }};"#,
        quoted(&g.id),
        g.version,
        quoted(&g.agent_did),
        quoted(&g.op),
        quoted(&g.id),
        conditions.join(" && ")
    ))
}

pub(crate) fn main_rules(g: &GrantSummary, adapter: &dyn CapabilityAdapter) -> Result<PolicySet> {
    let source = permit_source(g, adapter)?;
    ensure!(
        g.permit_source == source && identity::sha256_hex(source.as_bytes()) == g.permit_digest,
        "grant policy pin mismatch"
    );
    let mut set = PolicySet::from_policies([policy("grant", &source)?])?;
    let threshold = adapter.approval_threshold(&g.target)?.map(|t| t.amount);
    if g.step_up || threshold.is_some() {
        let key = format!("mandatory@{}", g.version);
        let condition = if g.step_up {
            "true".to_owned()
        } else {
            format!(
                "context.cost.amount > {}",
                threshold.context("missing threshold")?
            )
        };
        set.add(policy(
            &key,
            &format!(
                r#"@effect("step_up")
forbid(principal,action,resource) when {{ {condition} && {} }};"#,
                guard(&key)
            ),
        )?)?;
    }
    Ok(set)
}

#[test]
fn cedar_strings_round_trip_as_one_literal() -> Result<()> {
    let value = "O'Brien λ 🛫\n\t\\\"; forbid(principal,action,resource); //";
    let source = format!(
        "@test({}) forbid(principal,action,resource);",
        quoted(value)
    );
    assert_eq!(policy("test", &source)?.annotation("test"), Some(value));
    Ok(())
}

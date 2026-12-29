//! Typed, non-mutating owner drafts. The normal prepare/confirm path remains mandatory.
use crate::providers::CapabilityRegistry;
use anyhow::{Context, Result, ensure};
use serde::Deserialize;
use serde_json::{Value, json};

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Draft {
    Restriction {
        operation: String,
        policy_id: String,
        revision: String,
        effect: String,
        condition: String,
        operand: Option<Value>,
        bound: Option<i64>,
        unit: Option<String>,
    },
    Amount {
        operation: String,
        target: Value,
        value: String,
    },
    Threshold {
        operation: String,
        target: Value,
        value: String,
        policy_id: String,
        revision: String,
        review: bool,
    },
    Grant {
        agent_did: String,
        credential_handle: String,
        operation: String,
        target: Value,
        calls: i64,
        seconds: i64,
        budget: Option<String>,
        step_up: bool,
        attachments: Vec<crate::pdp::Binding>,
    },
}
fn units(value: &str, digits: u8) -> Result<i64> {
    let (whole, fraction) = match value.split_once('.') {
        Some((w, f)) => {
            ensure!(!f.is_empty(), "missing fractional digits");
            (w, f)
        }
        None => (value, ""),
    };
    ensure!(
        digits <= 9
            && !whole.is_empty()
            && whole.len() <= 19
            && fraction.len() <= digits as usize
            && whole
                .bytes()
                .chain(fraction.bytes())
                .all(|b| b.is_ascii_digit()),
        "invalid amount or precision"
    );
    let amount = format!(
        "{whole}{fraction}{}",
        "0".repeat(digits as usize - fraction.len())
    )
    .parse::<i64>()
    .context("amount too large")?;
    ensure!(amount > 0, "positive amount required");
    Ok(amount)
}
pub fn expand(registry: &CapabilityRegistry, draft: Draft) -> Result<Value> {
    if let Draft::Restriction {
        operation,
        policy_id,
        revision,
        effect,
        condition,
        operand,
        bound,
        unit,
    } = &draft
    {
        let adapter = registry.get(operation)?;
        let schema = adapter.input_schema();
        let mut terms = Vec::new();
        if let Some(name) = condition.strip_prefix("choice:") {
            let spec = schema["properties"].get(name).context("unknown field")?;
            let value = operand.as_ref().context("missing choice")?;
            ensure!(
                (spec["type"] == "boolean" && value.is_boolean())
                    || spec["enum"]
                        .as_array()
                        .is_some_and(|values| values.contains(value)),
                "invalid choice"
            );
            if !schema["required"]
                .as_array()
                .is_some_and(|keys| keys.iter().any(|k| k == name))
            {
                terms.push(format!("context.args has {}", json!(name)));
            }
            terms.push(format!("context.args[{}] == {}", json!(name), value));
        } else if condition == "amount" {
            ensure!(
                effect != "ask" && effect != "deny",
                "use threshold template"
            );
            let u = unit.as_deref().context("unknown unit")?;
            ensure!(
                adapter.money_display(u).is_some()
                    || adapter.budget_unit(&json!({})).is_ok_and(|v| v == u),
                "unsupported unit"
            );
            let n = operand
                .as_ref()
                .and_then(Value::as_i64)
                .filter(|n| *n >= 0)
                .context("invalid threshold")?;
            terms.push(format!("context.cost.unit == {}", json!(u)));
            terms.push(format!("context.cost.amount > {n}"));
        } else {
            ensure!(condition.is_empty(), "unknown condition");
        }
        let pin = format!("{policy_id}@{revision}");
        let (annotation, head) = match effect.as_str() {
            "ask" => {
                terms.push(format!(
                    "!context.approved_step_ups.contains({})",
                    json!(pin)
                ));
                ("@effect(\"step_up\")\n".to_owned(), "forbid")
            }
            "deny" => (String::new(), "forbid"),
            key @ ("max_response_bytes" | "max_artifact_ttl") => {
                ensure!(
                    adapter.supported_obligations().contains(&key),
                    "unsupported bound"
                );
                let n = bound
                    .filter(|v| *v > 0)
                    .context("positive bound required")?;
                (format!("@{key}(\"{n}\")\n"), "permit")
            }
            _ => anyhow::bail!("unsupported effect"),
        };
        let when = if terms.is_empty() {
            String::new()
        } else {
            format!(" when {{\n    {}\n}}", terms.join(" &&\n    "))
        };
        let source = format!(
            "{annotation}{head}(principal, action == Action::{}, resource){when};",
            json!(operation)
        );
        let policy = json!({"policy_id":policy_id,"policy_revision":revision,"enabled":false,"source":source});
        serde_json::from_value::<super::authoring::Publication>(policy.clone())?
            .validate(registry)?;
        return Ok(json!({"change":{"policy":policy}}));
    }
    let (op, target) = match &draft {
        Draft::Restriction { .. } => unreachable!(),
        Draft::Amount {
            operation, target, ..
        }
        | Draft::Threshold {
            operation, target, ..
        }
        | Draft::Grant {
            operation, target, ..
        } => (operation, target),
    };
    let adapter = registry.get(op)?;
    let unit = adapter.budget_unit(target)?;
    let money = adapter.money_display(&unit);
    if let (Some(m), Some(c)) = (&money, target.get("currency")) {
        ensure!(
            c.as_str()
                .is_some_and(|v| v.eq_ignore_ascii_case(&m.currency)),
            "currency does not match operation unit"
        );
    }
    let amount = |v: &str| units(v, money.as_ref().map_or(0, |m| m.digits));
    match draft {
        Draft::Restriction { .. } => unreachable!(),
        Draft::Amount { value, .. } => Ok(json!({"amount":amount(&value)?,"unit":unit})),
        Draft::Threshold {
            operation,
            value,
            policy_id,
            revision,
            review,
            ..
        } => {
            let limit = amount(&value)?;
            let pin = format!("{policy_id}@{revision}");
            let source = threshold_source(&operation, &unit, &pin, limit, review);
            let policy = json!({"policy_id":policy_id,"policy_revision":revision,"enabled":false,"source":source});
            serde_json::from_value::<super::authoring::Publication>(policy.clone())?
                .validate(registry)?;
            Ok(
                json!({"change":{"policy":policy},"threshold":{"above":limit,"unit":unit,"effect":if review{"step_up"}else{"deny"},"pin":pin}}),
            )
        }
        Draft::Grant {
            agent_did,
            credential_handle,
            operation,
            target,
            calls,
            seconds,
            budget,
            step_up,
            attachments,
        } => {
            ensure!(calls > 0 && seconds > 0, "positive limits required");
            let expiry = crate::identity::now()
                .checked_add(seconds)
                .context("invalid expiry")?;
            let budget = budget.as_deref().map(amount).transpose()?;
            let grant = json!({"agent_did":agent_did,"credential_handle":credential_handle,"op":operation,"target":target,"limit_calls":calls,"expires_at":expiry,"budget_max":budget,"step_up":step_up,"attachments":attachments});
            serde_json::from_value::<super::NewGrant>(grant.clone())?;
            Ok(json!({"change":{"grant":grant},"unit":unit}))
        }
    }
}
fn threshold_source(operation: &str, unit: &str, pin: &str, limit: i64, review: bool) -> String {
    let annotation = if review { "@effect(\"step_up\")\n" } else { "" };
    let guard = if review {
        format!(" && !context.approved_step_ups.contains({})", json!(pin))
    } else {
        String::new()
    };
    let source = format!(
        "{annotation}forbid(principal, action == Action::{}, resource) when {{ context.cost.unit == {} && context.cost.amount > {limit}{guard} }};",
        json!(operation),
        json!(unit)
    );
    source
}

/// Only exact compiler output can substantiate a numeric boundary. Never
/// extrapolate from a simulation or infer the meaning of arbitrary Cedar.
pub(crate) fn review_facts(
    grant: &super::GrantSummary,
    policies: &[crate::pdp::StoredPolicy],
    previous: &[super::GrantSummary],
    now: i64,
) -> Value {
    let unit = &grant.budget_unit;
    let mut thresholds = Vec::new();
    let mut other = Vec::new();
    let mut wide = Vec::new();
    for p in policies {
        let pin = format!("{}@{}", p.policy_id, p.policy_revision);
        if p.enabled {
            wide.push(pin.clone());
        }
        if !p.enabled && !grant.attachments.iter().any(|b| b.key() == pin) {
            continue;
        }
        let limit = p
            .source
            .split_once("context.cost.amount > ")
            .and_then(|(_, s)| s.split_whitespace().next())
            .and_then(|n| n.parse::<i64>().ok())
            .filter(|n| *n > 0);
        if let Some(n) = limit
            && let Some(ask) = [true, false]
                .into_iter()
                .find(|a| p.source == threshold_source(&grant.op, unit, &pin, n, *a))
        {
            thresholds.push(json!({"revision":pin,"above":n,"unit":unit,"effect":if ask{"step_up"}else{"deny"}}));
        } else {
            other.push(pin)
        }
    }
    let related = previous
        .iter()
        .filter(|g| {
            g.agent_did == grant.agent_did
                && g.op == grant.op
                && !g.revoked
                && g.expires_at.is_none_or(|t| t > now)
        })
        .map(|g| &g.id)
        .collect::<Vec<_>>();
    json!({"template_bounds":thresholds,"additional_rules":other,"wallet_wide":wide,"potential_overlap":related,"always_ask":grant.step_up})
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn exact_units() {
        assert_eq!(units("25.01", 2).unwrap(), 2501);
        assert_eq!(units("25", 0).unwrap(), 25);
        for v in [
            "0",
            "-1",
            "+1",
            "1.001",
            "1.",
            "1e2",
            " 1",
            "9999999999999999999",
        ] {
            assert!(units(v, 2).is_err());
        }
    }
    #[test]
    fn template_compiles_and_pins() {
        let mut registry = CapabilityRegistry::default_registry();
        registry.register_manifest(
            crate::providers::declarative::DeclarativeAdapter::parse(include_bytes!(
                "../../tests/fixtures/packs/stripe/stripe.refund.create.v1.json"
            ))
            .unwrap(),
        );
        let draft = Draft::Threshold {
            operation: "stripe.refund.create.v1".into(),
            target: json!({"currency":"usd","max_amount_cents":5000}),
            value: "25.00".into(),
            policy_id: "review".into(),
            revision: "1".into(),
            review: true,
        };
        let result = expand(&registry, draft).unwrap();
        assert_eq!(result["threshold"]["above"], 2500);
        assert!(
            result["change"]["policy"]["source"]
                .as_str()
                .unwrap()
                .contains("review@1")
        );
    }
}

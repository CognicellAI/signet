//! A closed, fixed set of fixture policies. No untrusted policy loading or wallet I/O.
#[path = "cedar/schema.rs"]
mod schema;
use cedar_policy::{
    Authorizer, Context, Decision, Effect, Entities, EntityUid, PolicySet, Request, Schema,
};
use serde_json::{Value, json};
use signet_pdp_prototype::{benchmark, purchase};
use std::collections::BTreeSet;
const OP: &str = "commerce.purchase.v1";
const GRANT: &str = r#"
@grant_id("grt_01")
@grant_revision("1")
permit(principal == Agent::"agent-a", action == Action::"commerce.purchase.v1", resource == Grant::"grt_01")
when {
 !resource.revoked &&
 context.caller_kid == "key-1" &&
 context.manifest_sha256 == "pin" &&
 context.args.supplier == "Supplier X" &&
 context.cost.unit == "USD_CENTS" &&
 context.cost.amount >= 0 &&
 resource.budget_spent + context.cost.amount <= 100000 &&
 resource.used_calls < 20 &&
 context.now < datetime("2027-01-01T00:00:00Z")
};"#;
const REVIEW: &str = r#"
@effect("step_up")
@reason("over_250_usd")
forbid(principal, action == Action::"commerce.purchase.v1", resource)
when {context.cost.amount > 25000 && !context.approved_step_ups.contains("review@3")};"#;
const CAP: &str = r#"
@max_response_bytes("65536")
permit(principal, action == Action::"commerce.purchase.v1", resource)
when {context.cost.amount > 10000};"#;

#[derive(Debug, PartialEq, Eq)]
enum Verdict {
    Deny,
    StepUp(BTreeSet<String>),
    Allow(Option<u64>),
}
struct Probe {
    schema: Schema,
    main: PolicySet,
    obligations: PolicySet,
    supported: &'static str,
}
impl Probe {
    fn new(extra: &str, bounds: &str, supported: &'static str) -> Self {
        let schema = schema::schema(
            OP,
            &json!({"type":"object","additionalProperties":false,"properties":{"supplier":{"type":"string"}},"required":["supplier"]}),
        );
        let mut main = PolicySet::new();
        for (id, source) in [
            ("grt_01", GRANT),
            ("review@3", REVIEW),
            ("additional@1", extra),
        ] {
            if !source.is_empty() {
                main.add(cedar_policy::Policy::parse(Some(id.parse().unwrap()), source).unwrap())
                    .unwrap();
            }
        }
        let obligations: PolicySet = bounds.parse().unwrap();
        for set in [&main, &obligations] {
            assert!(schema::validates(&schema, set));
        }
        assert_eq!(
            main.policies()
                .filter(|p| p.effect() == Effect::Permit)
                .count(),
            1
        );
        assert!(obligations.policies().all(|p| p.effect() == Effect::Permit));
        Self {
            schema,
            main,
            obligations,
            supported,
        }
    }

    fn evaluate(&self, input: &Value) -> Verdict {
        use Verdict::*;
        let action: EntityUid = format!(r#"Action::"{OP}""#).parse().unwrap();
        let Ok(ctx) =
            Context::from_json_value(input["context"].clone(), Some((&self.schema, &action)))
        else {
            return Deny;
        };
        let request = Request::new(
            EntityUid::from_type_name_and_id(
                "Agent".parse().unwrap(),
                input["agent"].as_str().unwrap().parse().unwrap(),
            ),
            action,
            EntityUid::from_type_name_and_id(
                "Grant".parse().unwrap(),
                input["grant"].as_str().unwrap().parse().unwrap(),
            ),
            ctx,
            Some(&self.schema),
        )
        .unwrap();
        let entities=Entities::from_json_value(json!([{
            "uid":{"type":"Grant","id":input["grant"]},"attrs":{"revoked":input["revoked"],"budget_spent":input["budget_spent"],"used_calls":input["used_calls"]},"parents":[]
        }]),Some(&self.schema)).unwrap();
        let auth = Authorizer::new();
        // Ordinary Deny reasons expose only forbids. Preserve the grant match from this same pass.
        let pass = auth.is_authorized_partial(&request, &self.main, &entities);
        if pass.decision().is_none() || pass.nontrivial_residuals().next().is_some() {
            return Deny;
        }
        let permitted = pass
            .definitely_satisfied()
            .any(|p| p.effect() == Effect::Permit);
        let first = pass.concretize();
        if first.diagnostics().errors().next().is_some() || !permitted {
            return Deny;
        }
        if first.decision() == Decision::Deny {
            let mut reviews = BTreeSet::new();
            for id in first.diagnostics().reason() {
                if self.main.annotation(id, "effect") != Some("step_up") {
                    return Deny;
                }
                reviews.insert(id.to_string());
            }
            return if reviews.is_empty() {
                Deny
            } else {
                StepUp(reviews)
            };
        }
        let second = auth.is_authorized(&request, &self.obligations, &entities);
        if second.diagnostics().errors().next().is_some() {
            return Deny;
        }
        let mut bound = None;
        for id in second.diagnostics().reason() {
            let policy = self.obligations.policy(id).unwrap();
            for (key, value) in policy.annotations() {
                if key != self.supported {
                    return Deny;
                }
                let Ok(n) = value.parse::<u64>() else {
                    return Deny;
                };
                if n == 0 {
                    return Deny;
                }
                bound = Some(bound.unwrap_or(n).min(n));
            }
        }
        Allow(bound)
    }
}

pub fn main() {
    let probe = Probe::new("", CAP, "max_response_bytes");
    assert_eq!(
        probe.evaluate(&purchase(15000)),
        Verdict::Allow(Some(65536))
    );
    if std::env::args().any(|a| a == "--verify") {
        schema::verify_adapters();
    } else {
        benchmark(|input| probe.evaluate(input));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Verdict::*;
    const BYTES: &str = "max_response_bytes";
    const TTL: &str = "max_artifact_ttl";
    fn review(ids: &[&str]) -> Verdict {
        StepUp(ids.iter().map(|s| s.to_string()).collect())
    }
    #[test]
    fn grants_and_boundaries() {
        let p = Probe::new("", CAP, BYTES);
        for (amount, expected) in [
            (10000, Allow(None)),
            (10001, Allow(Some(65536))),
            (25000, Allow(Some(65536))),
            (25001, review(&["review@3"])),
            (60000, review(&["review@3"])),
            (60001, Deny),
            (70000, Deny),
            (i64::MAX, Deny),
            (-1, Deny),
        ] {
            assert_eq!(p.evaluate(&purchase(amount)), expected, "cost {amount}");
        }
        for (path, replacement) in [
            ("/agent", json!("other")),
            ("/grant", json!("other")),
            ("/revoked", json!(true)),
            ("/used_calls", json!(20)),
            ("/context/caller_kid", json!("other")),
            ("/context/manifest_sha256", json!("other")),
            ("/context/cost/unit", json!("EUR_CENTS")),
            ("/context/args/supplier", json!("Supplier Y")),
            ("/context/now", json!("2027-01-01T00:00:00Z")),
        ] {
            let mut input = purchase(30000);
            *input.pointer_mut(path).unwrap() = replacement;
            assert_eq!(p.evaluate(&input), Deny, "{path}");
        }
    }

    #[test]
    fn confirmation_only_satisfies_bound_revisions() {
        let first = Probe::new("", CAP, BYTES);
        let mut input = purchase(30000);
        assert_eq!(first.evaluate(&input), review(&["review@3"]));
        input["context"]["approved_step_ups"] = json!(["review@2"]);
        assert_eq!(first.evaluate(&input), review(&["review@3"]));
        input["context"]["approved_step_ups"] = json!(["review@3"]);
        assert_eq!(first.evaluate(&input), Allow(Some(65536)));
        let revised = Probe::new(&REVIEW.replace("review@3", "additional@1"), CAP, BYTES);
        assert_eq!(revised.evaluate(&input), review(&["additional@1"]));
        input["context"]["approved_step_ups"] = json!([]);
        assert_eq!(
            revised.evaluate(&input),
            review(&["review@3", "additional@1"])
        );
    }

    #[test]
    fn hard_forbid_wins() {
        let p = Probe::new("forbid(principal,action,resource);", CAP, BYTES);
        // Below the review threshold the grant would allow immediately.
        assert_eq!(p.evaluate(&purchase(15000)), Deny);
        let mut input = purchase(30000);
        assert_eq!(p.evaluate(&input), Deny);
        input["context"]["approved_step_ups"] = json!(["review@3", "additional@1"]);
        assert_eq!(p.evaluate(&input), Deny);
    }

    #[test]
    fn erroneous_forbid_cannot_be_skipped() {
        // Force a diagnostic in a restriction while the grant independently
        // succeeds. Overflow in the grant alone would deny even without
        // checking diagnostics, and would miss a skip-on-error regression.
        let rule = r#"forbid(principal, action == Action::"commerce.purchase.v1", resource)
                      when { context.cost.amount + 9223372036854775807 > 0 };"#;
        let p = Probe::new(rule, CAP, BYTES);
        assert_eq!(p.evaluate(&purchase(15000)), Deny);
        let mut request = purchase(30000);
        assert_eq!(p.evaluate(&request), Deny);
        request["context"]["approved_step_ups"] = json!(["review@3"]);
        assert_eq!(p.evaluate(&request), Deny);
    }

    #[test]
    fn obligation_intersection_and_fail_closed() {
        for key in [BYTES, TTL] {
            let bounds = format!("{CAP}\n{}", CAP.replace("65536", "300")).replace(BYTES, key);
            let p = Probe::new("", &bounds, key);
            assert_eq!(p.evaluate(&purchase(15000)), Allow(Some(300)));
            assert_eq!(p.evaluate(&purchase(10000)), Allow(None));
            assert_eq!(p.evaluate(&purchase(70000)), Deny);
            // A matched bound-only permit must never restore a revoked grant.
            let mut revoked = purchase(15000);
            revoked["revoked"] = json!(true);
            assert_eq!(p.evaluate(&revoked), Deny);
            assert_eq!(
                Probe::new("", &bounds, "unsupported").evaluate(&purchase(15000)),
                Deny
            );
        }
        let overflow = CAP.replace(
            "context.cost.amount >",
            "context.cost.amount + 9223372036854775807 >",
        );
        assert_eq!(
            Probe::new("", &overflow, BYTES).evaluate(&purchase(15000)),
            Deny
        );
    }
    #[test]
    fn generated_schemas() {
        schema::verify_adapters();
    }
}

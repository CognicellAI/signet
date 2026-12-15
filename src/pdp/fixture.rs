use super::*;
use crate::{
    policy::{GrantSummary, NewGrant},
    providers::{CapabilityAdapter, OperationFacts, declarative::DeclarativeAdapter},
};

const NOW: i64 = 1_797_206_400;
pub(super) const END: i64 = 1_798_761_600;
const DID: &str = "did:webvh:test:agent.example";
const REVIEW: &str = r#"@effect("step_up") @reason("over_250_usd")
forbid(principal,action == Action::"commerce.purchase.v1",resource)
when {context.cost.amount > 25000 && !context.approved_step_ups.contains("pol_over_250@rev3")};"#;
pub(super) const CAP: &str = r#"@max_response_bytes("65536")
permit(principal,action == Action::"commerce.purchase.v1",resource)
when { context.cost.amount > 10000 };"#;

pub(super) fn rule(id: &str, rev: &str, source: &str) -> StoredPolicy {
    StoredPolicy {
        policy_id: id.into(),
        policy_revision: rev.into(),
        source: source.into(),
        source_digest: identity::sha256_hex(source.as_bytes()),
        enabled: true,
        created_at: NOW,
        updated_at: NOW,
    }
}

pub(super) struct Case {
    pub(super) adapter: DeclarativeAdapter,
    pub(super) grants: Vec<GrantSummary>,
    pub(super) policies: Vec<StoredPolicy>,
    pub(super) approved: BTreeSet<String>,
    pub(super) now: i64,
    pub(super) explicit: bool,
}

impl Case {
    pub(super) fn new(adapter: DeclarativeAdapter, target: Value) -> Result<Self> {
        let new = NewGrant {
            agent_did: DID.into(),
            pinned_kid: Some("key".into()),
            op: adapter.operation().into(),
            credential_handle: "owner".into(),
            target,
            limit_calls: Some(20),
            budget_max: adapter.meta().budget_field.map(|_| 100000),
            step_up: false,
            approval_ttl: 60,
            expires_at: Some(END),
            attachments: vec![],
        };
        let mut grant = GrantSummary::synthesize("wallet", "grt_01".into(), &new, &adapter)?;
        grant.used_calls = 4;
        grant.budget_spent = 40000;
        Ok(Self {
            adapter,
            grants: vec![grant],
            policies: vec![],
            approved: BTreeSet::new(),
            now: NOW,
            explicit: true,
        })
    }

    pub(super) fn commerce() -> Result<Self> {
        let mut doc: Value =
            serde_json::from_str(include_str!("../../packs/slack/slack.chat.post.v1.json"))?;
        doc["operation"] = json!("commerce.purchase.v1");
        doc["provider"] = json!("commerce");
        doc["origin"] = json!("https://commerce.example");
        doc["path_template"] = json!("/purchase");
        doc["budget_field"] = json!("amount");
        doc["budget_unit"] = json!("USD_CENTS");
        doc["required_scope_fields"] = json!(["supplier"]);
        doc["input_schema"] = json!({"type":"object","additionalProperties":false,
            "properties":{"supplier":{"type":"string"},"amount":{"type":"integer","minimum":1}},
            "required":["supplier","amount"]});
        doc["param_bindings"] = json!({"supplier":{"in":"form"},"amount":{"in":"form"}});
        doc["target_ref_template"] = json!("commerce:supplier:{supplier}");
        let mut case = Self::new(
            DeclarativeAdapter::parse(&serde_json::to_vec(&doc)?)?,
            json!({"supplier":"Supplier X"}),
        )?;
        let mut review = rule("pol_over_250", "rev3", REVIEW);
        review.enabled = false;
        case.grants[0].attachments.push(Binding {
            policy_id: review.policy_id.clone(),
            policy_revision: review.policy_revision.clone(),
        });
        case.grants[0].compile_permit(&case.adapter)?;
        case.policies = vec![review, rule("pol_cap_response", "rev1", CAP)];
        let schema = schema::action_schema(case.adapter.operation(), &case.adapter.input_schema())?;
        for policy in &case.policies {
            rules::validate_restriction(&schema, policy)?;
        }
        Ok(case)
    }

    pub(super) fn purchase(&self, amount: i64) -> OperationFacts {
        self.adapter
            .extract_facts(&json!({"supplier":"Supplier X","amount":amount}))
            .unwrap()
    }

    pub(super) fn run(&self, operation: &OperationFacts) -> LocalDecision {
        let f = RequestFacts {
            adapter: &self.adapter,
            operation,
            agent_did: DID,
            caller_kid: "key",
            app_origin: None,
            phase: "invoke",
            request_id: "example",
            digest: "digest",
            now: self.now,
            grant_id: self.explicit.then_some("grt_01"),
            owner_approved: !self.approved.is_empty(),
            approved_step_ups: &self.approved,
        };
        let w = WalletSnapshot {
            wallet_scid: "wallet",
            settings: &Default::default(),
            policies: &self.policies,
            grants: &self.grants,
            wallet_policy_epoch: 1,
            subject_op_grant_epoch: 2,
        };
        CedarPdp.evaluate(&f, &w)
    }
}

/// Construct the same normalized USD 150 purchase used by the decision vectors.
/// The timer includes the complete production decision, including pin validation.
#[cfg(feature = "pdp-bench")]
pub fn purchase_benchmark() -> Result<impl Fn() -> LocalDecision> {
    let case = Case::commerce()?;
    let op = case.purchase(15000);
    let evaluate = move || case.run(std::hint::black_box(&op));
    let decision = evaluate();
    ensure!(
        decision.verdict == PdpVerdict::Allow
            && decision.mandatory_bounds.max_response_bytes == Some(65536),
        "unexpected purchase decision"
    );
    Ok(evaluate)
}

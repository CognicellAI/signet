use super::*;
use crate::{
    policy::{GrantSummary, NewGrant},
    providers::{CapabilityAdapter, CapabilityRegistry},
};

pub const MAX_SIMULATION_INPUT_BYTES: usize = 64 * 1024;

#[derive(Debug, Serialize)]
pub struct PolicySimulation {
    #[serde(flatten)]
    pub decision: LocalDecision,
    pub authzen_skipped: bool,
}

pub(crate) fn sample_input(
    wallet_scid: &str,
    settings: &PolicySettings,
    adapter: &dyn CapabilityAdapter,
    args: Option<Value>,
) -> Result<Value> {
    let op = adapter.operation();
    let now = identity::now();
    let agent = "did:webvh:example:agent.example";
    let args = args
        .or_else(|| adapter.sample_arguments())
        .with_context(|| {
            format!("provide example invocation arguments with --args FILE for {op}")
        })?;
    let operation = adapter
        .extract_facts(&args)
        .context("invalid sample arguments")?;
    let target = adapter.invocation_target(&args)?;
    let sample = json!({
        "subject":{"agent_did":agent,"caller_kid":format!("{agent}#authentication"),"app_origin":"https://app.example"},
        "action":{"op":op,"provider":adapter.provider_kind(),"enforcement_boundary":adapter.meta().boundary,"manifest_sha256":adapter.manifest_digest()},
        "resource":{"args":args,"target_ref":operation.target_ref,"budget_amount":operation.budget_amount,"budget_unit":operation.budget_unit,"grant_target":target},
        "grant":{"grant_id":"sample-grant","op":op,"manifest_sha256":adapter.manifest_digest(),"agent_did":agent,"limit_calls":10,"used_calls":0,"budget_spent":0,
            "budget_max":null,"expires_at":now+3600,"step_up":false,"attachments":[]},
        "context":{"occurred_at":now,"wallet_scid":wallet_scid,"wallet_labels":settings.wallet_labels,
            "agent_labels":settings.agent_labels.get(agent),"approved_step_ups":[]}
    });
    ensure!(
        serde_json::to_vec_pretty(&sample)?.len() <= MAX_SIMULATION_INPUT_BYTES,
        "sample input exceeds 64 KiB"
    );
    Ok(sample)
}

pub async fn simulate(
    registry: &CapabilityRegistry,
    settings: &PolicySettings,
    installed: &[StoredPolicy],
    input: &Value,
    source: Option<String>,
) -> Result<PolicySimulation> {
    let raw = serde_json::to_vec(input)?;
    ensure!(
        raw.len() <= MAX_SIMULATION_INPUT_BYTES,
        "policy input exceeds 64 KiB"
    );
    let op = input["action"]["op"]
        .as_str()
        .context("missing operation")?;
    let adapter = registry.get(op)?.as_ref();
    if let Some(pin) = input["action"].get("manifest_sha256") {
        let supplied: Option<String> = serde_json::from_value(pin.clone())?;
        ensure!(
            supplied.as_deref() == adapter.manifest_digest(),
            "action manifest does not match installed adapter"
        );
    }
    let operation = adapter.extract_facts(&input["resource"]["args"])?;
    let context = &input["context"];
    let scid = context["wallet_scid"].as_str().context("missing wallet")?;
    let subject = &input["subject"];
    let did = subject["agent_did"].as_str().context("missing agent")?;
    let make_grant = |g: &Value| -> Result<GrantSummary> {
        // Only omitted fields inherit the sample defaults. Supplied values
        // must have their declared types, including revocation and revisions.
        let grant_op = match g.get("op") {
            Some(value) => value.as_str().context("invalid grant operation")?,
            None => op,
        };
        let grant_adapter = registry.get(grant_op)?.as_ref();
        let grant_scid = match g.get("wallet_scid") {
            Some(value) => value.as_str().context("invalid wallet SCID")?,
            None => scid,
        };
        let new = NewGrant {
            attachments: serde_json::from_value(g["attachments"].clone())?,
            agent_did: g["agent_did"]
                .as_str()
                .context("missing grant agent")?
                .into(),
            credential_handle: "simulation".into(),
            op: grant_op.into(),
            target: g
                .get("target")
                .unwrap_or(&input["resource"]["grant_target"])
                .clone(),
            limit_calls: g["limit_calls"].as_i64().context("missing limit")?,
            budget_max: serde_json::from_value(g["budget_max"].clone())?,
            pinned_kid: serde_json::from_value(g["pinned_kid"].clone())?,
            expires_at: g["expires_at"].as_i64().context("missing expiry")?,
            approval_ttl: 300,
            step_up: g["step_up"].as_bool().context("missing approval flag")?,
        };
        let mut grant = GrantSummary::synthesize(
            grant_scid,
            g["grant_id"].as_str().context("missing grant")?.into(),
            &new,
            grant_adapter,
        )?;
        grant.used_calls = g["used_calls"].as_i64().context("missing usage")?;
        grant.budget_spent = g["budget_spent"].as_i64().context("missing spend")?;
        grant.revoked = g
            .get("revoked")
            .map(|v| v.as_bool().context("invalid revocation"))
            .transpose()?
            .unwrap_or(false);
        grant.version = g
            .get("version")
            .map(|v| v.as_i64().context("invalid version"))
            .transpose()?
            .unwrap_or(1);
        grant.usage_version = g
            .get("usage_version")
            .map(|v| v.as_i64().context("invalid usage_version"))
            .transpose()?
            .unwrap_or(0);
        ensure!(
            grant.version > 0
                && grant.usage_version >= 0
                && grant.used_calls >= 0
                && grant.budget_spent >= 0,
            "invalid grant counters"
        );
        if let Some(unit) = g.get("budget_unit") {
            grant.budget_unit = unit.as_str().context("invalid budget unit")?.into();
        }
        if grant.version != 1 || g.get("budget_unit").is_some() {
            grant.compile_permit(grant_adapter)?;
        }
        if let Some(pin) = g.get("manifest_sha256") {
            grant.manifest_sha256 = serde_json::from_value(pin.clone())?;
        }
        Ok(grant)
    };
    let grants = match input.get("grants") {
        Some(rows) => rows
            .as_array()
            .context("grants must be an array")?
            .iter()
            .map(make_grant)
            .collect::<Result<Vec<_>>>()?,
        None => vec![make_grant(&input["grant"])?],
    };
    let grant_id = match input["action"].get("grant_id") {
        Some(id) if id.is_null() => None,
        Some(id) => Some(id.as_str().context("invalid grant selector")?),
        None if input.get("grants").is_some() => None,
        None => Some(grants[0].id.as_str()),
    };
    let mut policies = installed.to_vec();
    if let Some(source) = source {
        let digest = identity::sha256_hex(source.as_bytes());
        let draft = StoredPolicy {
            policy_id: input["draft"]["policy_id"]
                .as_str()
                .unwrap_or("draft")
                .into(),
            policy_revision: input["draft"]["policy_revision"]
                .as_str()
                .unwrap_or("1")
                .into(),
            source,
            source_digest: digest,
            enabled: true,
            created_at: 0,
            updated_at: 0,
        };
        rules::validate_restriction(&schema::registry_schema(registry)?, &draft)?;
        // Simulate publication. Old revisions remain available to attached grants.
        for existing in &mut policies {
            if existing.policy_id == draft.policy_id {
                ensure!(
                    existing.policy_revision != draft.policy_revision
                        || existing.source == draft.source,
                    "immutable policy revision"
                );
                existing.enabled = false;
            }
        }
        policies.retain(|p| p.key() != draft.key());
        policies.push(draft);
    }
    let mut settings = settings.clone();
    settings.wallet_labels = serde_json::from_value(context["wallet_labels"].clone())?;
    if !context["agent_labels"].is_null() {
        settings.agent_labels.insert(
            did.into(),
            serde_json::from_value(context["agent_labels"].clone())?,
        );
    }
    let approvals: BTreeSet<String> = serde_json::from_value(context["approved_step_ups"].clone())?;
    let facts = RequestFacts {
        adapter,
        operation: &operation,
        agent_did: did,
        caller_kid: subject["caller_kid"].as_str().context("missing key")?,
        app_origin: subject["app_origin"].as_str(),
        phase: "invoke",
        request_id: "simulation",
        digest: &identity::sha256_hex(&raw),
        now: context["occurred_at"].as_i64().context("missing time")?,
        grant_id,
        owner_approved: !approvals.is_empty(),
        approved_step_ups: &approvals,
    };
    let snapshot = WalletSnapshot {
        wallet_scid: scid,
        settings: &settings,
        policies: &policies,
        grants: &grants,
        wallet_policy_epoch: 0,
        subject_op_grant_epoch: 0,
    };
    Ok(PolicySimulation {
        decision: CedarPdp.evaluate(&facts, &snapshot),
        authzen_skipped: settings.authzen.is_some(),
    })
}

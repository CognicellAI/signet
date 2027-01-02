//! ADR-0019. Pure Cedar decisions and an optional, strictly post-Allow veto.
mod cedar;
pub(crate) mod rules;
pub(crate) mod schema;
mod simulation;
use crate::{
    custody::CustodyBackend,
    http_auth::https_url,
    identity,
    providers::{EgressClient, bounded_json},
    telemetry::{
        Attr, AuditFields, ConnectionEventDraft, SpanRecord, TelemetrySink, TraceContext,
        now_unix_ns,
    },
};
use anyhow::{Context, Result, ensure};
pub use cedar::{CedarPdp, PolicyDecisionPoint, RequestFacts, WalletSnapshot};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
pub(crate) use simulation::sample_input;
pub use simulation::{MAX_SIMULATION_INPUT_BYTES, PolicySimulation, simulate};
use std::{
    collections::{BTreeMap, BTreeSet},
    time::Duration,
};
use url::Url;
pub const MAX_POLICY_BYTES: usize = 16_384;

pub type Labels = BTreeMap<String, String>;

pub(crate) fn label_token(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
}

pub(crate) fn validate_labels(labels: &Labels) -> Result<()> {
    ensure!(
        labels.len() <= 16 && labels.iter().all(|(k, v)| label_token(k) && label_token(v)),
        "invalid policy labels"
    );
    Ok(())
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct PolicySettings {
    pub wallet_labels: Labels,
    pub agent_labels: BTreeMap<String, Labels>,
    pub authzen: Option<AuthZenSettings>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AuthZenSettings {
    pub pdp_url: Url,
    pub access_evaluation_endpoint: Url,
    pub discover: bool,
    pub credential_handle: Option<String>,
}

impl AuthZenSettings {
    pub(crate) fn validate(&self) -> Result<()> {
        let base = https_url(self.pdp_url.as_str())?;
        let endpoint = https_url(self.access_evaluation_endpoint.as_str())?;
        ensure!(
            base.query().is_none()
                && endpoint.query().is_none()
                && base.origin() == endpoint.origin()
                && (self.discover || explicit_endpoint(&base)? == endpoint),
            "AuthZEN endpoint must share the configured HTTPS origin"
        );
        ensure!(
            self.credential_handle.as_deref().is_none_or(label_token),
            "invalid AuthZEN credential handle"
        );
        Ok(())
    }
}

/// Verify transport and the configured route before activating a restored
/// wallet. OPTIONS carries no decision input and cannot authorize a request.
pub(crate) async fn reconnect_authzen(
    remote: &AuthZenSettings,
    egress: &EgressClient,
    custody: &dyn CustodyBackend,
) -> Result<()> {
    remote.validate()?;
    let endpoint = authzen_endpoint(egress, &remote.pdp_url, remote.discover).await?;
    ensure!(
        endpoint == remote.access_evaluation_endpoint,
        "AuthZEN evaluation endpoint changed"
    );
    let mut request = egress
        .client()
        .request(reqwest::Method::OPTIONS, endpoint)
        .timeout(Duration::from_secs(2))
        .build()?;
    if let Some(handle) = &remote.credential_handle {
        custody
            .inject_http_auth(handle, "authzen", "bearer", &mut request, egress)
            .await?;
    }
    let response = egress.send(request).await?;
    let allow = response.headers().get_all(reqwest::header::ALLOW);
    let post = allow.iter().any(|v| {
        v.to_str()
            .is_ok_and(|s| s.split(',').any(|m| m.trim() == "POST"))
    });
    // POST-only routers commonly reject OPTIONS with 405 and Allow: POST.
    ensure!(
        (response.status().is_success() && (allow.iter().next().is_none() || post))
            || (response.status() == reqwest::StatusCode::METHOD_NOT_ALLOWED && post),
        "AuthZEN evaluation route unavailable"
    );
    Ok(())
}

fn explicit_endpoint(base: &Url) -> Result<Url> {
    Ok(Url::parse(&format!(
        "{}/access/v1/evaluation",
        base.as_str().trim_end_matches('/')
    ))?)
}

pub(crate) async fn authzen_endpoint(
    egress: &EgressClient,
    base: &Url,
    discover: bool,
) -> Result<Url> {
    let base = https_url(base.as_str())?;
    ensure!(
        base.query().is_none(),
        "AuthZEN identifier cannot include a query"
    );
    if !discover {
        return explicit_endpoint(&base);
    }
    let mut metadata_url = base.clone();
    let tenant = base.path().trim_end_matches('/');
    metadata_url.set_path(&format!("/.well-known/authzen-configuration{tenant}"));
    let request = egress
        .client()
        .get(metadata_url)
        .timeout(Duration::from_secs(2))
        .build()?;
    let response = egress.send(request).await?;
    ensure!(response.status() == 200, "AuthZEN metadata unavailable");
    let metadata = bounded_json(response).await?;
    let issuer = https_url(
        metadata["policy_decision_point"]
            .as_str()
            .context("missing AuthZEN PDP identifier")?,
    )?;
    ensure!(issuer == base, "AuthZEN metadata identifies another PDP");
    let endpoint = https_url(
        metadata["access_evaluation_endpoint"]
            .as_str()
            .context("missing AuthZEN evaluation endpoint")?,
    )?;
    ensure!(
        endpoint.origin() == base.origin() && endpoint.query().is_none(),
        "AuthZEN metadata endpoint is outside the configured origin"
    );
    Ok(endpoint)
}

#[derive(Debug, Clone, Serialize, serde::Deserialize)]
pub struct StoredPolicy {
    pub policy_id: String,
    pub policy_revision: String,
    pub source: String,
    pub source_digest: String,
    pub enabled: bool,
    pub created_at: i64,
    pub updated_at: i64,
}

impl StoredPolicy {
    pub fn key(&self) -> String {
        format!("{}@{}", self.policy_id, self.policy_revision)
    }
}
#[derive(Debug, Clone, PartialEq, Eq, Ord, PartialOrd, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Binding {
    pub policy_id: String,
    pub policy_revision: String,
}
impl Binding {
    pub fn key(&self) -> String {
        format!("{}@{}", self.policy_id, self.policy_revision)
    }
}
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PdpVerdict {
    Allow,
    StepUp,
    #[default]
    Deny,
}

impl PdpVerdict {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::StepUp => "step_up",
            Self::Deny => "deny",
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PolicyObligations {
    pub max_artifact_ttl: Option<u64>,
    pub max_response_bytes: Option<usize>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalDecision {
    // Transient branch provenance. Never deserialize a claim of wallet causality.
    #[serde(skip)]
    pub(crate) cause: Option<DecisionCause>,
    // An owner-authored @reason must never select the retry path.
    #[serde(skip)]
    pub(crate) remote_failed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence: Option<DecisionEvidence>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external_check: Option<String>,
    pub decision_id: String,
    pub request_digest: String,
    pub verdict: PdpVerdict,
    pub reason_code: String,
    pub selected_grant_id: Option<String>,
    pub grant_revision: Option<i64>,
    pub usage_version: Option<i64>,
    #[serde(default)]
    pub applicable_policy_revisions: BTreeSet<String>,
    pub evaluated_policy_revisions: BTreeSet<String>,
    pub firing_policy_ids: BTreeSet<String>,
    pub step_up_policy_ids: BTreeSet<String>,
    pub mandatory_bounds: PolicyObligations,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub effective_bounds: Option<PolicyObligations>,
    pub wallet_policy_epoch: i64,
    pub subject_op_grant_epoch: i64,
    pub valid_until: i64,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MoneyDisplay {
    pub currency: String,
    pub digits: u8,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DecisionEvidence {
    pub metered: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub money: Option<MoneyDisplay>,
    pub evaluated_at: i64,
    pub cost: i64,
    pub unit: String,
    #[serde(default)]
    pub grant_unit: String,
    pub used_calls: i64,
    pub limit_calls: Option<i64>,
    pub budget_spent: i64,
    pub budget_max: Option<i64>,
    pub expires_at: Option<i64>,
}
#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub(crate) enum DecisionCause {
    Budget,
    Revoked,
    Policy,
}

impl LocalDecision {
    fn deny(&mut self, reason: &str) {
        self.cause = None;
        self.verdict = PdpVerdict::Deny;
        self.reason_code = reason.into();
    }
}
pub struct PolicyEvaluation<'a> {
    pub egress: &'a EgressClient,
    pub custody: &'a dyn CustodyBackend,
    pub telemetry: &'a TelemetrySink,
    pub trace: &'a TraceContext,
}

struct RemoteAuthZenVeto<'a> {
    settings: &'a AuthZenSettings,
    egress: &'a EgressClient,
    custody: &'a dyn CustodyBackend,
}

impl RemoteAuthZenVeto<'_> {
    async fn request(&self, input: Value, id: &str) -> Result<bool> {
        self.settings.validate()?;
        let mut request = self
            .egress
            .client()
            .post(self.settings.access_evaluation_endpoint.clone())
            .header("X-Request-ID", id)
            .json(&input)
            .build()?;
        if let Some(handle) = &self.settings.credential_handle {
            self.custody
                .inject_http_auth(handle, "authzen", "bearer", &mut request, self.egress)
                .await?;
        }
        let response = self.egress.send(request).await?;
        ensure!(response.status() == 200, "AuthZEN evaluation failed");
        // AuthZEN allows a response identifier in the transport. Verify the recommended echo.
        ensure!(
            response.headers().get_all("X-Request-ID").iter().count() == 1
                && response
                    .headers()
                    .get("X-Request-ID")
                    .is_some_and(|value| value == id),
            "AuthZEN response did not echo the request ID"
        );

        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Veto {
            decision: bool,
            #[serde(default)]
            context: BTreeMap<String, Value>,
        }
        // Deserialize directly so duplicate decision fields fail closed.
        let body: Veto =
            crate::providers::decode_bounded_json(response, crate::providers::RESPONSE_LIMIT)
                .await?;
        ensure!(
            body.context
                .keys()
                .all(|k| matches!(k.as_str(), "reason_admin" | "reason_user" | "reason_code")),
            "unsupported AuthZEN response context"
        );
        Ok(body.decision)
    }
}

impl PolicyEvaluation<'_> {
    pub(crate) async fn check(
        &self,
        facts: &RequestFacts<'_>,
        snapshot: &WalletSnapshot<'_>,
        task_id: Option<&str>,
    ) -> LocalDecision {
        let start = now_unix_ns();
        let mut result = CedarPdp.evaluate(facts, snapshot);
        self.record(facts, task_id, &result, start, "cedar");
        if result.verdict == PdpVerdict::Allow
            && let Some(settings) = &snapshot.settings.authzen
        {
            let start = now_unix_ns();
            let veto = RemoteAuthZenVeto {
                settings,
                egress: self.egress,
                custody: self.custody,
            };
            let body = json!({
                "subject":{"type":"agent","id":facts.agent_did,"properties":{"caller_kid":facts.caller_kid,"app_origin":facts.app_origin}},
                "action":{"name":facts.adapter.operation(),"properties":{"provider":facts.adapter.provider_kind(),"manifest_sha256":facts.adapter.manifest_digest(),"phase":facts.phase}},
                "resource":{"type":"wallet_operation_target","id":facts.operation.target_ref.as_deref().unwrap_or("_UNSPECIFIED"),
                    "properties":{"budget_amount":facts.operation.budget_amount,"budget_unit":facts.operation.budget_unit}},
                "context":{"wallet_scid":snapshot.wallet_scid,"occurred_at":facts.now,"owner_approved":facts.owner_approved,
                    "selected_grant_id":result.selected_grant_id,"grant_revision":result.grant_revision}
            });
            match tokio::time::timeout(
                Duration::from_secs(2),
                veto.request(body, &identity::nonce()),
            )
            .await
            {
                Ok(Ok(true)) => result.external_check = Some("allowed".into()),
                Ok(Ok(false)) => {
                    result.external_check = Some("denied".into());
                    result.deny("authzen_denied");
                }
                failure => {
                    result.external_check = Some(
                        if failure.is_err() {
                            "timeout"
                        } else {
                            "invalid_or_unavailable"
                        }
                        .into(),
                    );
                    result.remote_failed = true;
                    result.deny("authzen_evaluation_failed");
                }
            }
            self.record(facts, task_id, &result, start, "authzen_http");
        }
        result
    }

    fn record(
        &self,
        facts: &RequestFacts<'_>,
        task_id: Option<&str>,
        result: &LocalDecision,
        start: u64,
        engine: &'static str,
    ) {
        let (policy_id, revision) = result
            .firing_policy_ids
            .iter()
            .find_map(|key| key.split_once('@'))
            .map(|(id, rev)| (id, Some(rev.to_owned())))
            .unwrap_or(("grant", result.grant_revision.map(|v| v.to_string())));
        let bounds = &result.mandatory_bounds;
        self.telemetry.metrics.record_pdp_evaluation(
            engine,
            result.verdict.label(),
            match result.reason_code.as_str() {
                "authzen_denied" => "authzen_denied",
                "authzen_evaluation_failed" => "authzen_evaluation_failed",
                "policy_evaluation_error" => "policy_evaluation_error",
                _ => result.verdict.label(),
            },
        );
        let obligations_applied = [
            ("max_artifact_ttl", bounds.max_artifact_ttl.is_some()),
            ("max_response_bytes", bounds.max_response_bytes.is_some()),
        ]
        .into_iter()
        .filter_map(|(key, present)| present.then_some(key))
        .collect::<Vec<_>>();
        let obligations_applied =
            (!obligations_applied.is_empty()).then(|| obligations_applied.join(","));
        let mut attributes = vec![
            Attr::str("signet.pdp_engine", engine),
            Attr::str(
                "signet.authorization",
                serde_json::to_string(result).unwrap_or_default(),
            ),
            Attr::str("signet.policy_id", policy_id),
            Attr::str("signet.decision_id", &result.decision_id),
            Attr::str("signet.reason_code", &result.reason_code),
            Attr::str("signet.verdict", result.verdict.label()),
        ];
        if let Some(revision) = &revision {
            attributes.push(Attr::str("signet.policy_revision", revision));
        }
        if let Some(bounds) = &obligations_applied {
            attributes.push(Attr::str("signet.obligations_applied", bounds));
        }
        let child = self.trace.child();
        self.telemetry.record_span(SpanRecord {
            trace_id: child.trace_id.clone(),
            span_id: child.span_id.clone(),
            parent_span_id: child.parent_span_id.clone(),
            name: "signet.pdp.evaluate".into(),
            kind: 1,
            start_unix_ns: start,
            end_unix_ns: now_unix_ns(),
            ok: result.verdict != PdpVerdict::Deny,
            status_message: None,
            attributes,
        });
        self.telemetry.emit_event(
            &child,
            ConnectionEventDraft {
                category: "policy",
                event_type: "pdp.evaluated",
                task_id: task_id.map(str::to_owned),
                outcome: result.verdict.label(),
                surface: Some(if facts.owner_approved { "owner" } else { "a2a" }),
                agent_did: Some(facts.agent_did.to_owned()),
                op: Some(facts.adapter.operation().to_owned()),
                grant_id: result.selected_grant_id.clone(),
                request_id: Some(facts.request_id.to_owned()),
                decision: Some(result.verdict.label().into()),
                reason_code: Some(result.reason_code.clone()),
                audit: AuditFields {
                    pdp_engine: Some(engine.into()),
                    policy_id: Some(policy_id.to_owned()),
                    policy_revision: revision.clone(),
                    decision_id: Some(result.decision_id.clone()),
                    authorization: Some(Box::new(result.clone())),
                    caller_kid: Some(facts.caller_kid.to_owned()),
                    canonical_request_digest: Some(result.request_digest.clone()),
                    grant_version: result.grant_revision,
                    obligations_applied,
                    ..Default::default()
                },
                ..Default::default()
            },
        );
    }
}

#[cfg(any(test, feature = "pdp-bench"))]
mod fixture;
#[cfg(feature = "pdp-bench")]
pub use fixture::purchase_benchmark;
#[cfg(test)]
mod tests;

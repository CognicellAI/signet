//! Read-only policy evaluation. The wallet owns approval, reservations and dispatch.

use crate::{
    custody::CustodyBackend,
    http_auth::https_url,
    identity,
    providers::{
        COMMENT, CapabilityRegistry, EgressClient, EnforcementBoundary, PRESIGN_GET, STRIPE_REFUND,
        bounded_json,
    },
    telemetry::{
        Attr, AuditFields, ConnectionEventDraft, SpanRecord, TelemetrySink, TraceContext,
        now_unix_ns,
    },
};
use anyhow::{Context, Result, ensure};
use async_trait::async_trait;
use chrono::{Datelike, Timelike};
use regorus::{
    Engine, Rc, Value as RegoValue,
    languages::rego::compiler::Compiler,
    rvm::{Program, RegoVM},
    utils::limits::ExecutionTimerConfig,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    num::NonZeroU32,
    sync::{Arc, OnceLock},
    time::Duration,
};
use url::Url;

const ENTRY: &str = "data.signet.policy.decision";
const DEFAULT_POLICY: &str = r#"
package signet.policy

default decision := {"verdict": "allow"}

decision := {"verdict": "step_up"} if input.grant.step_up
decision := {"verdict": "step_up"} if input.action.dynamic_step_up
"#;
pub const MAX_POLICY_BYTES: usize = 16_384;
pub(crate) const MAX_POLICIES: i64 = 16;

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
    pub wallet_extensions: bool,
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

#[derive(Debug, Clone, Serialize)]
pub struct StoredPolicy {
    pub policy_id: String,
    pub policy_revision: String,
    pub source: String,
    pub enabled: bool,
    pub created_at: i64,
    pub updated_at: i64,
}

impl StoredPolicy {
    pub(crate) fn validate(&self) -> Result<()> {
        ensure!(
            identity::sha256_hex(self.source.as_bytes()) == self.policy_revision,
            "stored policy digest mismatch"
        );
        compile(&self.source)?;
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PdpVerdict {
    #[default]
    Allow,
    StepUp,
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

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct PolicyObligations {
    pub max_ttl_secs: Option<u64>,
    pub max_budget_amount: Option<i64>,
    pub max_limit_calls: Option<i64>,
    pub max_approval_ttl_secs: Option<i64>,
}

impl PolicyObligations {
    pub(crate) fn intersect(&mut self, rhs: &Self) {
        fn tighter<T: Ord + Copy>(left: &mut Option<T>, right: Option<T>) {
            if let Some(right) = right {
                *left = Some(left.map_or(right, |left| left.min(right)));
            }
        }
        tighter(&mut self.max_ttl_secs, rhs.max_ttl_secs);
        tighter(&mut self.max_budget_amount, rhs.max_budget_amount);
        tighter(&mut self.max_limit_calls, rhs.max_limit_calls);
        tighter(&mut self.max_approval_ttl_secs, rhs.max_approval_ttl_secs);
    }

    fn validate(&self) -> Result<()> {
        ensure!(
            self.max_ttl_secs.is_none_or(|n| n > 0)
                && self.max_approval_ttl_secs.is_none_or(|n| n > 0)
                && self.max_budget_amount.is_none_or(|n| n >= 0)
                && self.max_limit_calls.is_none_or(|n| n >= 0),
            "invalid policy bounds"
        );
        Ok(())
    }

    pub(crate) fn permits(&self, used_calls: i64, budget_amount: i64) -> bool {
        self.max_limit_calls.is_none_or(|n| used_calls < n)
            && self.max_budget_amount.is_none_or(|n| budget_amount <= n)
    }

    pub(crate) fn pending_expiry(&self, created_at: i64, deadline: i64) -> i64 {
        self.max_approval_ttl_secs
            .map_or(deadline, |cap| deadline.min(created_at.saturating_add(cap)))
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct DecisionOutput {
    verdict: PdpVerdict,
    #[serde(default)]
    obligations: PolicyObligations,
    #[serde(default)]
    reason_code: Option<String>,
}

#[derive(Debug)]
pub struct PdpDecision {
    pub verdict: PdpVerdict,
    pub obligations: PolicyObligations,
    pub reason_code: String,
    pub engine: &'static str,
    pub policy_id: String,
    pub revision: Option<String>,
    pub decision_id: String,
}

#[async_trait]
pub trait PolicyDecisionPoint: Send + Sync {
    async fn evaluate(&self, input: &Value) -> PdpDecision;
}

pub(crate) fn validate_rego(source: &str) -> Result<()> {
    let program = compile(source)?;
    if let Ok(output) = evaluate_rego(program, "{}")
        && output != RegoValue::Undefined
    {
        decode_rego_decision(output)?;
    }
    Ok(())
}

fn compile(source: &str) -> Result<Arc<Program>> {
    ensure!(
        !source.is_empty() && source.len() <= MAX_POLICY_BYTES,
        "invalid Rego source length"
    );
    let mut engine = Engine::new();
    engine.set_strict_builtin_errors(true);
    engine.set_gather_prints(true);
    let package = engine.add_policy("wallet.rego".into(), source.into())?;
    ensure!(
        package == "data.signet.policy",
        "expected package signet.policy"
    );
    let compiled = engine.compile_with_entrypoint(&Rc::from(ENTRY))?;
    let program = Compiler::compile_from_policy(&compiled, &[ENTRY])?;
    ensure!(
        !program.has_host_await
            && program.builtin_info_table.iter().all(|builtin| !matches!(
                builtin.name.as_str(),
                "print"
                    | "trace"
                    | "rand.intn"
                    | "time.now_ns"
                    | "uuid.rfc4122"
                    | "http.send"
                    | "opa.runtime"
            )),
        "policy uses a stateful or diagnostic built-in"
    );
    Ok(program)
}

fn evaluate_rego(program: Arc<Program>, input: &str) -> Result<RegoValue> {
    let mut vm = RegoVM::new();
    vm.load_program(program);
    vm.set_max_instructions(50_000);
    vm.set_max_native_rule_call_depth(16);
    vm.set_execution_timer_config(Some(ExecutionTimerConfig {
        limit: Duration::from_millis(50),
        check_interval: NonZeroU32::new(64).unwrap(),
    }));
    vm.set_input(RegoValue::from_json_str(input)?);
    Ok(vm.execute_entry_point_by_name(ENTRY)?)
}

fn decode_rego_decision(output: RegoValue) -> Result<DecisionOutput> {
    ensure!(output != RegoValue::Undefined, "missing policy decision");
    let output: DecisionOutput = serde_json::from_str(&output.to_json_str()?)?;
    output.obligations.validate()?;
    Ok(output)
}

struct RegorusPdp<'a>(Option<&'a StoredPolicy>);

#[async_trait]
impl PolicyDecisionPoint for RegorusPdp<'_> {
    async fn evaluate(&self, input: &Value) -> PdpDecision {
        static DEFAULT: OnceLock<Arc<Program>> = OnceLock::new();
        let (id, revision) = self.0.map_or_else(
            || {
                (
                    "builtin".into(),
                    identity::sha256_hex(DEFAULT_POLICY.as_bytes()),
                )
            },
            |p| (p.policy_id.clone(), p.policy_revision.clone()),
        );
        let source = self.0.map(|p| p.source.clone());
        let checked_revision = revision.clone();
        let input = input.to_string();
        let result = tokio::task::spawn_blocking(move || {
            let program = match source {
                Some(source) => {
                    ensure!(
                        identity::sha256_hex(source.as_bytes()) == checked_revision,
                        "policy digest mismatch"
                    );
                    compile(&source)?
                }
                None => DEFAULT
                    .get_or_init(|| compile(DEFAULT_POLICY).expect("built-in policy must compile"))
                    .clone(),
            };
            decode_rego_decision(evaluate_rego(program, &input)?)
        })
        .await;
        decision(
            "regorus",
            id,
            Some(revision),
            identity::nonce(),
            result.ok().and_then(Result::ok),
            "rego_evaluation_failed",
        )
    }
}

struct AuthZenPdp<'a> {
    settings: &'a AuthZenSettings,
    egress: &'a EgressClient,
    custody: &'a dyn CustodyBackend,
}

fn remote_request(input: &Value) -> Value {
    let context = &input["context"];
    let subject = &input["subject"];
    let resource = &input["resource"];
    let action = &input["action"];
    json!({
        "subject": {"type": "agent", "id": subject["agent_did"], "properties": {
            "caller_kid": subject["caller_kid"], "agent_scid": subject["agent_scid"], "app_origin": subject["app_origin"]
        }},
        "action": {"name": action["op"], "properties": {
            "provider": action["provider"], "manifest_sha256": action["manifest_sha256"],
            "phase": action["phase"], "dynamic_step_up": action["dynamic_step_up"]
        }},
        "resource": {"type": "wallet_operation_target", "id": resource["target_ref"].as_str().unwrap_or("_UNSPECIFIED"),
            "properties": {"budget_amount": resource["budget_amount"]}},
        "context": {"wallet_scid": context["wallet_scid"], "occurred_at": context["occurred_at"],
            "weekday_utc": context["weekday_utc"], "wallet_labels": context["wallet_labels"],
            "agent_labels": context["agent_labels"], "owner_approved": context["owner_approved"],
            "grant": input["grant"]},
    })
}

impl AuthZenPdp<'_> {
    async fn request(&self, input: &Value, id: &str) -> Result<DecisionOutput> {
        self.settings.validate()?;
        let mut request = self
            .egress
            .client()
            .post(self.settings.access_evaluation_endpoint.clone())
            .header("X-Request-ID", id)
            .json(&remote_request(input))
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
            response
                .headers()
                .get("X-Request-ID")
                .is_some_and(|value| value == id),
            "AuthZEN response did not echo the request ID"
        );
        let body = bounded_json(response).await?;
        let allowed = body["decision"]
            .as_bool()
            .context("invalid AuthZEN decision")?;
        let context = body.get("context");
        ensure!(
            context.is_none_or(Value::is_object),
            "invalid AuthZEN context"
        );
        let context = context.unwrap_or(&Value::Null);
        let step_up = !allowed
            && self.settings.wallet_extensions
            && context["signet_verdict"] == "step_up"
            && input["context"]["owner_approved"] != true;
        let obligations: PolicyObligations = match context.get("obligations") {
            Some(value) if self.settings.wallet_extensions => {
                serde_json::from_value(value.clone())?
            }
            Some(_) => anyhow::bail!("unsupported AuthZEN obligations"),
            None => PolicyObligations::default(),
        };
        obligations.validate()?;
        Ok(DecisionOutput {
            verdict: if allowed {
                PdpVerdict::Allow
            } else if step_up {
                PdpVerdict::StepUp
            } else {
                PdpVerdict::Deny
            },
            obligations,
            reason_code: None,
        })
    }
}

#[async_trait]
impl PolicyDecisionPoint for AuthZenPdp<'_> {
    async fn evaluate(&self, input: &Value) -> PdpDecision {
        let id = identity::nonce();
        let result = tokio::time::timeout(Duration::from_secs(2), self.request(input, &id)).await;
        let fallback = if result.is_err() {
            "pdp_timeout"
        } else {
            "authzen_evaluation_failed"
        };
        decision(
            "authzen_http",
            "remote".into(),
            None,
            id,
            result.ok().and_then(Result::ok),
            fallback,
        )
    }
}

fn decision(
    engine: &'static str,
    policy_id: String,
    revision: Option<String>,
    decision_id: String,
    output: Option<DecisionOutput>,
    fallback: &str,
) -> PdpDecision {
    let output = output.unwrap_or_else(|| DecisionOutput {
        verdict: PdpVerdict::Deny,
        obligations: PolicyObligations::default(),
        reason_code: Some(fallback.into()),
    });
    let reason_code = output
        .reason_code
        .filter(|s| label_token(s))
        .unwrap_or_else(|| output.verdict.label().into());
    PdpDecision {
        verdict: output.verdict,
        obligations: output.obligations,
        reason_code,
        engine,
        policy_id,
        revision,
        decision_id,
    }
}

pub struct PolicyEvaluation<'a> {
    pub egress: &'a EgressClient,
    pub custody: &'a dyn CustodyBackend,
    pub telemetry: &'a TelemetrySink,
    pub trace: &'a TraceContext,
}

#[derive(Debug, Serialize)]
struct SimulatedModule {
    policy_id: String,
    policy_revision: Option<String>,
    verdict: Option<PdpVerdict>,
    reason_code: String,
    obligations: PolicyObligations,
}

#[derive(Debug, Serialize)]
pub struct PolicySimulation {
    verdict: PdpVerdict,
    reason_code: String,
    obligations: PolicyObligations,
    evaluations: Vec<SimulatedModule>,
    authzen_skipped: bool,
}

pub const MAX_SIMULATION_INPUT_BYTES: usize = 64 * 1024;

/// Synthetic facts shaped like a live invocation; callers can edit any field.
pub fn sample_input(wallet_scid: &str, settings: &PolicySettings, op: &str) -> Result<Value> {
    ensure!(
        !op.is_empty() && op.len() <= 256,
        "invalid operation identifier"
    );
    let date = chrono::Utc::now();
    let agent_did = "did:webvh:example:agent.example";
    let args = match op {
        PRESIGN_GET => json!({"bucket":"example-bucket","key":"report.json"}),
        COMMENT => json!({"owner":"example","repo":"demo","issue":7,"body":"Reviewed"}),
        STRIPE_REFUND => {
            json!({"charge":"ch_example","currency":"usd","amount_cents":500,"reason":"duplicate"})
        }
        _ => json!({}),
    };
    let registry = CapabilityRegistry::default_registry();
    let (provider, boundary, target_ref, grant_target, budget_amount) =
        if let Ok(adapter) = registry.get(op) {
            let grant_target = if op == COMMENT {
                // The comment body is an invocation argument rather than part of the grant target.
                json!({"owner":args["owner"],"repo":args["repo"],"issue":args["issue"]})
            } else {
                adapter.invocation_target(&args)?
            };
            let decision = adapter.evaluate_grant(&grant_target, &args)?;
            (
                adapter.provider_kind(),
                adapter.meta().boundary,
                adapter.audit_execution_target(&args),
                grant_target,
                decision.budget_amount,
            )
        } else {
            (
                op.split_once('.')
                    .map_or("example", |(provider, _)| provider),
                EnforcementBoundary::WalletExecuted,
                None,
                json!({}),
                0,
            )
        };
    Ok(json!({
        "subject": {"agent_did":agent_did, "caller_kid":format!("{agent_did}#authentication"),
            "agent_scid":"example", "app_origin":"https://app.example", "denial_count":0},
        "action": {"op":op, "provider":provider, "manifest_sha256":null,
            "enforcement_boundary":boundary, "phase":"invoke", "dynamic_step_up":false},
        "resource": {"target_ref":target_ref, "args":args, "grant_target":grant_target,
            "budget_amount":budget_amount},
        "grant": {"grant_id":"sample-grant", "grant_version":1, "used_calls":0,
            "remaining_calls":10, "limit_calls":10, "budget_spent":0,
            "budget_max":null, "budget_remaining":null, "expires_at":date.timestamp()+3600,
            "step_up":false},
        "context": {"wallet_scid":wallet_scid, "request_id":"sample-request",
            "canonical_request_digest":identity::sha256_hex(b"sample-request"),
            "occurred_at":date.timestamp(), "weekday_utc":date.weekday().num_days_from_monday(),
            "hour_utc":date.hour(), "wallet_labels":settings.wallet_labels,
            "agent_labels":null, "owner_approved":false},
    }))
}

pub async fn simulate(
    settings: &PolicySettings,
    installed: &[StoredPolicy],
    input: &Value,
    policy_source: Option<String>,
) -> Result<PolicySimulation> {
    ensure!(input.is_object(), "policy input must be a JSON object");
    ensure!(
        serde_json::to_vec(input)?.len() <= MAX_SIMULATION_INPUT_BYTES,
        "policy input exceeds 64 KiB"
    );
    let draft = if let Some(source) = policy_source {
        Some(
            tokio::task::spawn_blocking(move || {
                validate_rego(&source)?;
                Ok::<_, anyhow::Error>([StoredPolicy {
                    policy_id: "draft".into(),
                    policy_revision: identity::sha256_hex(source.as_bytes()),
                    source,
                    enabled: true,
                    created_at: 0,
                    updated_at: 0,
                }])
            })
            .await??,
        )
    } else {
        None
    };
    let policies = draft
        .as_ref()
        .map_or(installed, |modules| modules.as_slice());
    let mut evaluations = Vec::new();
    let result = EvaluationMode::Simulation(&mut evaluations)
        .chain(settings, policies, input)
        .await;
    let authzen_skipped = settings.authzen.is_some();
    if authzen_skipped {
        evaluations.push(SimulatedModule {
            policy_id: "remote".into(),
            policy_revision: None,
            verdict: None,
            reason_code: "authzen_skipped_in_simulation".into(),
            obligations: PolicyObligations::default(),
        });
    }
    Ok(PolicySimulation {
        verdict: result.verdict,
        reason_code: result.reason_code,
        obligations: result.obligations,
        evaluations,
        authzen_skipped,
    })
}

enum EvaluationMode<'a, 'live> {
    Live(&'a PolicyEvaluation<'live>),
    Simulation(&'a mut Vec<SimulatedModule>),
}

impl EvaluationMode<'_, '_> {
    async fn evaluate(&mut self, pdp: &dyn PolicyDecisionPoint, input: &Value) -> PdpDecision {
        match self {
            Self::Live(live) => live.traced(pdp, input).await,
            Self::Simulation(evaluations) => {
                let result = pdp.evaluate(input).await;
                evaluations.push(SimulatedModule {
                    policy_id: result.policy_id.clone(),
                    policy_revision: result.revision.clone(),
                    verdict: Some(result.verdict),
                    reason_code: result.reason_code.clone(),
                    obligations: result.obligations.clone(),
                });
                result
            }
        }
    }

    async fn chain(
        mut self,
        settings: &PolicySettings,
        policies: &[StoredPolicy],
        input: &Value,
    ) -> PdpDecision {
        let mut result = self.evaluate(&RegorusPdp(None), input).await;
        if result.verdict == PdpVerdict::Deny {
            return result;
        }
        for policy in policies.iter().filter(|policy| policy.enabled) {
            let overlay = self.evaluate(&RegorusPdp(Some(policy)), input).await;
            if overlay.verdict == PdpVerdict::Deny {
                return overlay;
            }
            result = result.narrow(overlay);
        }
        if let Self::Live(live) = self
            && let Some(remote) = &settings.authzen
        {
            let overlay = live
                .traced(
                    &AuthZenPdp {
                        settings: remote,
                        egress: live.egress,
                        custody: live.custody,
                    },
                    input,
                )
                .await;
            result = result.narrow(overlay);
        }
        result
    }
}

impl PdpDecision {
    fn narrow(mut self, mut overlay: Self) -> Self {
        overlay.obligations.intersect(&self.obligations);
        if overlay.verdict >= self.verdict {
            overlay
        } else {
            self.obligations = overlay.obligations;
            self
        }
    }
}

impl PolicyEvaluation<'_> {
    pub(crate) async fn check(
        &self,
        settings: &PolicySettings,
        policies: &[StoredPolicy],
        input: &Value,
    ) -> PdpDecision {
        EvaluationMode::Live(self)
            .chain(settings, policies, input)
            .await
    }

    async fn traced(&self, pdp: &dyn PolicyDecisionPoint, input: &Value) -> PdpDecision {
        let start = now_unix_ns();
        let result = pdp.evaluate(input).await;
        let reason_label = match result.reason_code.as_str() {
            "allow"
            | "deny"
            | "step_up"
            | "rego_evaluation_failed"
            | "authzen_evaluation_failed"
            | "pdp_timeout" => &result.reason_code,
            _ => "operator_policy",
        };
        self.telemetry.metrics.record_pdp_evaluation(
            result.engine,
            result.verdict.label(),
            reason_label,
        );
        let bounds = &result.obligations;
        let obligations_applied = [
            ("max_ttl_secs", bounds.max_ttl_secs.is_some()),
            ("max_budget_amount", bounds.max_budget_amount.is_some()),
            ("max_limit_calls", bounds.max_limit_calls.is_some()),
            (
                "max_approval_ttl_secs",
                bounds.max_approval_ttl_secs.is_some(),
            ),
        ]
        .into_iter()
        .filter_map(|(key, present)| present.then_some(key))
        .collect::<Vec<_>>();
        let obligations_applied =
            (!obligations_applied.is_empty()).then(|| obligations_applied.join(","));
        let mut attributes = vec![
            Attr::str("signet.pdp_engine", result.engine),
            Attr::str("signet.policy_id", &result.policy_id),
            Attr::str("signet.decision_id", &result.decision_id),
            Attr::str("signet.reason_code", &result.reason_code),
            Attr::str("signet.verdict", result.verdict.label()),
        ];
        if let Some(revision) = &result.revision {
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
                outcome: result.verdict.label(),
                surface: Some(if input["context"]["owner_approved"] == true {
                    "owner"
                } else {
                    "a2a"
                }),
                agent_did: input["subject"]["agent_did"].as_str().map(str::to_owned),
                op: input["action"]["op"].as_str().map(str::to_owned),
                grant_id: input["grant"]["grant_id"].as_str().map(str::to_owned),
                request_id: input["context"]["request_id"].as_str().map(str::to_owned),
                decision: Some(result.verdict.label().into()),
                reason_code: Some(result.reason_code.clone()),
                audit: AuditFields {
                    pdp_engine: Some(result.engine.into()),
                    policy_id: Some(result.policy_id.clone()),
                    policy_revision: result.revision.clone(),
                    decision_id: Some(result.decision_id.clone()),
                    obligations_applied,
                    ..Default::default()
                },
                ..Default::default()
            },
        );
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builtin_rego_applies_default_and_requires_approval() -> Result<()> {
        for (grant, dynamic, expected) in [
            (Value::Null, false, PdpVerdict::Allow),
            (json!({"step_up":false}), false, PdpVerdict::Allow),
            (json!({"step_up":true}), false, PdpVerdict::StepUp),
            (json!({"step_up":false}), true, PdpVerdict::StepUp),
            (json!({"step_up":true}), true, PdpVerdict::StepUp),
        ] {
            let input = json!({"grant":grant,"action":{"dynamic_step_up":dynamic}});
            let value = evaluate_rego(compile(DEFAULT_POLICY)?, &input.to_string())
                .with_context(|| format!("fixture input: {input}"))?;
            let output = decode_rego_decision(value)?;
            assert_eq!(output.verdict, expected);
        }
        Ok(())
    }
    #[test]
    fn rego_uses_trusted_hours_and_bounds_expensive_evaluation() -> Result<()> {
        let hourly = compile(
            r#"package signet.policy
default decision := {"verdict":"deny"}
decision := {"verdict":"allow"} if {
    input.context.hour_utc >= 9
    input.context.hour_utc < 17
}
"#,
        )?;
        for (hour, expected) in [
            (8, PdpVerdict::Deny),
            (9, PdpVerdict::Allow),
            (17, PdpVerdict::Deny),
        ] {
            let output = evaluate_rego(
                hourly.clone(),
                &json!({"context":{"hour_utc":hour}}).to_string(),
            )?;
            assert_eq!(decode_rego_decision(output)?.verdict, expected);
        }
        let costly = compile(
            r#"package signet.policy
default decision := {"verdict":"deny"}
decision := {"verdict":"allow"} if {
    range := numbers.range(1, 50000)
    xs := [next | some v in range; next := v + 1]
    count(xs) == 50000
}
"#,
        )?;
        let error = evaluate_rego(costly, "{}").unwrap_err().to_string();
        assert!(
            error.to_ascii_lowercase().contains("limit")
                || error.to_ascii_lowercase().contains("timeout"),
            "{error}"
        );
        Ok(())
    }
}

//! Lightweight, zero-SDK-bloat OpenTelemetry (OTLP/HTTP JSON + W3C Trace Context + OpenMetrics)
//! and bounded connection-story observability (`<10 MB` single binary, `AGENTS.md`).
//!
//! Strictly content-free: credentials, signed proofs (`proof_jws`), owner bearer tokens,
//! presigned URLs, and raw upstream provider payloads never enter spans, logs, or metrics.

use crate::policy::format_utc;
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::VecDeque,
    sync::{
        Arc, OnceLock, RwLock,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::sync::{mpsc, oneshot};

const RECENT_EVENT_CAPACITY: usize = 500;
const EXPORT_QUEUE_CAPACITY: usize = 1024;
const PERIMETER_CAPACITY: usize = 128;
const EXPORT_BATCH_SIZE: usize = 32;
const DURATION_BOUNDS_MS: [u64; 8] = [1, 5, 10, 25, 50, 100, 250, 1000];

#[derive(Debug, Clone, Default)]
pub struct OtelConfig {
    pub service_name: String,
    pub traces_endpoint: Option<String>,
    pub logs_endpoint: Option<String>,
    pub metrics_endpoint: Option<String>,
    pub headers: Vec<(String, String)>,
    pub resource_attributes: Vec<(String, String)>,
    pub json_stdout: bool,
    pub audit_checkpoints: bool,
}

impl OtelConfig {
    pub fn from_env(
        otlp_endpoint_override: Option<&str>,
        log_format_override: Option<&str>,
    ) -> Result<Self> {
        let base_raw = otlp_endpoint_override
            .map(str::to_owned)
            .or_else(|| std::env::var("OTEL_EXPORTER_OTLP_ENDPOINT").ok())
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty());

        let resolve_signal = |env_name: &str, suffix: &str| -> Result<Option<String>> {
            if let Ok(explicit) = std::env::var(env_name) {
                let trimmed = explicit.trim();
                if !trimmed.is_empty() {
                    return Ok(Some(validate_otlp_url(trimmed)?));
                }
            }
            if let Some(base) = &base_raw {
                validate_otlp_url(base)?;
                let joined = format!("{}{}", base.trim_end_matches('/'), suffix);
                return Ok(Some(joined));
            }
            Ok(None)
        };

        let service_name = std::env::var("OTEL_SERVICE_NAME")
            .ok()
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "signet-wallet".to_owned());

        let headers = std::env::var("OTEL_EXPORTER_OTLP_HEADERS")
            .ok()
            .map(|raw| parse_kv_pairs(&raw))
            .unwrap_or_default();

        let resource_attributes = std::env::var("OTEL_RESOURCE_ATTRIBUTES")
            .ok()
            .map(|raw| parse_kv_pairs(&raw))
            .unwrap_or_default();

        let log_fmt = log_format_override
            .map(str::to_owned)
            .or_else(|| std::env::var("SIGNET_LOG").ok())
            .unwrap_or_else(|| "text".to_owned());
        let json_stdout = log_fmt.eq_ignore_ascii_case("json");

        Ok(Self {
            service_name,
            traces_endpoint: resolve_signal("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT", "/v1/traces")?,
            logs_endpoint: resolve_signal("OTEL_EXPORTER_OTLP_LOGS_ENDPOINT", "/v1/logs")?,
            metrics_endpoint: resolve_signal("OTEL_EXPORTER_OTLP_METRICS_ENDPOINT", "/v1/metrics")?,
            headers,
            resource_attributes,
            json_stdout,
            audit_checkpoints: matches!(
                std::env::var("SIGNET_AUDIT_CHECKPOINTS").as_deref(),
                Ok("1" | "true")
            ),
        })
    }

    pub fn has_otlp_export(&self) -> bool {
        self.traces_endpoint.is_some()
            || self.logs_endpoint.is_some()
            || self.metrics_endpoint.is_some()
    }
}

fn validate_otlp_url(raw: &str) -> Result<String> {
    let url = url::Url::parse(raw)?;
    ensure!(
        matches!(url.scheme(), "http" | "https")
            && url.username().is_empty()
            && url.password().is_none()
            && url.fragment().is_none(),
        "invalid OTLP endpoint URL"
    );
    Ok(raw.to_owned())
}

fn parse_kv_pairs(raw: &str) -> Vec<(String, String)> {
    raw.split(',')
        .filter_map(|pair| {
            let (k, v) = pair.split_once('=')?;
            let key = k.trim();
            if key.is_empty() {
                return None;
            }
            let decoded = percent_encoding::percent_decode_str(v.trim())
                .decode_utf8()
                .map(|s| s.into_owned())
                .unwrap_or_else(|_| v.trim().to_owned());
            Some((key.to_owned(), decoded))
        })
        .collect()
}

pub fn now_unix_ns() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_nanos()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

fn random_hex(bytes_len: usize) -> String {
    use rand::RngCore;
    let mut buf = vec![0u8; bytes_len];
    rand::rngs::OsRng.fill_bytes(&mut buf);
    if buf.iter().all(|&b| b == 0) {
        buf[0] = 1;
    }
    hex::encode(buf)
}

fn is_valid_hex(s: &str, len: usize) -> bool {
    s.len() == len
        && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        && s.bytes().any(|b| b != b'0')
}

#[derive(Debug, Clone)]
pub struct TraceContext {
    pub trace_id: String,
    pub span_id: String,
    pub parent_span_id: Option<String>,
    pub sampled: bool,
    pub proof: Option<Arc<AuditFields>>,
    pub surface: Option<&'static str>,
    pub server_address: Option<String>,
    pub server_port: Option<i64>,
    pub peer: Option<String>,
}

impl TraceContext {
    pub fn from_traceparent(header: Option<&str>) -> Self {
        if let Some(raw) = header {
            let parts: Vec<&str> = raw.trim().split('-').collect();
            if parts.len() == 4
                && parts[0] == "00"
                && is_valid_hex(parts[1], 32)
                && is_valid_hex(parts[2], 16)
                && parts[3].len() == 2
                && let Ok(flags) = u8::from_str_radix(parts[3], 16)
            {
                return Self {
                    trace_id: parts[1].to_owned(),
                    span_id: random_hex(8),
                    parent_span_id: Some(parts[2].to_owned()),
                    sampled: (flags & 1) == 1,
                    proof: None,
                    surface: None,
                    server_address: None,
                    server_port: None,
                    peer: None,
                };
            }
        }
        Self {
            trace_id: random_hex(16),
            span_id: random_hex(8),
            parent_span_id: None,
            sampled: true,
            proof: None,
            surface: None,
            server_address: None,
            server_port: None,
            peer: None,
        }
    }

    pub fn ingress(req: &axum::http::Request<axum::body::Body>, surface: &'static str) -> Self {
        let mut trace = Self::from_traceparent(
            req.headers()
                .get("traceparent")
                .and_then(|v| v.to_str().ok()),
        );
        trace.surface = Some(surface);
        if let Some(host) = req
            .headers()
            .get("host")
            .and_then(|v| v.to_str().ok())
            .filter(|s| s.len() <= 255 && !s.contains('@'))
            .and_then(|s| s.parse::<axum::http::uri::Authority>().ok())
        {
            trace.server_address = Some(host.host().into());
            trace.server_port = host.port_u16().map(i64::from);
        }
        trace.peer = req
            .extensions()
            .get::<axum::extract::ConnectInfo<std::net::SocketAddr>>()
            .map(|c| c.0.ip().to_string());
        trace
    }

    pub fn child(&self) -> Self {
        Self {
            trace_id: self.trace_id.clone(),
            span_id: random_hex(8),
            parent_span_id: Some(self.span_id.clone()),
            ..self.clone()
        }
    }

    pub fn format_traceparent(&self) -> String {
        format!(
            "00-{}-{}-{}",
            self.trace_id,
            self.span_id,
            if self.sampled { "01" } else { "00" }
        )
    }
}

#[derive(Debug, Clone, Serialize)]
pub enum AttrValue {
    Str(String),
    Int(i64),
    Bool(bool),
}

#[derive(Debug, Clone, Serialize)]
pub struct Attr {
    pub key: String,
    pub value: AttrValue,
}

impl Attr {
    pub fn str(key: impl Into<String>, value: impl Into<String>) -> Self {
        Self {
            key: key.into(),
            value: AttrValue::Str(value.into()),
        }
    }

    pub fn int(key: impl Into<String>, value: i64) -> Self {
        Self {
            key: key.into(),
            value: AttrValue::Int(value),
        }
    }

    pub fn bool(key: impl Into<String>, value: bool) -> Self {
        Self {
            key: key.into(),
            value: AttrValue::Bool(value),
        }
    }

    fn to_otlp(&self) -> Value {
        let val = match &self.value {
            AttrValue::Str(s) => json!({ "stringValue": s }),
            AttrValue::Int(n) => json!({ "intValue": n.to_string() }),
            AttrValue::Bool(b) => json!({ "boolValue": b }),
        };
        json!({ "key": self.key, "value": val })
    }
}

#[derive(Debug, Clone)]
pub struct SpanRecord {
    pub trace_id: String,
    pub span_id: String,
    pub parent_span_id: Option<String>,
    pub name: String,
    pub kind: u8, // 1 = INTERNAL, 2 = SERVER
    pub start_unix_ns: u64,
    pub end_unix_ns: u64,
    pub ok: bool,
    pub status_message: Option<String>,
    pub attributes: Vec<Attr>,
}

impl SpanRecord {
    fn to_otlp(&self) -> Value {
        let mut attrs: Vec<_> = self.attributes.iter().map(Attr::to_otlp).collect();
        if let Some(reason) = self.status_message.as_deref().filter(|_| !self.ok) {
            attrs.push(Attr::str("error.type", reason).to_otlp());
        }
        let mut span = json!({
            "traceId": self.trace_id,
            "spanId": self.span_id,
            "name": self.name,
            "kind": self.kind,
            "startTimeUnixNano": self.start_unix_ns.to_string(),
            "endTimeUnixNano": self.end_unix_ns.to_string(),
            "attributes": attrs,
            "status": {
                "code": if self.ok { 1 } else { 2 },
                "message": self.status_message.as_deref().unwrap_or(""),
            }
        });
        if let Some(parent) = &self.parent_span_id {
            span["parentSpanId"] = json!(parent);
        }
        span
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AuditFields {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pdp_engine: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub policy_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub policy_revision: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pack_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pack_sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub publisher_did: Option<String>,

    #[serde(skip_serializing_if = "Option::is_none")]
    pub decision_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub authorization: Option<Box<crate::pdp::LocalDecision>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub obligations_applied: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub caller_kid: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub proof_typ: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub proof_purpose: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub proof_jti: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub content_sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub canonical_request_digest: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub artifact_sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub manifest_sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub provider: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub enforcement_boundary: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub credential_handle: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_ref: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub budget_unit: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pinned_kid: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub csrf_origin: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub server_address: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_address: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub network_peer_address: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub old_version_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub new_version_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub checkpoint_jws: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub proof_exp: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub grant_version: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub grant_expires_at: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub artifact_expires_at: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub budget_spent: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub budget_max: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub revoked_grants: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub provider_status: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub server_port: Option<i64>,
}

impl AuditFields {
    pub fn verified_proof(
        h: &crate::identity::Header,
        c: &crate::identity::RequestProofClaims,
    ) -> Self {
        Self {
            caller_kid: Some(h.kid.clone()),
            proof_typ: Some(h.typ.clone()),
            proof_purpose: Some(c.purpose.clone()),
            proof_jti: Some(c.jti.clone()),
            proof_exp: Some(c.exp),
            content_sha256: Some(c.content_sha256.clone()),
            ..Default::default()
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConnectionEvent {
    pub instance_id: String,
    pub actor: String,
    pub tier: String,
    pub surface: String,
    #[serde(flatten)]
    pub audit: AuditFields,
    pub seq: u64,
    pub occurred_at: i64,
    pub occurred_utc: String,
    pub occurred_unix_ns: u64,
    pub category: String,
    pub event_type: String,
    pub outcome: String,
    pub severity_text: String,
    #[serde(skip)]
    pub severity_number: u8,
    pub trace_id: String,
    pub span_id: String,
    pub wallet_did: String,
    pub wallet_scid: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub agent_did: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub grant_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub task_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub context_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub a2a_message_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub op: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub decision: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason_code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub app_origin: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub account_label: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub used_calls: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub limit_calls: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub step_up: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub old_did: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub new_did: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rotated_key: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub duration_ms: Option<u64>,
}

impl ConnectionEvent {
    fn to_attributes(&self) -> Vec<Attr> {
        let mut attrs = vec![
            Attr::int("signet.seq", self.seq as i64),
            Attr::str("signet.tier", &self.tier),
            Attr::str("signet.actor", &self.actor),
            Attr::str("signet.surface", &self.surface),
            Attr::str("signet.category", &self.category),
            Attr::str("signet.outcome", &self.outcome),
            Attr::str("signet.wallet_did", &self.wallet_did),
            Attr::str("signet.wallet_scid", &self.wallet_scid),
        ];
        if let Some(v) = &self.agent_did {
            attrs.push(Attr::str("signet.agent_did", v));
        }
        if let Some(v) = &self.grant_id {
            attrs.push(Attr::str("signet.grant_id", v));
        }
        if let Some(v) = &self.task_id {
            attrs.push(Attr::str("signet.task_id", v));
        }
        if let Some(v) = &self.context_id {
            attrs.push(Attr::str("signet.context_id", v));
        }
        if let Some(v) = &self.request_id {
            attrs.push(Attr::str("signet.request_id", v));
        }
        if let Some(v) = &self.a2a_message_id {
            attrs.push(Attr::str("signet.a2a_message_id", v));
        }
        if let Some(v) = &self.op {
            attrs.push(Attr::str("signet.op", v));
        }
        if let Some(v) = &self.decision {
            attrs.push(Attr::str("signet.decision", v));
        }
        if let Some(v) = &self.reason_code {
            attrs.push(Attr::str("signet.reason_code", v));
        }
        if let Some(v) = &self.app_origin {
            attrs.push(Attr::str("signet.app_origin", v));
        }
        if let Some(v) = &self.account_label {
            attrs.push(Attr::str("signet.account_label", v));
        }
        if let Some(v) = self.used_calls {
            attrs.push(Attr::int("signet.used_calls", v));
        }
        if let Some(v) = self.limit_calls {
            attrs.push(Attr::int("signet.limit_calls", v));
        }
        if let Some(v) = self.step_up {
            attrs.push(Attr::bool("signet.step_up", v));
        }
        if let Some(v) = &self.old_did {
            attrs.push(Attr::str("signet.old_did", v));
        }
        if let Some(v) = &self.new_did {
            attrs.push(Attr::str("signet.new_did", v));
        }
        if let Some(v) = self.rotated_key {
            attrs.push(Attr::bool("signet.rotated_key", v));
        }
        if let Some(v) = self.duration_ms {
            attrs.push(Attr::int(
                "signet.duration_ms",
                i64::try_from(v).unwrap_or(i64::MAX),
            ));
        }
        if matches!(self.outcome.as_str(), "failed" | "error" | "denied")
            && let Some(reason) = &self.reason_code
        {
            attrs.push(Attr::str("error.type", reason));
        }
        if let Ok(Value::Object(fields)) = serde_json::to_value(&self.audit) {
            for (field, value) in fields {
                let key = match field.as_str() {
                    "network_peer_address" => "network.peer.address".into(),
                    "client_address" => "client.address".into(),
                    "server_address" => "server.address".into(),
                    "server_port" => "server.port".into(),
                    _ => format!("signet.{field}"),
                };
                if let Some(n) = value.as_i64() {
                    attrs.push(Attr::int(key, n));
                } else if let Value::String(v) = value {
                    attrs.push(Attr::str(key, v));
                }
            }
        }
        attrs
    }

    fn to_otlp(&self) -> Value {
        let mut attrs = self.to_attributes();
        attrs.sort_unstable_by(|a, b| a.key.cmp(&b.key));
        let attrs: Vec<_> = attrs.iter().map(Attr::to_otlp).collect();
        json!({
            "timeUnixNano": self.occurred_unix_ns.to_string(),
            "eventName": self.event_type,
            "severityNumber": self.severity_number,
            "severityText": self.severity_text,
            "body": { "stringValue": self.event_type },
            "attributes": attrs,
            "traceId": self.trace_id,
            "spanId": self.span_id,
        })
    }
}

#[derive(Debug, Default)]
pub struct ConnectionEventDraft {
    pub audit: AuditFields,
    pub actor: Option<String>,
    pub surface: Option<&'static str>,
    pub category: &'static str,
    pub event_type: &'static str,
    pub outcome: &'static str,
    pub agent_did: Option<String>,
    pub grant_id: Option<String>,
    pub task_id: Option<String>,
    pub context_id: Option<String>,
    pub request_id: Option<String>,
    pub a2a_message_id: Option<String>,
    pub op: Option<String>,
    pub decision: Option<String>,
    pub reason_code: Option<String>,
    pub app_origin: Option<String>,
    pub account_label: Option<String>,
    pub used_calls: Option<i64>,
    pub limit_calls: Option<i64>,
    pub step_up: Option<bool>,
    pub old_did: Option<String>,
    pub new_did: Option<String>,
    pub rotated_key: Option<bool>,
    pub duration_ms: Option<u64>,
}

#[derive(Debug, Default, Deserialize)]
pub struct RecentEventsFilter {
    pub agent_did: Option<String>,
    pub category: Option<String>,
    pub limit: Option<usize>,
}

/// Metric labels come from the finite operation registry and internal outcome/reason codes.
/// Publish a series once. Updates and scrapes of existing series only read shared labels.
#[derive(Default)]
struct Counters<const N: usize> {
    first: OnceLock<Box<Counter<N>>>,
}

struct Counter<const N: usize> {
    labels: [String; N],
    value: AtomicU64,
    next: OnceLock<Box<Counter<N>>>,
}

impl<const N: usize> Counters<N> {
    fn increment(&self, labels: [&str; N]) {
        let mut slot = &self.first;
        loop {
            let counter = slot.get_or_init(|| {
                Box::new(Counter {
                    labels: labels.map(str::to_owned),
                    value: AtomicU64::new(0),
                    next: OnceLock::new(),
                })
            });
            if counter.labels == labels {
                counter.value.fetch_add(1, Ordering::Relaxed);
                return;
            }
            slot = &counter.next;
        }
    }

    fn values(&self) -> impl Iterator<Item = (&[String; N], u64)> {
        std::iter::successors(self.first.get(), |c| c.next.get())
            .map(|c| (&c.labels, c.value.load(Ordering::Relaxed)))
    }
}

#[derive(Default)]
pub struct MetricsRegistry {
    a2a_requests: Counters<3>,
    auth_failures: Counters<2>,
    grant_decisions: Counters<2>,
    pdp_evaluations: Counters<3>,
    task_transitions: Counters<2>,
    provider_executions: Counters<3>,
    duration_buckets: [AtomicU64; 9],
    duration_sum_ms: AtomicU64,
    telemetry_dropped: AtomicU64,
    perimeter_dropped: AtomicU64,
    telemetry_export_errors: AtomicU64,
}

impl MetricsRegistry {
    pub fn record_a2a_request(&self, method: &str, outcome: &str, reason: &str, duration_ms: u64) {
        self.a2a_requests.increment([method, outcome, reason]);
        let bucket = DURATION_BOUNDS_MS
            .iter()
            .position(|&bound| duration_ms <= bound)
            .unwrap_or(DURATION_BOUNDS_MS.len());
        self.duration_buckets[bucket].fetch_add(1, Ordering::Relaxed);
        self.duration_sum_ms
            .fetch_add(duration_ms, Ordering::Relaxed);
    }
    pub fn record_auth_failure(&self, surface: &str, reason: &str) {
        self.auth_failures.increment([surface, reason]);
    }
    pub fn record_grant_decision(&self, op: &str, decision: &str) {
        self.grant_decisions.increment([op, decision]);
    }
    pub fn record_pdp_evaluation(&self, engine: &str, verdict: &str, reason: &str) {
        self.pdp_evaluations.increment([engine, verdict, reason]);
    }
    pub fn record_task_transition(&self, state: &str, op: &str) {
        self.task_transitions.increment([state, op]);
    }
    pub fn record_provider_execution(&self, provider: &str, op: &str, outcome: &str) {
        self.provider_executions.increment([provider, op, outcome]);
    }

    pub fn render_openmetrics(&self, wallet_scid: &str) -> String {
        let mut out = String::new();
        let scid = escape_prom(wallet_scid);
        let buckets = self
            .duration_buckets
            .each_ref()
            .map(|v| v.load(Ordering::Relaxed));

        out.push_str("# HELP signet_a2a_requests_total Total A2A 1.0 JSON-RPC requests.\n");
        out.push_str("# TYPE signet_a2a_requests_total counter\n");
        for ([method, outcome, reason], count) in self.a2a_requests.values() {
            out.push_str(&format!(
                "signet_a2a_requests_total{{wallet_scid=\"{scid}\",method=\"{}\",outcome=\"{}\",reason=\"{}\"}} {count}\n",
                escape_prom(method),
                escape_prom(outcome),
                escape_prom(reason)
            ));
        }

        out.push_str("# HELP signet_auth_failures_total Authentication and proof failures.\n");
        out.push_str("# TYPE signet_auth_failures_total counter\n");
        for ([surface, reason], count) in self.auth_failures.values() {
            out.push_str(&format!(
                "signet_auth_failures_total{{wallet_scid=\"{scid}\",surface=\"{}\",reason=\"{}\"}} {count}\n",
                escape_prom(surface),
                escape_prom(reason)
            ));
        }

        out.push_str("# HELP signet_grant_decisions_total Grant policy evaluation outcomes.\n");
        out.push_str("# TYPE signet_grant_decisions_total counter\n");
        for ([op, decision], count) in self.grant_decisions.values() {
            out.push_str(&format!(
                "signet_grant_decisions_total{{wallet_scid=\"{scid}\",op=\"{}\",decision=\"{}\"}} {count}\n",
                escape_prom(op),
                escape_prom(decision)
            ));
        }

        out.push_str("# HELP signet_pdp_evaluations_total Policy decision point evaluations.\n");
        out.push_str("# TYPE signet_pdp_evaluations_total counter\n");
        for ([engine, verdict, reason], count) in self.pdp_evaluations.values() {
            out.push_str(&format!(
                "signet_pdp_evaluations_total{{wallet_scid=\"{scid}\",pdp_engine=\"{engine}\",verdict=\"{verdict}\",reason_code=\"{reason}\"}} {count}\n"
            ));
        }

        out.push_str("# HELP signet_task_transitions_total Task lifecycle state transitions.\n");
        out.push_str("# TYPE signet_task_transitions_total counter\n");
        for ([state, op], count) in self.task_transitions.values() {
            out.push_str(&format!(
                "signet_task_transitions_total{{wallet_scid=\"{scid}\",state=\"{}\",op=\"{}\"}} {count}\n",
                escape_prom(state),
                escape_prom(op)
            ));
        }

        out.push_str("# HELP signet_provider_executions_total Capability provider executions.\n");
        out.push_str("# TYPE signet_provider_executions_total counter\n");
        for ([provider, op, outcome], count) in self.provider_executions.values() {
            out.push_str(&format!(
                "signet_provider_executions_total{{wallet_scid=\"{scid}\",provider=\"{}\",op=\"{}\",outcome=\"{}\"}} {count}\n",
                escape_prom(provider),
                escape_prom(op),
                escape_prom(outcome)
            ));
        }

        out.push_str("# HELP signet_request_duration_ms A2A request latency histogram in ms.\n");
        out.push_str("# TYPE signet_request_duration_ms histogram\n");
        let mut cumulative = 0;
        for (idx, bound) in DURATION_BOUNDS_MS.iter().enumerate() {
            cumulative += buckets[idx];
            out.push_str(&format!(
                "signet_request_duration_ms_bucket{{wallet_scid=\"{scid}\",le=\"{bound}\"}} {}\n",
                cumulative
            ));
        }
        out.push_str(&format!(
            "signet_request_duration_ms_bucket{{wallet_scid=\"{scid}\",le=\"+Inf\"}} {}\n",
            buckets.iter().sum::<u64>()
        ));
        out.push_str(&format!(
            "signet_request_duration_ms_sum{{wallet_scid=\"{scid}\"}} {}\n",
            self.duration_sum_ms.load(Ordering::Relaxed)
        ));
        out.push_str(&format!(
            "signet_request_duration_ms_count{{wallet_scid=\"{scid}\"}} {}\n",
            buckets.iter().sum::<u64>()
        ));

        out.push_str(
            "# HELP signet_telemetry_dropped_total Telemetry records dropped due to full queue.\n",
        );
        out.push_str("# TYPE signet_telemetry_dropped_total counter\n");
        for (tier, counter) in [
            ("critical", &self.telemetry_dropped),
            ("perimeter", &self.perimeter_dropped),
        ] {
            out.push_str(&format!(
                "signet_telemetry_dropped_total{{wallet_scid=\"{scid}\",tier=\"{tier}\"}} {}\n",
                counter.load(Ordering::Relaxed)
            ));
        }

        out.push_str("# HELP signet_telemetry_export_errors_total OTLP export request failures.\n");
        out.push_str("# TYPE signet_telemetry_export_errors_total counter\n");
        out.push_str(&format!(
            "signet_telemetry_export_errors_total{{wallet_scid=\"{scid}\"}} {}\n",
            self.telemetry_export_errors.load(Ordering::Relaxed)
        ));

        out
    }

    pub fn to_otlp_payload(&self, resource_attrs: &[Value], start_ns: u64, now_ns: u64) -> Value {
        let buckets = self
            .duration_buckets
            .each_ref()
            .map(|v| v.load(Ordering::Relaxed));

        let sum_metric = |name: &str, points: Vec<Value>| -> Value {
            json!({
                "name": name,
                "unit": "1",
                "sum": {
                    "aggregationTemporality": 2,
                    "isMonotonic": true,
                    "dataPoints": points,
                }
            })
        };

        let a2a_points: Vec<Value> = self
            .a2a_requests
            .values()
            .map(|([method, outcome, reason], count)| {
                dp_int(
                    &[
                        Attr::str("method", method),
                        Attr::str("outcome", outcome),
                        Attr::str("reason", reason),
                    ],
                    start_ns,
                    now_ns,
                    count,
                )
            })
            .collect();
        let auth_points: Vec<Value> = self
            .auth_failures
            .values()
            .map(|([surface, reason], count)| {
                dp_int(
                    &[Attr::str("surface", surface), Attr::str("reason", reason)],
                    start_ns,
                    now_ns,
                    count,
                )
            })
            .collect();
        let grant_points: Vec<Value> = self
            .grant_decisions
            .values()
            .map(|([op, decision], count)| {
                dp_int(
                    &[Attr::str("op", op), Attr::str("decision", decision)],
                    start_ns,
                    now_ns,
                    count,
                )
            })
            .collect();
        let task_points: Vec<Value> = self
            .task_transitions
            .values()
            .map(|([state, op], count)| {
                dp_int(
                    &[Attr::str("state", state), Attr::str("op", op)],
                    start_ns,
                    now_ns,
                    count,
                )
            })
            .collect();
        let provider_points: Vec<Value> = self
            .provider_executions
            .values()
            .map(|([provider, op, outcome], count)| {
                dp_int(
                    &[
                        Attr::str("provider", provider),
                        Attr::str("op", op),
                        Attr::str("outcome", outcome),
                    ],
                    start_ns,
                    now_ns,
                    count,
                )
            })
            .collect();

        let bucket_counts = buckets.map(|n| n.to_string());
        let duration_metric = json!({
            "name": "signet.request.duration_ms",
            "unit": "ms",
            "histogram": {
                "aggregationTemporality": 2,
                "dataPoints": [{
                    "startTimeUnixNano": start_ns.to_string(),
                    "timeUnixNano": now_ns.to_string(),
                    "count": buckets.iter().sum::<u64>().to_string(),
                    "sum": self.duration_sum_ms.load(Ordering::Relaxed) as f64,
                    "bucketCounts": bucket_counts,
                    "explicitBounds": DURATION_BOUNDS_MS.iter().map(|b| *b as f64).collect::<Vec<_>>(),
                }]
            }
        });

        let dropped_points = [
            ("critical", &self.telemetry_dropped),
            ("perimeter", &self.perimeter_dropped),
        ]
        .into_iter()
        .map(|(tier, counter)| {
            dp_int(
                &[Attr::str("tier", tier)],
                start_ns,
                now_ns,
                counter.load(Ordering::Relaxed),
            )
        })
        .collect();
        let err_points = vec![dp_int(
            &[],
            start_ns,
            now_ns,
            self.telemetry_export_errors.load(Ordering::Relaxed),
        )];

        let pdp_points = self
            .pdp_evaluations
            .values()
            .map(|([engine, verdict, reason], count)| {
                dp_int(
                    &[
                        Attr::str("pdp_engine", engine),
                        Attr::str("verdict", verdict),
                        Attr::str("reason_code", reason),
                    ],
                    start_ns,
                    now_ns,
                    count,
                )
            })
            .collect::<Vec<_>>();
        let mut metrics = vec![duration_metric];
        if !a2a_points.is_empty() {
            metrics.push(sum_metric("signet.a2a.requests", a2a_points));
        }
        if !auth_points.is_empty() {
            metrics.push(sum_metric("signet.auth.failures", auth_points));
        }
        if !grant_points.is_empty() {
            metrics.push(sum_metric("signet.grant.decisions", grant_points));
        }
        if !task_points.is_empty() {
            metrics.push(sum_metric("signet.task.transitions", task_points));
        }
        if !provider_points.is_empty() {
            metrics.push(sum_metric("signet.provider.executions", provider_points));
        }
        if !pdp_points.is_empty() {
            metrics.push(sum_metric("signet.pdp.evaluations", pdp_points));
        }
        metrics.push(sum_metric("signet.telemetry.dropped", dropped_points));
        metrics.push(sum_metric("signet.telemetry.export_errors", err_points));

        json!({
            "resourceMetrics": [{
                "resource": { "attributes": resource_attrs },
                "scopeMetrics": [{
                    "scope": { "name": "signet", "version": env!("CARGO_PKG_VERSION") },
                    "metrics": metrics,
                }]
            }]
        })
    }
}

fn dp_int(attrs: &[Attr], start_ns: u64, now_ns: u64, value: u64) -> Value {
    json!({
        "attributes": attrs.iter().map(Attr::to_otlp).collect::<Vec<_>>(),
        "startTimeUnixNano": start_ns.to_string(),
        "timeUnixNano": now_ns.to_string(),
        "asInt": value.to_string(),
    })
}

fn escape_prom(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            c if c.is_control() => {}
            c => out.push(c),
        }
    }
    out
}

enum ExportMsg {
    Span(SpanRecord),
    Log(Box<ConnectionEvent>),
    Flush(oneshot::Sender<()>),
}

pub struct TelemetrySink {
    pub metrics: Arc<MetricsRegistry>,
    wallet_did: RwLock<String>,
    wallet_scid: String,
    instance_id: String,
    recent: RwLock<VecDeque<ConnectionEvent>>,
    perimeter_recent: RwLock<VecDeque<ConnectionEvent>>,
    next_seq: AtomicU64,
    tx: Option<mpsc::Sender<ExportMsg>>,
    perimeter_tx: Option<mpsc::Sender<ExportMsg>>,
}

impl TelemetrySink {
    pub fn start(config: OtelConfig, wallet_did: String, wallet_scid: String) -> Result<Arc<Self>> {
        Self::start_with_custody(config, wallet_did, wallet_scid, None)
    }

    pub fn start_with_custody(
        config: OtelConfig,
        wallet_did: String,
        wallet_scid: String,
        custody: Option<Arc<dyn crate::custody::CustodyBackend>>,
    ) -> Result<Arc<Self>> {
        use rand::RngCore;
        let mut bytes = [0u8; 16];
        rand::rngs::OsRng.fill_bytes(&mut bytes);
        bytes[6] = (bytes[6] & 0x0f) | 0x40;
        bytes[8] = (bytes[8] & 0x3f) | 0x80;
        let hex = hex::encode(bytes);
        let instance_id = format!(
            "{}-{}-{}-{}-{}",
            &hex[..8],
            &hex[8..12],
            &hex[12..16],
            &hex[16..20],
            &hex[20..]
        );
        let active = config.has_otlp_export() || config.json_stdout || config.audit_checkpoints;
        let (critical, critical_rx) = mpsc::channel(EXPORT_QUEUE_CAPACITY);
        let (perimeter, perimeter_rx) = mpsc::channel(PERIMETER_CAPACITY);
        let sink = Arc::new(Self {
            metrics: Arc::new(MetricsRegistry::default()),
            wallet_did: RwLock::new(wallet_did),
            wallet_scid,
            instance_id,
            recent: RwLock::default(),
            perimeter_recent: RwLock::default(),
            next_seq: AtomicU64::new(1),
            tx: active.then_some(critical),
            perimeter_tx: active.then_some(perimeter),
        });
        if active {
            let mut attrs = vec![
                Attr::str("service.name", &config.service_name),
                Attr::str("service.version", env!("CARGO_PKG_VERSION")),
                Attr::str("service.instance.id", &sink.instance_id),
                Attr::str("signet.wallet_scid", &sink.wallet_scid),
            ];
            for (k, v) in &config.resource_attributes {
                if !attrs.iter().any(|attr| attr.key == *k) {
                    attrs.push(Attr::str(k, v));
                }
            }
            let resource: Vec<Value> = attrs.iter().map(Attr::to_otlp).collect();
            let client = reqwest::Client::builder()
                .no_proxy()
                .redirect(reqwest::redirect::Policy::none())
                .connect_timeout(Duration::from_secs(2))
                .timeout(Duration::from_secs(5))
                .build()?;
            let signer =
                if config.audit_checkpoints {
                    Some(custody.ok_or_else(|| {
                        anyhow::anyhow!("audit checkpoints require wallet custody")
                    })?)
                } else {
                    None
                };
            let exporter = Exporter {
                client,
                config,
                resource,
                metrics: sink.metrics.clone(),
                sink: Arc::downgrade(&sink),
            };
            tokio::spawn(exporter.clone().run(critical_rx, true, signer));
            tokio::spawn(exporter.run(perimeter_rx, false, None));
        }
        Ok(sink)
    }

    pub fn update_wallet_did(&self, new_did: &str) {
        if let Ok(mut g) = self.wallet_did.write() {
            *g = new_did.to_owned();
        }
    }

    pub fn wallet_scid(&self) -> &str {
        &self.wallet_scid
    }

    pub fn finish_http(
        &self,
        trace: &TraceContext,
        method: &axum::http::Method,
        start: u64,
        mut response: axum::response::Response,
    ) -> axum::response::Response {
        let status = response.status();
        let mut attrs = vec![
            Attr::str(
                "http.request.method",
                match method.as_str() {
                    "GET" | "POST" | "DELETE" | "PUT" | "HEAD" | "OPTIONS" | "PATCH" => {
                        method.as_str()
                    }
                    _ => "_OTHER",
                },
            ),
            Attr::int("http.response.status_code", i64::from(status.as_u16())),
        ];
        if let Some(addr) = &trace.server_address {
            attrs.push(Attr::str("server.address", addr));
        }
        if let Some(port) = trace.server_port {
            attrs.push(Attr::int("server.port", port));
        }
        if let Some(peer) = &trace.peer {
            attrs.push(Attr::str("network.peer.address", peer));
            attrs.push(Attr::str("client.address", peer));
        }
        self.record_span(SpanRecord {
            trace_id: trace.trace_id.clone(),
            span_id: trace.span_id.clone(),
            parent_span_id: trace.parent_span_id.clone(),
            name: "signet.http.request".into(),
            kind: 2,
            start_unix_ns: start,
            end_unix_ns: now_unix_ns(),
            ok: !status.is_server_error(),
            status_message: status
                .is_server_error()
                .then(|| status.as_u16().to_string()),
            attributes: attrs,
        });
        response.headers_mut().insert(
            "traceparent",
            trace
                .format_traceparent()
                .parse()
                .expect("generated traceparent"),
        );
        response
    }

    pub fn record_span(&self, span: SpanRecord) {
        let operational = matches!(
            span.name.as_str(),
            "signet.http.request" | "signet.a2a.request" | "signet.auth.verify"
        );
        let (sender, dropped) = if operational {
            (&self.perimeter_tx, &self.metrics.perimeter_dropped)
        } else {
            (&self.tx, &self.metrics.telemetry_dropped)
        };
        if let Some(tx) = sender
            && tx.try_send(ExportMsg::Span(span)).is_err()
        {
            dropped.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub fn emit_event(&self, trace: &TraceContext, draft: ConnectionEventDraft) -> ConnectionEvent {
        let occurred_unix_ns = now_unix_ns();
        let occurred_at = i64::try_from(occurred_unix_ns / 1_000_000_000).unwrap_or(0);
        let (severity_number, severity_text) = match draft.outcome {
            "denied" => (13u8, "WARN"),
            "failed" => (17u8, "ERROR"),
            _ => (9u8, "INFO"),
        };
        let wallet_did = self
            .wallet_did
            .read()
            .map(|g| g.clone())
            .unwrap_or_default();
        let perimeter = matches!(
            draft.event_type,
            "a2a.auth_rejected"
                | "a2a.rate_limited"
                | "a2a.host_rejected"
                | "a2a.timeout"
                | "a2a.protocol_rejected"
                | "owner.csrf_blocked"
                | "owner.auth_rejected"
                | "account.oauth_callback_failed"
        );
        let surface = draft
            .surface
            .or(trace.surface)
            .unwrap_or(match draft.category {
                "portability" => "cli",
                "a2a" | "task" => "a2a",
                _ => "owner",
            });
        let actor = draft.actor.unwrap_or_else(|| {
            if perimeter {
                "perimeter".into()
            } else if surface == "owner" {
                "owner:loopback".into()
            } else if let Some(did) = &draft.agent_did {
                format!("agent:{did}")
            } else {
                "system".into()
            }
        });
        let (recent, capacity, tx, dropped) = if perimeter {
            (
                &self.perimeter_recent,
                PERIMETER_CAPACITY,
                &self.perimeter_tx,
                &self.metrics.perimeter_dropped,
            )
        } else {
            (
                &self.recent,
                RECENT_EVENT_CAPACITY,
                &self.tx,
                &self.metrics.telemetry_dropped,
            )
        };
        // Assign sequence and enqueue in the same tier's insertion order.
        let mut ring = recent.write().expect("recent event ring");
        let mut audit = draft.audit;
        if let Some(proof) = trace.proof.as_deref() {
            audit.caller_kid.clone_from(&proof.caller_kid);
            audit.proof_typ.clone_from(&proof.proof_typ);
            audit.proof_purpose.clone_from(&proof.proof_purpose);
            audit.proof_jti.clone_from(&proof.proof_jti);
            audit.proof_exp = proof.proof_exp;
            audit.content_sha256.clone_from(&proof.content_sha256);
        }
        audit.server_address.clone_from(&trace.server_address);
        audit.server_port = trace.server_port;
        audit.network_peer_address.clone_from(&trace.peer);
        audit.client_address.clone_from(&trace.peer);
        let event = ConnectionEvent {
            instance_id: self.instance_id.clone(),
            tier: if perimeter { "perimeter" } else { "critical" }.into(),
            audit,
            actor,
            surface: surface.into(),
            seq: self.next_seq.fetch_add(1, Ordering::Relaxed),
            occurred_at,
            occurred_utc: format_utc(occurred_at),
            occurred_unix_ns,
            category: draft.category.to_owned(),
            event_type: draft.event_type.to_owned(),
            outcome: draft.outcome.to_owned(),
            severity_text: severity_text.to_owned(),
            severity_number,
            trace_id: trace.trace_id.clone(),
            span_id: trace.span_id.clone(),
            wallet_did,
            wallet_scid: self.wallet_scid.clone(),
            agent_did: draft.agent_did,
            grant_id: draft
                .grant_id
                .filter(|id| crate::identity::valid_request_id(id)),
            task_id: draft
                .task_id
                .filter(|id| crate::identity::valid_request_id(id)),
            context_id: draft.context_id,
            request_id: draft.request_id,
            a2a_message_id: draft.a2a_message_id,
            op: draft.op,
            decision: draft.decision,
            reason_code: draft.reason_code,
            app_origin: draft.app_origin,
            account_label: draft.account_label,
            used_calls: draft.used_calls,
            limit_calls: draft.limit_calls,
            step_up: draft.step_up,
            old_did: draft.old_did,
            new_did: draft.new_did,
            rotated_key: draft.rotated_key,
            duration_ms: draft.duration_ms,
        };

        if ring.len() >= capacity {
            ring.pop_front();
        }
        ring.push_back(event.clone());
        if event.event_type != "audit.checkpoint"
            && let Some(tx) = tx
            && tx
                .try_send(ExportMsg::Log(Box::new(event.clone())))
                .is_err()
        {
            dropped.fetch_add(1, Ordering::Relaxed);
        }
        event
    }

    pub fn recent_events(&self, filter: &RecentEventsFilter) -> Vec<ConnectionEvent> {
        let limit = filter.limit.unwrap_or(100).clamp(1, RECENT_EVENT_CAPACITY);
        let Ok(ring) = self.recent.read() else {
            return Vec::new();
        };
        let perimeter = self.perimeter_recent.read().expect("perimeter event ring");
        let mut events: Vec<_> = ring
            .iter()
            .chain(perimeter.iter())
            .filter(|evt| {
                filter
                    .agent_did
                    .as_deref()
                    .is_none_or(|d| evt.agent_did.as_deref() == Some(d))
                    && filter.category.as_ref().is_none_or(|c| &evt.category == c)
            })
            .collect();
        events.sort_unstable_by_key(|e| std::cmp::Reverse(e.seq));
        events.into_iter().take(limit).cloned().collect()
    }

    pub async fn flush(&self) {
        for tx in [&self.tx, &self.perimeter_tx].into_iter().flatten() {
            let (send, recv) = oneshot::channel();
            if tx.send(ExportMsg::Flush(send)).await.is_ok() {
                let _ = recv.await;
            }
        }
    }
}

#[derive(Clone)]
struct Exporter {
    client: reqwest::Client,
    config: OtelConfig,
    resource: Vec<Value>,
    metrics: Arc<MetricsRegistry>,
    sink: std::sync::Weak<TelemetrySink>,
}

#[derive(Default)]
struct CheckpointBatch {
    records: Vec<ConnectionEvent>,
    number: u64,
    previous: Option<String>,
}

impl CheckpointBatch {
    async fn seal(
        &mut self,
        exporter: &Exporter,
        signer: &dyn crate::custody::CustodyBackend,
    ) -> Result<Option<ConnectionEvent>> {
        if self.records.is_empty() {
            return Ok(None);
        }
        let records = std::mem::take(&mut self.records);
        let first = &records[0];
        let last = &records[records.len() - 1];
        let canonical = crate::identity::canonical_json_bytes(&Value::Array(
            records.iter().map(ConnectionEvent::to_otlp).collect(),
        ))?;
        let claims = json!({
            "iss": last.wallet_did, "wallet_scid": last.wallet_scid, "instance_id":last.instance_id,
            "checkpoint_seq":self.number+1, "seq_start":first.seq, "seq_end":last.seq,
            "event_count":records.len(), "batch_sha256":crate::identity::sha256_hex(&canonical),
            "prev_checkpoint_sha256":self.previous,"iat":crate::identity::now(),
        });
        let jws = signer
            .sign_jws("signet-audit-checkpoint+jwt", &claims)
            .await?;
        self.number += 1;
        self.previous = Some(crate::identity::sha256_hex(jws.as_bytes()));
        let Some(sink) = exporter.sink.upgrade() else {
            return Ok(None);
        };
        Ok(Some(sink.emit_event(
            &TraceContext::from_traceparent(None),
            ConnectionEventDraft {
                category: "audit",
                event_type: "audit.checkpoint",
                outcome: "ok",
                actor: Some("system:audit".into()),
                surface: Some("cli"),
                audit: AuditFields {
                    checkpoint_jws: Some(jws),
                    ..Default::default()
                },
                ..Default::default()
            },
        )))
    }
}

impl Exporter {
    async fn run(
        self,
        mut rx: mpsc::Receiver<ExportMsg>,
        critical: bool,
        signer: Option<Arc<dyn crate::custody::CustodyBackend>>,
    ) {
        let mut spans = Vec::new();
        let mut logs = Vec::new();
        let mut checkpoint = CheckpointBatch::default();
        let mut flush_tick = tokio::time::interval(Duration::from_millis(250));
        let mut last_metrics = tokio::time::Instant::now();
        let mut last_checkpoint = tokio::time::Instant::now();
        let start_ns = now_unix_ns();
        loop {
            let mut ack = None;
            let mut done = false;
            let mut flush = false;
            tokio::select! {
                msg = rx.recv() => match msg {
                    Some(ExportMsg::Span(s)) => spans.push(s),
                    Some(ExportMsg::Log(l)) => {
                        if signer.is_some() { checkpoint.records.push((*l).clone()); }
                        self.stdout(&l);
                        logs.push(*l);
                    }
                    Some(ExportMsg::Flush(a)) => ack=Some(a),
                    None => done=true,
                },
                _ = flush_tick.tick() => flush=true,
            }
            let force = done || ack.is_some();
            if let Some(signer) = signer.as_deref()
                && (force
                    || checkpoint.records.len() >= 64
                    || last_checkpoint.elapsed() >= Duration::from_secs(60))
            {
                match checkpoint.seal(&self, signer).await {
                    Ok(Some(evt)) => {
                        self.stdout(&evt);
                        logs.push(evt);
                    }
                    Ok(None) => {}
                    Err(_) => {
                        self.metrics
                            .telemetry_export_errors
                            .fetch_add(1, Ordering::Relaxed);
                    }
                }
                last_checkpoint = tokio::time::Instant::now();
            }
            if flush || force || logs.len() >= EXPORT_BATCH_SIZE {
                flush_logs(
                    &self.client,
                    &self.config,
                    &self.resource,
                    &mut logs,
                    &self.metrics,
                )
                .await;
                logs.clear();
            }
            if flush || force || spans.len() >= EXPORT_BATCH_SIZE {
                flush_spans(
                    &self.client,
                    &self.config,
                    &self.resource,
                    &mut spans,
                    &self.metrics,
                )
                .await;
                spans.clear();
            }
            if critical && (force || last_metrics.elapsed() >= Duration::from_secs(10)) {
                flush_metrics(
                    &self.client,
                    &self.config,
                    &self.resource,
                    &self.metrics,
                    start_ns,
                )
                .await;
                last_metrics = tokio::time::Instant::now();
            }
            if let Some(a) = ack {
                let _ = a.send(());
            }
            if done {
                break;
            }
        }
    }

    fn stdout(&self, event: &ConnectionEvent) {
        if self.config.json_stdout
            && let Ok(line) = serde_json::to_string(event)
        {
            use std::io::Write;
            let _ = writeln!(std::io::stdout().lock(), "{line}");
        }
    }
}

async fn post_otlp(
    client: &reqwest::Client,
    url: &str,
    headers: &[(String, String)],
    payload: &Value,
    metrics: &MetricsRegistry,
) {
    let mut req = client
        .post(url)
        .header("content-type", "application/json")
        .json(payload);
    for (k, v) in headers {
        req = req.header(k.as_str(), v.as_str());
    }
    match req.send().await {
        Ok(mut resp) if resp.status() == reqwest::StatusCode::OK => {
            let accepted = async {
                let mut body = Vec::new();
                while let Some(chunk) = resp.chunk().await? {
                    ensure!(
                        body.len() + chunk.len() <= 64 * 1024,
                        "oversize collector response"
                    );
                    body.extend_from_slice(&chunk);
                }
                if body.is_empty() {
                    return Ok::<_, anyhow::Error>(true);
                }
                let response: Value = serde_json::from_slice(&body)?;
                Ok(response["partialSuccess"].as_object().is_none_or(|fields| {
                    ["rejectedLogRecords", "rejectedSpans", "rejectedDataPoints"]
                        .iter()
                        .all(|k| {
                            fields
                                .get(*k)
                                .is_none_or(|v| v.as_u64() == Some(0) || v.as_str() == Some("0"))
                        })
                }))
            }
            .await;
            if !matches!(accepted, Ok(true)) {
                metrics
                    .telemetry_export_errors
                    .fetch_add(1, Ordering::Relaxed);
            }
        }
        _ => {
            metrics
                .telemetry_export_errors
                .fetch_add(1, Ordering::Relaxed);
        }
    }
}

async fn flush_spans(
    client: &reqwest::Client,
    config: &OtelConfig,
    resource_attrs: &[Value],
    buf: &mut Vec<SpanRecord>,
    metrics: &MetricsRegistry,
) {
    if buf.is_empty() {
        return;
    }
    let spans: Vec<Value> = buf.drain(..).map(|s| s.to_otlp()).collect();
    if let Some(url) = &config.traces_endpoint {
        let payload = json!({
            "resourceSpans": [{
                "resource": { "attributes": resource_attrs },
                "scopeSpans": [{
                    "scope": { "name": "signet", "version": env!("CARGO_PKG_VERSION") },
                    "spans": spans,
                }]
            }]
        });
        post_otlp(client, url, &config.headers, &payload, metrics).await;
    }
}

async fn flush_logs(
    client: &reqwest::Client,
    config: &OtelConfig,
    resource_attrs: &[Value],
    buf: &mut Vec<ConnectionEvent>,
    metrics: &MetricsRegistry,
) {
    if buf.is_empty() {
        return;
    }
    let records: Vec<Value> = buf.drain(..).map(|e| e.to_otlp()).collect();
    if let Some(url) = &config.logs_endpoint {
        let payload = json!({
            "resourceLogs": [{
                "resource": { "attributes": resource_attrs },
                "scopeLogs": [{
                    "scope": { "name": "signet", "version": env!("CARGO_PKG_VERSION") },
                    "logRecords": records,
                }]
            }]
        });
        post_otlp(client, url, &config.headers, &payload, metrics).await;
    }
}

async fn flush_metrics(
    client: &reqwest::Client,
    config: &OtelConfig,
    resource_attrs: &[Value],
    metrics: &MetricsRegistry,
    start_ns: u64,
) {
    if let Some(url) = &config.metrics_endpoint {
        let payload = metrics.to_otlp_payload(resource_attrs, start_ns, now_unix_ns());
        post_otlp(client, url, &config.headers, &payload, metrics).await;
    }
}

#[allow(clippy::too_many_arguments)]
pub async fn emit_portability_event(
    custody: Arc<dyn crate::custody::CustodyBackend>,
    wallet_did: String,
    wallet_scid: String,
    span_name: &str,
    event_type: &'static str,
    old_did: Option<String>,
    new_did: Option<String>,
    rotated_key: Option<bool>,
) {
    let Ok(mut cfg) = OtelConfig::from_env(None, None) else {
        return;
    };
    if !cfg.has_otlp_export() {
        return;
    }
    // Keep one-shot CLI stdout clean for machine-parsed DIDs.
    cfg.json_stdout = false;
    let Ok(sink) = TelemetrySink::start_with_custody(cfg, wallet_did, wallet_scid, Some(custody))
    else {
        return;
    };
    let trace = TraceContext::from_traceparent(None);
    let now_ns = now_unix_ns();
    sink.record_span(SpanRecord {
        trace_id: trace.trace_id.clone(),
        span_id: trace.span_id.clone(),
        parent_span_id: None,
        name: span_name.to_owned(),
        kind: 1,
        start_unix_ns: now_ns,
        end_unix_ns: now_ns,
        ok: true,
        status_message: None,
        attributes: vec![
            Attr::str("signet.wallet_scid", sink.wallet_scid()),
            Attr::bool("signet.rotated_key", rotated_key.unwrap_or(false)),
        ],
    });
    sink.emit_event(
        &trace,
        ConnectionEventDraft {
            category: "portability",
            event_type,
            outcome: "ok",
            decision: Some("completed".into()),
            old_did,
            new_did,
            rotated_key,
            ..Default::default()
        },
    );
    sink.flush().await;
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    #[test]
    fn concurrent_updates_share_one_series_and_count_each_observation() {
        let registry = MetricsRegistry::default();
        std::thread::scope(|scope| {
            for latency in [1, 5, 9, 2000] {
                let registry = &registry;
                scope.spawn(move || {
                    for _ in 0..200 {
                        registry.record_a2a_request("GetTask", "ok", "none", latency);
                    }
                });
            }
        });
        assert_eq!(
            registry
                .a2a_requests
                .values()
                .map(|(_, n)| n)
                .collect::<Vec<_>>(),
            [800]
        );
        let payload = registry.to_otlp_payload(&[], 1, 2);
        let histogram = &payload["resourceMetrics"][0]["scopeMetrics"][0]["metrics"][0]["histogram"]
            ["dataPoints"][0];
        assert_eq!(histogram["count"], "800");
        assert_eq!(
            histogram["bucketCounts"],
            json!(["200", "200", "200", "0", "0", "0", "0", "0", "200"])
        );
    }

    #[tokio::test]
    async fn perimeter_pressure_preserves_custody_capacity() -> Result<()> {
        let collector = TcpListener::bind("127.0.0.1:0").await?;
        let sink = TelemetrySink::start(
            OtelConfig {
                logs_endpoint: Some(format!("http://{}/v1/logs", collector.local_addr()?)),
                ..Default::default()
            },
            "did:example:alice".into(),
            "wallet".into(),
        )?;
        let trace = TraceContext::from_traceparent(None);
        for event_type in ["grant.created", "task.approved"] {
            sink.emit_event(
                &trace,
                ConnectionEventDraft {
                    category: "grant",
                    event_type,
                    outcome: "ok",
                    ..Default::default()
                },
            );
            for _ in 0..2 * PERIMETER_CAPACITY {
                sink.emit_event(
                    &trace,
                    ConnectionEventDraft {
                        category: "a2a",
                        event_type: "a2a.auth_rejected",
                        outcome: "denied",
                        ..Default::default()
                    },
                );
            }
        }
        assert_eq!(sink.recent.read().unwrap().len(), 2);
        assert_eq!(
            sink.perimeter_recent.read().unwrap().len(),
            PERIMETER_CAPACITY
        );
        assert!(sink.metrics.perimeter_dropped.load(Ordering::Relaxed) > 0);
        assert_eq!(sink.metrics.telemetry_dropped.load(Ordering::Relaxed), 0);
        Ok(())
    }

    #[tokio::test]
    async fn hung_collector_does_not_block_recording_and_counts_overflow() -> Result<()> {
        let collector = TcpListener::bind("127.0.0.1:0").await?;
        let config = OtelConfig {
            logs_endpoint: Some(format!("http://{}/v1/logs", collector.local_addr()?)),
            ..OtelConfig::default()
        };
        let sink = TelemetrySink::start(config, "did:example:wallet".into(), "test".into())?;
        let trace = TraceContext::from_traceparent(None);
        for _ in 0..(EXPORT_QUEUE_CAPACITY * 2) {
            sink.emit_event(
                &trace,
                ConnectionEventDraft {
                    category: "task",
                    event_type: "task.completed",
                    outcome: "ok",
                    ..Default::default()
                },
            );
        }
        assert!(sink.metrics.telemetry_dropped.load(Ordering::Relaxed) > 0);
        assert_eq!(sink.recent.read().unwrap().len(), RECENT_EVENT_CAPACITY);
        let (_connection, _) =
            tokio::time::timeout(Duration::from_secs(2), collector.accept()).await??;
        tokio::time::timeout(Duration::from_secs(8), async {
            while sink.metrics.telemetry_export_errors.load(Ordering::Relaxed) == 0 {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await?;
        Ok(())
    }
}

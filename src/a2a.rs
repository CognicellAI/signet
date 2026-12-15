//! Layer-3 Public A2A 1.0 Deterministic Wallet Agent Surface (ADR-0007).
//!
//! Aligned with the A2A v1.0.0 specification (`https://a2a-protocol.org/latest/specification/`):
//! - `GET /.well-known/did.json` (active `did:webvh` DID Document)
//! - `GET /.well-known/did.jsonl` (verifiable `did:webvh` log history)
//! - `GET /.well-known/agent-card.json` (DID-signed A2A 1.0 Agent Card, JCS + `typ: "JOSE"`)
//! - `POST /a2a` (A2A 1.0 JSON-RPC: `SendMessage`, `SendStreamingMessage`, `GetTask`,
//!   `CancelTask`, `SubscribeToTask`)

use crate::{
    identity,
    policy::{PolicyDenied, RateLimited, RequestConflict, TaskRecord},
    runtime::{RequestProofHeaders, WalletService},
    telemetry::{Attr, AuditFields, ConnectionEventDraft, SpanRecord, TraceContext, now_unix_ns},
};
use axum::{
    Json, Router,
    body::Bytes,
    extract::{ConnectInfo, DefaultBodyLimit, State},
    http::{HeaderMap, Request, StatusCode, header},
    middleware::{self, Next},
    response::{
        IntoResponse, Response,
        sse::{Event, KeepAlive, Sse},
    },
    routing::{get, post},
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    collections::HashMap,
    convert::Infallible,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::sync::Mutex;
use tokio_stream::Stream;
use tower::limit::ConcurrencyLimitLayer;

const RATE_WINDOW: Duration = Duration::from_secs(10);
const RATE_LIMIT_PER_WINDOW: u32 = 120;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(40);

#[derive(Clone)]
struct IpRateLimiter {
    limit: u32,
    buckets: Arc<Mutex<HashMap<IpAddr, (Instant, u32)>>>,
}

impl IpRateLimiter {
    fn new(limit: u32) -> Self {
        Self {
            limit,
            buckets: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    async fn allow(&self, ip: IpAddr) -> bool {
        let now = Instant::now();
        let mut map = self.buckets.lock().await;
        if map.len() > 4096 {
            map.retain(|_, (ts, _)| now.duration_since(*ts) < RATE_WINDOW);
        }
        let entry = map.entry(ip).or_insert((now, 0));
        if now.duration_since(entry.0) >= RATE_WINDOW {
            *entry = (now, 1);
            true
        } else if entry.1 < self.limit {
            entry.1 += 1;
            true
        } else {
            false
        }
    }
}

#[derive(Deserialize)]
struct JsonRpcRequest {
    jsonrpc: String,
    #[serde(default)]
    id: Value,
    method: String,
    #[serde(default)]
    params: Value,
}

fn rpc_ok(id: Value, result: Value) -> Response {
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "application/json")],
        Json(json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": result,
        })),
    )
        .into_response()
}

fn rpc_err(status: StatusCode, id: Value, code: i64, message: &str) -> Response {
    let mut response = (
        status,
        [(header::CONTENT_TYPE, "application/json")],
        Json(json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": {
                "code": code,
                "message": message,
            },
        })),
    )
        .into_response();
    response.extensions_mut().insert(RpcErrorCode(code));
    response
}

#[derive(Clone, Copy)]
struct RpcErrorCode(i64);

type PublicGuard = (IpRateLimiter, Arc<Vec<String>>, Arc<WalletService>);

async fn public_guard(
    State((limiter, allowed_hosts, service)): State<PublicGuard>,
    mut req: Request<axum::body::Body>,
    next: Next,
) -> Response {
    let trace = TraceContext::ingress(&req, "a2a");
    let method = req.method().clone();
    let start = now_unix_ns();
    let reject = |event, reason, status, msg| {
        service
            .telemetry
            .metrics
            .record_auth_failure("a2a_guard", reason);
        service.telemetry.emit_event(
            &trace,
            ConnectionEventDraft {
                category: "a2a",
                event_type: event,
                outcome: "denied",
                decision: Some("deny".into()),
                reason_code: Some(reason.into()),
                ..Default::default()
            },
        );
        service.telemetry.finish_http(
            &trace,
            &method,
            start,
            (status, Json(json!({"error":msg}))).into_response(),
        )
    };
    if !allowed_hosts.is_empty() {
        let host_ok = req
            .headers()
            .get(header::HOST)
            .and_then(|v| v.to_str().ok())
            .and_then(|raw| raw.parse::<axum::http::uri::Authority>().ok())
            .is_some_and(|auth| {
                let req_host = auth
                    .host()
                    .trim_matches('[')
                    .trim_matches(']')
                    .to_ascii_lowercase();
                let req_port = auth.port_u16();
                allowed_hosts.iter().any(|allowed| {
                    if let Ok(a) = allowed.trim().parse::<axum::http::uri::Authority>() {
                        let ah = a
                            .host()
                            .trim_matches('[')
                            .trim_matches(']')
                            .to_ascii_lowercase();
                        ah == req_host && (a.port_u16().is_none() || a.port_u16() == req_port)
                    } else {
                        allowed.trim().eq_ignore_ascii_case(&req_host)
                    }
                })
            });
        if !host_ok {
            return reject(
                "a2a.host_rejected",
                "host_rejected",
                StatusCode::FORBIDDEN,
                "disallowed Host header",
            );
        }
    }

    let ip = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ci| ci.0.ip())
        .unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST));

    if !limiter.allow(ip).await {
        return reject(
            "a2a.rate_limited",
            "ip_rate_limit",
            StatusCode::TOO_MANY_REQUESTS,
            "rate limit exceeded",
        );
    }

    req.extensions_mut().insert(trace.child());
    match tokio::time::timeout(REQUEST_TIMEOUT, next.run(req)).await {
        Ok(res) => service.telemetry.finish_http(&trace, &method, start, res),
        Err(_) => reject(
            "a2a.timeout",
            "timeout",
            StatusCode::GATEWAY_TIMEOUT,
            "request timed out",
        ),
    }
}

async fn get_did_jsonl(State(service): State<Arc<WalletService>>) -> Response {
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "application/jsonl")],
        service.current_history(),
    )
        .into_response()
}

async fn get_did_json(State(service): State<Arc<WalletService>>) -> Response {
    let history = service.current_history();
    let did = service.store.wallet_did();
    match identity::validate_history(&did, &history) {
        Ok(h) => (
            StatusCode::OK,
            [(header::CONTENT_TYPE, "application/did+json")],
            Json(h.document),
        )
            .into_response(),
        Err(_) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": "invalid wallet DID history" })),
        )
            .into_response(),
    }
}

async fn get_agent_card(State(service): State<Arc<WalletService>>) -> Response {
    match service.build_signed_agent_card().await {
        Ok(card) => (
            StatusCode::OK,
            [
                (header::CONTENT_TYPE, "application/json"),
                (header::CACHE_CONTROL, "max-age=60"),
            ],
            Json(card),
        )
            .into_response(),
        Err(_) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": "failed to build signed agent card" })),
        )
            .into_response(),
    }
}

fn content_type_is_json(headers: &HeaderMap) -> bool {
    headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(|s| {
            s.split(';')
                .next()
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase()
        })
        .is_some_and(|ct| ct == "application/json" || ct == "application/a2a+json")
}

fn a2a_version_supported(headers: &HeaderMap) -> bool {
    let Some(raw) = headers.get("a2a-version").and_then(|v| v.to_str().ok()) else {
        return true;
    };
    let v = raw.trim();
    v.is_empty() || v == "1.0" || v == "1.0.0"
}

fn bounded_rpc_id(value: &str) -> Option<String> {
    value
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b"_-.:/".contains(&b))
        .then(|| value.chars().take(64).collect())
}

async fn post_a2a(
    State(service): State<Arc<WalletService>>,
    axum::Extension(mut trace): axum::Extension<TraceContext>,
    headers: HeaderMap,
    raw_body: Bytes,
) -> Response {
    let mut attributes = vec![
        Attr::str("rpc.system.name", "jsonrpc"),
        Attr::str("jsonrpc.protocol.version", "2.0"),
    ];
    let start_ns = now_unix_ns();
    let (response, method, outcome, reason) =
        post_a2a_inner(&service, &headers, raw_body, &mut trace, &mut attributes).await;
    let end_ns = now_unix_ns();
    let duration_ms = (end_ns.saturating_sub(start_ns)) / 1_000_000;

    service
        .telemetry
        .metrics
        .record_a2a_request(method, outcome, reason, duration_ms);
    if let Some(code) = response.extensions().get::<RpcErrorCode>() {
        attributes.push(Attr::str("rpc.status_code", code.0.to_string()));
    }
    attributes.extend([
        Attr::str(
            "rpc.method",
            if method == "unknown" {
                "_OTHER"
            } else {
                method
            },
        ),
        Attr::str("signet.outcome", outcome),
        Attr::str("signet.reason_code", reason),
    ]);
    if matches!(
        reason,
        "unsupported_content_type"
            | "unsupported_a2a_version"
            | "invalid_json"
            | "invalid_jsonrpc"
            | "method_not_found"
            | "invalid_params"
            | "terminal_task"
            | "task_not_found"
            | "task_not_owned"
    ) {
        let agent_did = trace
            .proof
            .as_ref()
            .and_then(|proof| proof.caller_kid.as_deref())
            .and_then(|k| k.split_once('#'))
            .map(|(did, _)| did.to_owned());
        let event_type = if reason == "task_not_owned" {
            "a2a.policy_denied"
        } else {
            "a2a.protocol_rejected"
        };
        let actor = agent_did.as_ref().map(|did| format!("agent:{did}"));
        service.telemetry.emit_event(
            &trace,
            ConnectionEventDraft {
                category: "a2a",
                event_type,
                outcome: "denied",
                actor,
                agent_did,
                reason_code: Some(reason.into()),
                decision: Some("deny".into()),
                ..Default::default()
            },
        );
    }
    service.telemetry.record_span(SpanRecord {
        trace_id: trace.trace_id.clone(),
        span_id: trace.span_id.clone(),
        parent_span_id: trace.parent_span_id.clone(),
        name: "signet.a2a.request".into(),
        kind: 2,
        start_unix_ns: start_ns,
        end_unix_ns: end_ns,
        ok: outcome == "ok",
        status_message: (outcome != "ok").then(|| reason.to_owned()),
        attributes,
    });
    response
}

/// Copy the raw proof-header field values (in arrival order) into the transport-neutral
/// structure. Values that are not valid HTTP visible ASCII are dropped and therefore
/// fail closed as missing headers downstream.
fn a2a_proof_headers(headers: &HeaderMap) -> RequestProofHeaders {
    fn collect(headers: &HeaderMap, name: &'static str) -> Vec<String> {
        headers
            .get_all(name)
            .iter()
            .filter_map(|value| value.to_str().ok())
            .map(|value| value.trim().to_owned())
            .collect()
    }
    RequestProofHeaders {
        authorization: collect(headers, "authorization"),
        signature: collect(headers, "signature"),
        signature_input: collect(headers, "signature-input"),
        content_digest: collect(headers, "content-digest"),
        a2a_target_did: collect(headers, "a2a-target-did"),
    }
}

async fn post_a2a_inner(
    service: &Arc<WalletService>,
    headers: &HeaderMap,
    raw_body: Bytes,
    trace: &mut TraceContext,
    attributes: &mut Vec<Attr>,
) -> (Response, &'static str, &'static str, &'static str) {
    if !content_type_is_json(headers) {
        return (
            rpc_err(
                StatusCode::BAD_REQUEST,
                Value::Null,
                -32005,
                "Content-Type must be application/json or application/a2a+json",
            ),
            "unknown",
            "error",
            "unsupported_content_type",
        );
    }

    if !a2a_version_supported(headers) {
        return (
            rpc_err(
                StatusCode::BAD_REQUEST,
                Value::Null,
                -32009,
                "Unsupported A2A-Version; expected 1.0",
            ),
            "unknown",
            "error",
            "unsupported_a2a_version",
        );
    }

    let proof_headers = a2a_proof_headers(headers);
    let (hdr, claims) = match service
        .verify_a2a_request_traced(&proof_headers, &raw_body, trace)
        .await
    {
        Ok(verified) => verified,
        Err(err) => {
            if err.downcast_ref::<PolicyDenied>().is_some() {
                return (
                    rpc_err(StatusCode::FORBIDDEN, Value::Null, -32001, "access denied"),
                    "unknown",
                    "denied",
                    "policy_denied",
                );
            }
            if err.downcast_ref::<RateLimited>().is_some() {
                return (
                    rpc_err(
                        StatusCode::TOO_MANY_REQUESTS,
                        Value::Null,
                        -32029,
                        "rate limit exceeded",
                    ),
                    "unknown",
                    "denied",
                    "rate_limited",
                );
            }
            return (
                rpc_err(
                    StatusCode::UNAUTHORIZED,
                    Value::Null,
                    -32001,
                    "invalid or expired request proof",
                ),
                "unknown",
                "denied",
                "auth_failed",
            );
        }
    };

    trace.proof = Some(Arc::new(AuditFields::verified_proof(&hdr, &claims)));
    let rpc: JsonRpcRequest = match serde_json::from_slice::<
        crate::providers::declarative::document::Document<false>,
    >(&raw_body)
    .and_then(|doc| serde_json::from_value(doc.0))
    {
        Ok(r) => r,
        Err(_) => {
            return (
                rpc_err(
                    StatusCode::BAD_REQUEST,
                    Value::Null,
                    -32700,
                    "invalid JSON-RPC",
                ),
                "unknown",
                "error",
                "invalid_json",
            );
        }
    };
    if let Some(id) = rpc
        .id
        .as_str()
        .and_then(bounded_rpc_id)
        .or_else(|| rpc.id.as_i64().map(|n| n.to_string()))
        .or_else(|| rpc.id.as_u64().map(|n| n.to_string()))
    {
        attributes.push(Attr::str("jsonrpc.request.id", id));
    }
    if !matches!(
        rpc.method.as_str(),
        "SendMessage"
            | "SendStreamingMessage"
            | "GetTask"
            | "CancelTask"
            | "SubscribeToTask"
            | "GetExtendedAgentCard"
    ) && let Some(original) = bounded_rpc_id(&rpc.method)
    {
        attributes.push(Attr::str("rpc.method_original", original));
    }
    if rpc.jsonrpc != "2.0" {
        return (
            rpc_err(
                StatusCode::BAD_REQUEST,
                rpc.id,
                -32600,
                "jsonrpc must be 2.0",
            ),
            "unknown",
            "error",
            "invalid_jsonrpc",
        );
    }

    match rpc.method.as_str() {
        "GetExtendedAgentCard" => {
            let method = "GetExtendedAgentCard";
            if !(rpc.params.is_null() || rpc.params.as_object().is_some_and(|p| p.is_empty())) {
                return (
                    rpc_err(
                        StatusCode::BAD_REQUEST,
                        rpc.id,
                        -32602,
                        "expected empty parameters",
                    ),
                    method,
                    "error",
                    "invalid_params",
                );
            }
            let (mut response, outcome, reason) = match service.discovery_card(&hdr, &claims).await
            {
                Ok((card, count)) => {
                    attributes.push(Attr::int("signet.discovery.result_count", count as i64));
                    (rpc_ok(rpc.id, card), "ok", "none")
                }
                Err(e) if e.is::<PolicyDenied>() => (
                    rpc_err(StatusCode::FORBIDDEN, rpc.id, -32001, "access denied"),
                    "denied",
                    "policy_denied",
                ),
                Err(e) if e.to_string() == "discovery catalog too large" => (
                    rpc_err(
                        StatusCode::BAD_REQUEST,
                        rpc.id,
                        -32011,
                        "discovery catalog too large",
                    ),
                    "error",
                    "catalog_too_large",
                ),
                Err(_) => (
                    rpc_err(
                        StatusCode::SERVICE_UNAVAILABLE,
                        rpc.id,
                        -32603,
                        "catalog unavailable",
                    ),
                    "error",
                    "catalog_unavailable",
                ),
            };
            response.headers_mut().insert(
                header::CACHE_CONTROL,
                header::HeaderValue::from_static("private, no-store"),
            );
            service.telemetry.emit_event(
                trace,
                ConnectionEventDraft {
                    category: "a2a",
                    event_type: "a2a.discovery",
                    outcome,
                    agent_did: Some(claims.iss.clone()),
                    reason_code: Some(reason.into()),
                    ..Default::default()
                },
            );
            (response, method, outcome, reason)
        }
        "SendMessage" | "SendStreamingMessage" => {
            let method_name = if rpc.method == "SendMessage" {
                "SendMessage"
            } else {
                "SendStreamingMessage"
            };
            let Some(parts) = rpc.params["message"]["parts"].as_array() else {
                return (
                    rpc_err(
                        StatusCode::BAD_REQUEST,
                        rpc.id,
                        -32602,
                        "SendMessage requires message.parts",
                    ),
                    method_name,
                    "error",
                    "invalid_params",
                );
            };
            let data_part = parts.iter().find_map(|p| p.get("data").cloned());
            let Some(data) = data_part else {
                return (
                    rpc_err(
                        StatusCode::BAD_REQUEST,
                        rpc.id,
                        -32602,
                        "SendMessage requires a structured JSON DataPart",
                    ),
                    method_name,
                    "error",
                    "invalid_params",
                );
            };
            let fallback_message_id = rpc.params["message"]["messageId"].as_str();
            match service
                .handle_send_message_task_traced(&hdr, &claims, data, fallback_message_id, trace)
                .await
            {
                Ok(task) => {
                    let resp = if rpc.method == "SendMessage" {
                        rpc_ok(rpc.id, json!({ "task": task.to_a2a_task(identity::now()) }))
                    } else {
                        Sse::new(live_task_stream(
                            rpc.id,
                            task,
                            Arc::clone(service),
                            service.subscribe_events(),
                            true,
                        ))
                        .keep_alive(KeepAlive::new().interval(Duration::from_secs(15)))
                        .into_response()
                    };
                    (resp, method_name, "ok", "none")
                }
                Err(err) => {
                    let resp = map_rpc_error(rpc.id, err);
                    let outcome = if resp.status() == StatusCode::FORBIDDEN
                        || resp.status() == StatusCode::CONFLICT
                    {
                        "denied"
                    } else {
                        "error"
                    };
                    (resp, method_name, outcome, "task_rejected")
                }
            }
        }
        "GetTask" => {
            let Some(task_id) = rpc.params["id"].as_str() else {
                return (
                    rpc_err(
                        StatusCode::BAD_REQUEST,
                        rpc.id,
                        -32602,
                        "GetTask requires params.id",
                    ),
                    "GetTask",
                    "error",
                    "invalid_params",
                );
            };
            match service
                .handle_get_task_traced(&claims, task_id, trace)
                .await
            {
                Ok(task) => (rpc_ok(rpc.id, task), "GetTask", "ok", "none"),
                Err(err) => (
                    map_rpc_error(rpc.id, err),
                    "GetTask",
                    "denied",
                    "get_task_denied",
                ),
            }
        }
        "CancelTask" => {
            let Some(task_id) = rpc.params["id"].as_str() else {
                return (
                    rpc_err(
                        StatusCode::BAD_REQUEST,
                        rpc.id,
                        -32602,
                        "CancelTask requires params.id",
                    ),
                    "CancelTask",
                    "error",
                    "invalid_params",
                );
            };
            match service
                .handle_cancel_task_traced(&claims, task_id, trace)
                .await
            {
                Ok(task) => (rpc_ok(rpc.id, task), "CancelTask", "ok", "none"),
                Err(err) => (
                    map_rpc_error(rpc.id, err),
                    "CancelTask",
                    "denied",
                    "cancel_denied",
                ),
            }
        }
        "SubscribeToTask" => {
            let Some(task_id) = rpc.params["id"].as_str().map(str::to_owned) else {
                return (
                    rpc_err(
                        StatusCode::BAD_REQUEST,
                        rpc.id,
                        -32602,
                        "SubscribeToTask requires params.id",
                    ),
                    "SubscribeToTask",
                    "error",
                    "invalid_params",
                );
            };
            let updates = service.subscribe_events();
            let task = match service.store.get_task(&task_id).await {
                Ok(Some(t)) if t.iss == claims.iss => t,
                Ok(Some(_)) => {
                    return (
                        rpc_err(StatusCode::FORBIDDEN, rpc.id, -32001, "access denied"),
                        "SubscribeToTask",
                        "denied",
                        "task_not_owned",
                    );
                }
                Ok(None) => {
                    return (
                        rpc_err(StatusCode::NOT_FOUND, rpc.id, -32001, "Task not found"),
                        "SubscribeToTask",
                        "error",
                        "task_not_found",
                    );
                }
                Err(_) => {
                    return (
                        rpc_err(
                            StatusCode::SERVICE_UNAVAILABLE,
                            rpc.id,
                            -32603,
                            "store unavailable",
                        ),
                        "SubscribeToTask",
                        "error",
                        "store_unavailable",
                    );
                }
            };
            // A2A 1.0 §3.1.6 & §9.4.6: SubscribeToTask MUST return UnsupportedOperationError (-32004)
            // if the task is already in a terminal state.
            if task.is_terminal() {
                return (
                    rpc_err(
                        StatusCode::BAD_REQUEST,
                        rpc.id,
                        -32004,
                        "Cannot subscribe to a task in a terminal state",
                    ),
                    "SubscribeToTask",
                    "error",
                    "terminal_task",
                );
            }
            (
                Sse::new(live_task_stream(
                    rpc.id,
                    task,
                    Arc::clone(service),
                    updates,
                    false,
                ))
                .keep_alive(KeepAlive::new().interval(Duration::from_secs(15)))
                .into_response(),
                "SubscribeToTask",
                "ok",
                "none",
            )
        }
        _ => (
            rpc_err(StatusCode::BAD_REQUEST, rpc.id, -32601, "Method not found"),
            "unknown",
            "error",
            "method_not_found",
        ),
    }
}

struct SseTaskEvent {
    event: Event,
    terminal: bool,
}

fn build_initial_task_sse(rpc_id: &Value, task: &TaskRecord) -> SseTaskEvent {
    let payload = json!({
        "jsonrpc": "2.0",
        "id": rpc_id,
        "result": {
            "task": task.to_a2a_task(identity::now()),
        }
    });
    SseTaskEvent {
        event: Event::default().data(payload.to_string()),
        terminal: task.is_terminal(),
    }
}

fn build_sse_events_for_task(
    rpc_id: &Value,
    task: &TaskRecord,
    terminal: bool,
) -> Vec<SseTaskEvent> {
    let a2a_task = task.to_a2a_task(identity::now());
    let mut out = Vec::new();
    if let Some(artifacts) = a2a_task["artifacts"].as_array()
        && let Some(first) = artifacts.first()
    {
        let payload = json!({
            "jsonrpc": "2.0",
            "id": rpc_id,
            "result": {
                "artifactUpdate": {
                    "taskId": task.id,
                    "contextId": task.context_id,
                    "artifact": first,
                    "lastChunk": true,
                }
            }
        });
        out.push(SseTaskEvent {
            event: Event::default().data(payload.to_string()),
            terminal: false,
        });
    }
    let status_payload = json!({
        "jsonrpc": "2.0",
        "id": rpc_id,
        "result": {
            "statusUpdate": {
                "taskId": task.id,
                "contextId": task.context_id,
                "status": a2a_task["status"],
            }
        }
    });
    out.push(SseTaskEvent {
        event: Event::default().data(status_payload.to_string()),
        terminal,
    });
    out
}

fn live_task_stream(
    rpc_id: Value,
    initial: TaskRecord,
    service: Arc<WalletService>,
    mut rx: tokio::sync::broadcast::Receiver<crate::runtime::WalletEvent>,
    return_on_approval: bool,
) -> impl Stream<Item = Result<Event, Infallible>> + Send {
    let task_id = initial.id.clone();
    let (tx, out_rx) = tokio::sync::mpsc::channel::<Result<Event, Infallible>>(16);
    tokio::spawn(async move {
        // A2A 1.0 §3.1.2 / §3.1.6: Stream MUST begin with the Task object representing current state.
        let first = build_initial_task_sse(&rpc_id, &initial);
        let done = first.terminal
            || (return_on_approval && initial.state == crate::policy::STATE_AUTH_REQUIRED);
        if tx.send(Ok(first.event)).await.is_err() || done {
            return;
        }
        loop {
            let message = tokio::select! {
                _ = tx.closed() => return,
                message = rx.recv() => message,
            };
            let Ok(evt) = message else { return };
            if evt.task_id != task_id {
                continue;
            }
            if let Ok(Some(latest)) = service.store.get_task(&task_id).await {
                let terminal = latest.is_terminal()
                    || (return_on_approval && latest.state == crate::policy::STATE_AUTH_REQUIRED);
                for se in build_sse_events_for_task(&rpc_id, &latest, terminal) {
                    let done = se.terminal;
                    if tx.send(Ok(se.event)).await.is_err() || done {
                        return;
                    }
                }
            }
        }
    });
    tokio_stream::wrappers::ReceiverStream::new(out_rx)
}

fn map_rpc_error(id: Value, err: anyhow::Error) -> Response {
    if err.downcast_ref::<RequestConflict>().is_some() {
        return rpc_err(
            StatusCode::CONFLICT,
            id,
            -32010,
            "request_id reused with different content",
        );
    }
    if err.is::<PolicyDenied>() {
        return rpc_err(StatusCode::FORBIDDEN, id, -32001, "policy_denied");
    }
    if let Some(rl) = err.downcast_ref::<RateLimited>() {
        return rpc_err(StatusCode::TOO_MANY_REQUESTS, id, -32029, rl.0);
    }
    let msg = err.to_string();
    if msg.contains("unknown task") {
        return rpc_err(StatusCode::NOT_FOUND, id, -32001, "Task not found");
    }
    if msg.contains("not awaiting approval") || msg.contains("can be canceled") {
        return rpc_err(StatusCode::BAD_REQUEST, id, -32002, &msg);
    }
    rpc_err(StatusCode::BAD_REQUEST, id, -32602, &msg)
}

pub fn router_with_limits(
    service: Arc<WalletService>,
    hosts: Vec<String>,
    rate_limit_per_10s: u32,
) -> Router {
    let guard_state = (
        IpRateLimiter::new(rate_limit_per_10s),
        Arc::new(hosts),
        service.clone(),
    );

    Router::new()
        .route("/.well-known/did.json", get(get_did_json))
        .route("/.well-known/did.jsonl", get(get_did_jsonl))
        .route("/.well-known/agent-card.json", get(get_agent_card))
        .route("/a2a", post(post_a2a))
        .with_state(service)
        .layer(middleware::from_fn_with_state(guard_state, public_guard))
        .layer(DefaultBodyLimit::max(64 * 1024))
        .layer(ConcurrencyLimitLayer::new(64))
}

pub fn router(service: Arc<WalletService>, hosts: Vec<String>) -> Router {
    router_with_limits(service, hosts, RATE_LIMIT_PER_WINDOW)
}

/// Normalize only declared integer fields after authenticating the original request.
pub(crate) fn normalize_task_integers(
    payload: &mut Value,
    registry: &crate::providers::CapabilityRegistry,
) -> anyhow::Result<()> {
    fn integer(value: &mut Value) -> anyhow::Result<()> {
        if value.is_f64() {
            let number = value.as_f64().unwrap();
            const MAX_SAFE_INTEGER: f64 = 9_007_199_254_740_991.0;
            anyhow::ensure!(
                number.fract() == 0.0 && number.abs() <= MAX_SAFE_INTEGER,
                "expected an exactly representable integer"
            );
            *value = (number as i64).into();
        }
        Ok(())
    }

    fn declared(value: &mut Value, schema: &Value) -> anyhow::Result<()> {
        match schema["type"].as_str() {
            Some("integer") => integer(value)?,
            Some("object") => {
                if let Some(fields) = value.as_object_mut() {
                    for (name, field) in fields {
                        declared(field, &schema["properties"][name])?;
                    }
                }
            }
            Some("array") => {
                if let Some(items) = value.as_array_mut() {
                    for item in items {
                        declared(item, &schema["items"])?;
                    }
                }
            }
            _ => {}
        }
        Ok(())
    }

    if let Some(jit) = payload.get_mut("jit_grant") {
        anyhow::ensure!(jit.is_object(), "expected grant request");
        for key in [
            "requested_limit",
            "requested_budget_max",
            "requested_ttl_secs",
        ] {
            if let Some(value) = jit.get(key) {
                anyhow::ensure!(
                    value.is_null() || value.as_i64().is_some(),
                    "invalid requested ceiling"
                );
            }
        }
    }
    let grant_request = payload["action"] == "request_grant";
    if let Some(adapter) = payload["op"].as_str().and_then(|op| registry.get(op).ok())
        && let Some(args) = payload.get_mut("args")
    {
        let schema = if grant_request {
            adapter.grant_target_schema()
        } else {
            adapter.input_schema()
        };
        declared(args, &schema)?;
    }
    Ok(())
}

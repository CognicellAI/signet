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
    runtime::WalletService,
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
    (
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
        .into_response()
}

async fn public_guard(
    State((limiter, allowed_hosts)): State<(IpRateLimiter, Arc<Vec<String>>)>,
    req: Request<axum::body::Body>,
    next: Next,
) -> Response {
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
            return (
                StatusCode::FORBIDDEN,
                Json(json!({ "error": "disallowed Host header" })),
            )
                .into_response();
        }
    }

    let ip = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ci| ci.0.ip())
        .unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST));

    if !limiter.allow(ip).await {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            Json(json!({ "error": "rate limit exceeded" })),
        )
            .into_response();
    }

    match tokio::time::timeout(REQUEST_TIMEOUT, next.run(req)).await {
        Ok(res) => res,
        Err(_) => (
            StatusCode::GATEWAY_TIMEOUT,
            Json(json!({ "error": "request timed out" })),
        )
            .into_response(),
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
        .map(|s| s.split(';').next().unwrap_or("").trim().to_ascii_lowercase())
        .is_some_and(|ct| ct == "application/json" || ct == "application/a2a+json")
}

fn a2a_version_supported(headers: &HeaderMap) -> bool {
    let Some(raw) = headers.get("a2a-version").and_then(|v| v.to_str().ok()) else {
        return true;
    };
    let v = raw.trim();
    v.is_empty() || v == "1.0" || v == "1.0.0"
}

async fn post_a2a(
    State(service): State<Arc<WalletService>>,
    headers: HeaderMap,
    raw_body: Bytes,
) -> Response {
    if !content_type_is_json(&headers) {
        return rpc_err(
            StatusCode::BAD_REQUEST,
            Value::Null,
            -32005,
            "Content-Type must be application/json or application/a2a+json",
        );
    }

    if !a2a_version_supported(&headers) {
        return rpc_err(
            StatusCode::BAD_REQUEST,
            Value::Null,
            -32009,
            "Unsupported A2A-Version; expected 1.0",
        );
    }

    let auth_header = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok());

    let (hdr, claims) = match service.verify_a2a_request(auth_header, &raw_body).await {
        Ok(verified) => verified,
        Err(err) => {
            if err.downcast_ref::<PolicyDenied>().is_some() {
                return rpc_err(StatusCode::FORBIDDEN, Value::Null, -32001, "access denied");
            }
            if err.downcast_ref::<RateLimited>().is_some() {
                return rpc_err(
                    StatusCode::TOO_MANY_REQUESTS,
                    Value::Null,
                    -32029,
                    "rate limit exceeded",
                );
            }
            return rpc_err(
                StatusCode::UNAUTHORIZED,
                Value::Null,
                -32001,
                "invalid or expired SignetProof",
            );
        }
    };

    let rpc: JsonRpcRequest = match serde_json::from_slice(&raw_body) {
        Ok(r) => r,
        Err(_) => {
            return rpc_err(StatusCode::BAD_REQUEST, Value::Null, -32700, "invalid JSON-RPC");
        }
    };
    if rpc.jsonrpc != "2.0" {
        return rpc_err(
            StatusCode::BAD_REQUEST,
            rpc.id,
            -32600,
            "jsonrpc must be 2.0",
        );
    }

    match rpc.method.as_str() {
        "SendMessage" | "SendStreamingMessage" => {
            let Some(parts) = rpc.params["message"]["parts"].as_array() else {
                return rpc_err(
                    StatusCode::BAD_REQUEST,
                    rpc.id,
                    -32602,
                    "SendMessage requires message.parts",
                );
            };
            let data_part = parts.iter().find_map(|p| p.get("data").cloned());
            let Some(data) = data_part else {
                return rpc_err(
                    StatusCode::BAD_REQUEST,
                    rpc.id,
                    -32602,
                    "SendMessage requires a structured JSON DataPart",
                );
            };
            let fallback_message_id = rpc.params["message"]["messageId"].as_str();
            match service
                .handle_send_message_task(&hdr, &claims, data, fallback_message_id)
                .await
            {
                Ok(task) => {
                    if rpc.method == "SendMessage" {
                        rpc_ok(rpc.id, json!({ "task": task.to_a2a_task(identity::now()) }))
                    } else {
                        Sse::new(live_task_stream(rpc.id, task, service))
                            .keep_alive(KeepAlive::new().interval(Duration::from_secs(15)))
                            .into_response()
                    }
                }
                Err(err) => map_rpc_error(rpc.id, err),
            }
        }
        "GetTask" => {
            let Some(task_id) = rpc.params["id"].as_str() else {
                return rpc_err(
                    StatusCode::BAD_REQUEST,
                    rpc.id,
                    -32602,
                    "GetTask requires params.id",
                );
            };
            match service.handle_get_task(&claims, task_id).await {
                Ok(task) => rpc_ok(rpc.id, task),
                Err(err) => map_rpc_error(rpc.id, err),
            }
        }
        "CancelTask" => {
            let Some(task_id) = rpc.params["id"].as_str() else {
                return rpc_err(
                    StatusCode::BAD_REQUEST,
                    rpc.id,
                    -32602,
                    "CancelTask requires params.id",
                );
            };
            match service.handle_cancel_task(&claims, task_id).await {
                Ok(task) => rpc_ok(rpc.id, task),
                Err(err) => map_rpc_error(rpc.id, err),
            }
        }
        "SubscribeToTask" => {
            let Some(task_id) = rpc.params["id"].as_str().map(str::to_owned) else {
                return rpc_err(
                    StatusCode::BAD_REQUEST,
                    rpc.id,
                    -32602,
                    "SubscribeToTask requires params.id",
                );
            };
            let task = match service.store.get_task(&task_id).await {
                Ok(Some(t)) if t.iss == claims.iss => t,
                Ok(Some(_)) => {
                    return rpc_err(StatusCode::FORBIDDEN, rpc.id, -32001, "access denied");
                }
                Ok(None) => {
                    return rpc_err(StatusCode::NOT_FOUND, rpc.id, -32001, "Task not found");
                }
                Err(_) => {
                    return rpc_err(
                        StatusCode::SERVICE_UNAVAILABLE,
                        rpc.id,
                        -32603,
                        "store unavailable",
                    );
                }
            };
            // A2A 1.0 §3.1.6 & §9.4.6: SubscribeToTask MUST return UnsupportedOperationError (-32004)
            // if the task is already in a terminal state.
            if task.is_terminal() {
                return rpc_err(
                    StatusCode::BAD_REQUEST,
                    rpc.id,
                    -32004,
                    "Cannot subscribe to a task in a terminal state",
                );
            }
            Sse::new(live_task_stream(rpc.id, task, service))
                .keep_alive(KeepAlive::new().interval(Duration::from_secs(15)))
                .into_response()
        }
        _ => rpc_err(
            StatusCode::BAD_REQUEST,
            rpc.id,
            -32601,
            "Method not found",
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

fn build_sse_events_for_task(rpc_id: &Value, task: &TaskRecord) -> Vec<SseTaskEvent> {
    let a2a_task = task.to_a2a_task(identity::now());
    let terminal = task.is_terminal();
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
) -> impl Stream<Item = Result<Event, Infallible>> + Send {
    let task_id = initial.id.clone();
    let rx = service.subscribe_events();
    async_stream_loop(rpc_id, initial, task_id, service, rx)
}

fn async_stream_loop(
    rpc_id: Value,
    initial: TaskRecord,
    task_id: String,
    service: Arc<WalletService>,
    mut rx: tokio::sync::broadcast::Receiver<crate::runtime::WalletEvent>,
) -> impl Stream<Item = Result<Event, Infallible>> + Send {
    let (tx, out_rx) = tokio::sync::mpsc::channel::<Result<Event, Infallible>>(16);
    tokio::spawn(async move {
        // A2A 1.0 §3.1.2 / §3.1.6: Stream MUST begin with the Task object representing current state.
        let first = build_initial_task_sse(&rpc_id, &initial);
        let done = first.terminal;
        if tx.send(Ok(first.event)).await.is_err() || done {
            return;
        }
        while let Ok(evt) = rx.recv().await {
            if evt.task_id != task_id {
                continue;
            }
            if let Ok(Some(latest)) = service.store.get_task(&task_id).await {
                for se in build_sse_events_for_task(&rpc_id, &latest) {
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
    if let Some(denied) = err.downcast_ref::<PolicyDenied>() {
        return rpc_err(StatusCode::FORBIDDEN, id, -32001, &denied.0);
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
    let guard_state = (IpRateLimiter::new(rate_limit_per_10s), Arc::new(hosts));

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

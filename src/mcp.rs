//! Layer-3 Public Agent Invocation Surface (`POST /v1/invoke`, `POST /v1/attempts/{id}/result`,
//! and dynamic `/mcp`, ADR-0005).
//!
//! Hardened against H2 (unauthenticated MCP session/memory exhaustion) via:
//! 1. `BoundedSessionManager` capping total in-memory MCP sessions (`MAX_MCP_SESSIONS = 256`) and
//!    setting short idle `keep_alive` (`60s`) + `init_timeout` (`15s`).
//! 2. Per-IP sliding-window rate limiting, `ConcurrencyLimitLayer`, request timeouts, and body size caps.
//! 3. Dynamic tool discovery reading schemas directly from `ProviderRegistry` (zero hardcoded tools).

use crate::{
    policy::{AccessRequestConflict, AccessRequestRateLimited},
    runtime::{InvokeOutcome, WalletService},
};
use axum::{
    Json, Router,
    extract::{ConnectInfo, DefaultBodyLimit, Path, State},
    http::{HeaderMap, Request, StatusCode, header, request::Parts},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use rmcp::{
    ErrorData, RoleServer, ServerHandler,
    model::*,
    service::RequestContext,
    transport::streamable_http_server::{
        StreamableHttpServerConfig, StreamableHttpService,
        session::{
            RestoreOutcome, ServerSseMessage, SessionId, SessionManager,
            local::{LocalSessionManager, LocalSessionManagerError, SessionConfig},
        },
    },
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::sync::Mutex;
use tokio_stream::Stream;
use tower::limit::ConcurrencyLimitLayer;

pub const MAX_MCP_SESSIONS: usize = 256;
const RATE_WINDOW: Duration = Duration::from_secs(10);
const RATE_LIMIT_PER_WINDOW: u32 = 120;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(40);

pub struct BoundedSessionManager {
    inner: LocalSessionManager,
    max_sessions: usize,
}

impl BoundedSessionManager {
    pub fn new(max_sessions: usize) -> Self {
        let mut config = SessionConfig::default();
        config.keep_alive = Some(Duration::from_secs(60));
        config.init_timeout = Some(Duration::from_secs(15));
        config.completed_cache_ttl = Duration::from_secs(30);
        let mut inner = LocalSessionManager::default();
        inner.session_config = config;
        Self {
            inner,
            max_sessions,
        }
    }
}

impl SessionManager for BoundedSessionManager {
    type Error = LocalSessionManagerError;
    type Transport = <LocalSessionManager as SessionManager>::Transport;

    async fn create_session(&self) -> Result<(SessionId, Self::Transport), Self::Error> {
        let count = self.inner.sessions.read().await.len();
        if count >= self.max_sessions {
            return Err(LocalSessionManagerError::SessionError(
                std::io::Error::new(
                    std::io::ErrorKind::WouldBlock,
                    "maximum active MCP sessions reached",
                )
                .into(),
            ));
        }
        self.inner.create_session().await
    }

    async fn initialize_session(
        &self,
        id: &SessionId,
        message: ClientJsonRpcMessage,
    ) -> Result<ServerJsonRpcMessage, Self::Error> {
        self.inner.initialize_session(id, message).await
    }

    async fn has_session(&self, id: &SessionId) -> Result<bool, Self::Error> {
        self.inner.has_session(id).await
    }

    async fn close_session(&self, id: &SessionId) -> Result<(), Self::Error> {
        self.inner.close_session(id).await
    }

    async fn create_stream(
        &self,
        id: &SessionId,
        message: ClientJsonRpcMessage,
    ) -> Result<impl Stream<Item = ServerSseMessage> + Send + 'static, Self::Error> {
        self.inner.create_stream(id, message).await
    }

    async fn create_standalone_stream(
        &self,
        id: &SessionId,
    ) -> Result<impl Stream<Item = ServerSseMessage> + Send + 'static, Self::Error> {
        self.inner.create_standalone_stream(id).await
    }

    async fn resume(
        &self,
        id: &SessionId,
        last_event_id: String,
    ) -> Result<impl Stream<Item = ServerSseMessage> + Send + 'static, Self::Error> {
        self.inner.resume(id, last_event_id).await
    }

    async fn accept_message(
        &self,
        id: &SessionId,
        message: ClientJsonRpcMessage,
    ) -> Result<(), Self::Error> {
        self.inner.accept_message(id, message).await
    }

    async fn restore_session(
        &self,
        id: SessionId,
    ) -> Result<RestoreOutcome<Self::Transport>, Self::Error> {
        self.inner.restore_session(id).await
    }
}

#[derive(Clone)]
struct McpServer(Arc<WalletService>);

impl ServerHandler for McpServer {
    fn get_info(&self) -> ServerInfo {
        ServerInfo::new(ServerCapabilities::builder().enable_tools().build())
    }

    async fn list_tools(
        &self,
        _: Option<PaginatedRequestParams>,
        _: RequestContext<RoleServer>,
    ) -> Result<ListToolsResult, ErrorData> {
        let tools = self
            .0
            .registry
            .specs()
            .into_iter()
            .filter_map(|spec| {
                let schema_obj = spec.args_schema.as_object()?.clone();
                Some(Tool::new(spec.operation, spec.description, schema_obj))
            })
            .collect();
        Ok(ListToolsResult::with_all_items(tools))
    }

    async fn call_tool(
        &self,
        req: CallToolRequestParams,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, ErrorData> {
        let token = ctx
            .extensions
            .get::<Parts>()
            .and_then(|p| single_intent_header(&p.headers));
        let rejected = || {
            CallToolResult::error(vec![Content::text(
                "Wallet declined the request or could not confirm its outcome.",
            )])
        };
        let Some(token) = token else {
            return Ok(rejected());
        };
        let args = Value::Object(req.arguments.unwrap_or_default());
        Ok(match self.0.invoke(token, &req.name, args).await {
            Ok(value) => CallToolResult::success(vec![Content::text(value.to_string())]),
            Err(_) => rejected(),
        })
    }
}

fn single_intent_header(headers: &HeaderMap) -> Option<&str> {
    let mut values = headers.get_all("signet-intent").iter();
    let first = values.next()?.to_str().ok()?;
    if values.next().is_some() {
        return None;
    }
    Some(first)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct InvokeRequest {
    op: String,
    args: Value,
    #[serde(default)]
    intent: Option<String>,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct AttemptResultRequest {
    #[serde(default)]
    proof: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct HostChallengeBody {
    did: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct HostEnrollBody {
    proof: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct HostAccessRequestBody {
    proof: String,
}

fn single_host_bearer(headers: &HeaderMap) -> Option<&str> {
    let mut values = headers.get_all(header::AUTHORIZATION).iter();
    let first = values.next()?.to_str().ok()?;
    if values.next().is_some() {
        return None;
    }
    first.strip_prefix("Bearer ").map(str::trim)
}

async fn http_host_challenge(
    State(service): State<Arc<WalletService>>,
    headers: HeaderMap,
    Json(body): Json<HostChallengeBody>,
) -> Response {
    let Some(token) = single_host_bearer(&headers) else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "missing or invalid host bearer token" })),
        )
            .into_response();
    };
    match service.host_create_challenge(token, &body.did).await {
        Ok(challenge) => {
            (StatusCode::CREATED, Json(json!({ "challenge": challenge }))).into_response()
        }
        Err(_) => (
            StatusCode::FORBIDDEN,
            Json(json!({ "error": "unauthorized host or invalid DID" })),
        )
            .into_response(),
    }
}

async fn http_host_enroll(
    State(service): State<Arc<WalletService>>,
    headers: HeaderMap,
    Json(body): Json<HostEnrollBody>,
) -> Response {
    let Some(token) = single_host_bearer(&headers) else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "missing or invalid host bearer token" })),
        )
            .into_response();
    };
    match service.host_enroll_agent(token, &body.proof).await {
        Ok(agent) => (StatusCode::CREATED, Json(agent)).into_response(),
        Err(_) => (
            StatusCode::FORBIDDEN,
            Json(json!({ "error": "host unauthorized or enrollment proof rejected" })),
        )
            .into_response(),
    }
}

async fn http_host_submit_access_request(
    State(service): State<Arc<WalletService>>,
    headers: HeaderMap,
    Json(body): Json<HostAccessRequestBody>,
) -> Response {
    let Some(token) = single_host_bearer(&headers) else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "missing or invalid host bearer token" })),
        )
            .into_response();
    };
    match service.host_submit_access_request(token, &body.proof).await {
        Ok((created, view)) => {
            let status = if created {
                StatusCode::ACCEPTED
            } else {
                StatusCode::OK
            };
            (status, Json(view)).into_response()
        }
        Err(err) => {
            if err.downcast_ref::<AccessRequestConflict>().is_some() {
                (
                    StatusCode::CONFLICT,
                    Json(json!({ "error": "request_id reused with different content" })),
                )
                    .into_response()
            } else if let Some(rl) = err.downcast_ref::<AccessRequestRateLimited>() {
                (
                    StatusCode::TOO_MANY_REQUESTS,
                    Json(json!({ "error": rl.0 })),
                )
                    .into_response()
            } else {
                (
                    StatusCode::FORBIDDEN,
                    Json(json!({ "error": "access request rejected" })),
                )
                    .into_response()
            }
        }
    }
}

async fn http_host_poll_access_request(
    State(service): State<Arc<WalletService>>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Response {
    let Some(token) = single_host_bearer(&headers) else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "missing or invalid host bearer token" })),
        )
            .into_response();
    };
    match service.host_poll_access_request(token, &id).await {
        Ok(view) => (StatusCode::OK, Json(view)).into_response(),
        Err(_) => (
            StatusCode::FORBIDDEN,
            Json(json!({ "error": "access request unknown or host unauthorized" })),
        )
            .into_response(),
    }
}

fn outcome_response(outcome: InvokeOutcome) -> Response {
    match outcome {
        InvokeOutcome::Completed { .. } => (StatusCode::OK, Json(outcome)).into_response(),
        InvokeOutcome::Pending { .. } => (StatusCode::ACCEPTED, Json(outcome)).into_response(),
    }
}

async fn http_invoke(
    State(service): State<Arc<WalletService>>,
    headers: HeaderMap,
    Json(body): Json<InvokeRequest>,
) -> Response {
    let header_token = single_intent_header(&headers);
    let token = match (header_token, body.intent.as_deref()) {
        (Some(h), None) => h,
        (None, Some(b)) => b,
        (Some(h), Some(b)) if h == b => h,
        _ => {
            return (
                StatusCode::UNAUTHORIZED,
                Json(json!({ "error": "supply exactly one Signet-Intent proof" })),
            )
                .into_response();
        }
    };
    match service.invoke_structured(token, &body.op, body.args).await {
        Ok(outcome) => outcome_response(outcome),
        Err(_) => (
            StatusCode::FORBIDDEN,
            Json(
                json!({ "error": "wallet declined the request or could not confirm its outcome" }),
            ),
        )
            .into_response(),
    }
}

async fn http_attempt_result(
    State(service): State<Arc<WalletService>>,
    Path(id): Path<String>,
    headers: HeaderMap,
    body: Option<Json<AttemptResultRequest>>,
) -> Response {
    let header_token = single_intent_header(&headers);
    let body_token = body.as_ref().and_then(|b| b.proof.as_deref());
    let token = match (header_token, body_token) {
        (Some(h), None) => h,
        (None, Some(b)) => b,
        (Some(h), Some(b)) if h == b => h,
        _ => {
            return (
                StatusCode::UNAUTHORIZED,
                Json(json!({ "error": "supply a signed attempt query proof" })),
            )
                .into_response();
        }
    };
    match service.resume_attempt(&id, token).await {
        Ok(outcome) => outcome_response(outcome),
        Err(_) => (
            StatusCode::FORBIDDEN,
            Json(json!({ "error": "attempt unavailable, denied, or unauthorized" })),
        )
            .into_response(),
    }
}

#[derive(Clone, Default)]
pub struct IpRateLimiter {
    buckets: Arc<Mutex<HashMap<IpAddr, (Instant, u32)>>>,
    limit: u32,
}

impl IpRateLimiter {
    pub fn new(limit: u32) -> Self {
        Self {
            buckets: Arc::new(Mutex::new(HashMap::new())),
            limit,
        }
    }

    async fn allow(&self, ip: IpAddr) -> bool {
        let mut map = self.buckets.lock().await;
        let now = Instant::now();
        if map.len() > 4096 {
            map.retain(|_, (started, _)| now.duration_since(*started) < RATE_WINDOW);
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

async fn public_guard(
    State((limiter, allowed_hosts)): State<(IpRateLimiter, Arc<Vec<String>>)>,
    req: Request<axum::body::Body>,
    next: Next,
) -> Response {
    if !allowed_hosts.is_empty() {
        let host_ok = req
            .headers()
            .get(axum::http::header::HOST)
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

pub fn router_with_limits(
    service: Arc<WalletService>,
    hosts: Vec<String>,
    max_sessions: usize,
    rate_limit_per_10s: u32,
) -> Router {
    let config = StreamableHttpServerConfig::default().with_allowed_hosts(hosts.clone());
    let svc_for_mcp = service.clone();
    let mcp_service = StreamableHttpService::new(
        move || Ok(McpServer(svc_for_mcp.clone())),
        Arc::new(BoundedSessionManager::new(max_sessions)),
        config,
    );

    let guard_state = (IpRateLimiter::new(rate_limit_per_10s), Arc::new(hosts));

    Router::new()
        .route("/v1/invoke", post(http_invoke))
        .route("/v1/attempts/{id}/result", post(http_attempt_result))
        .route("/v1/hosts/challenges", post(http_host_challenge))
        .route("/v1/hosts/enroll", post(http_host_enroll))
        .route("/v1/access-requests", post(http_host_submit_access_request))
        .route(
            "/v1/access-requests/{id}",
            get(http_host_poll_access_request),
        )
        .with_state(service)
        .nest_service("/mcp", mcp_service)
        .layer(middleware::from_fn_with_state(guard_state, public_guard))
        .layer(DefaultBodyLimit::max(64 * 1024))
        .layer(ConcurrencyLimitLayer::new(64))
}

pub fn router(service: Arc<WalletService>, hosts: Vec<String>) -> Router {
    router_with_limits(service, hosts, MAX_MCP_SESSIONS, RATE_LIMIT_PER_WINDOW)
}

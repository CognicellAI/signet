//! Layer-3 Headless Owner Control API (`/api/v1/...` + SSE `/api/v1/events`, ADR-0005).
//!
//! No HTML templates, no browser cookies (`127.0.0.1` cross-port cookie risk eliminated, H4).
//! Every request must pass strict `Host` validation, reject cross-site browser `Origin` /
//! `Sec-Fetch-Site` headers, and present `Authorization: Bearer <owner_token>` verified in
//! constant time.

use crate::{
    policy::{AccessRequestApproval, Grant},
    runtime::WalletService,
    vault::Credential,
};
use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, Path, State},
    http::{HeaderMap, Request, StatusCode, header},
    middleware::{self, Next},
    response::{
        IntoResponse, Response,
        sse::{Event, KeepAlive, Sse},
    },
    routing::{delete, get, post},
};
use serde::Deserialize;
use serde_json::json;
use std::{convert::Infallible, net::SocketAddr, sync::Arc, time::Duration};
use subtle::ConstantTimeEq;
use tokio_stream::{Stream, StreamExt as _, wrappers::BroadcastStream};
use tower::limit::ConcurrencyLimitLayer;

#[derive(Clone)]
struct OwnerState {
    service: Arc<WalletService>,
    allowed_hosts: Arc<Vec<String>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ConnectAccountRequest {
    handle: String,
    credential: Credential,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ChallengeRequest {
    did: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EnrollRequest {
    proof: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateHostRequest {
    label: String,
}

fn ct_matches(a: &str, b: &str) -> bool {
    a.len() == b.len() && bool::from(a.as_bytes().ct_eq(b.as_bytes()))
}

fn host_allowed(headers: &HeaderMap, allowed: &[String]) -> bool {
    let Some(raw) = headers.get(header::HOST).and_then(|v| v.to_str().ok()) else {
        return false;
    };
    let normalized = raw.trim().to_ascii_lowercase();
    allowed.iter().any(|h| h == &normalized)
}

fn browser_headers_safe(headers: &HeaderMap) -> bool {
    if headers.contains_key(header::ORIGIN) {
        return false;
    }
    if let Some(site) = headers.get("sec-fetch-site").and_then(|v| v.to_str().ok())
        && site != "none"
    {
        return false;
    }
    true
}

fn bearer_valid(headers: &HeaderMap, expected: &str) -> bool {
    let mut auths = headers.get_all(header::AUTHORIZATION).iter();
    let Some(raw) = auths.next().and_then(|v| v.to_str().ok()) else {
        return false;
    };
    if auths.next().is_some() {
        return false;
    }
    let Some(token) = raw.strip_prefix("Bearer ") else {
        return false;
    };
    ct_matches(token.trim(), expected)
}

fn api_error(status: StatusCode, msg: &str) -> Response {
    (status, Json(json!({ "error": msg }))).into_response()
}

async fn guard(
    State(st): State<OwnerState>,
    req: Request<axum::body::Body>,
    next: Next,
) -> Response {
    let headers = req.headers();
    if !host_allowed(headers, &st.allowed_hosts) || !browser_headers_safe(headers) {
        return api_error(StatusCode::FORBIDDEN, "forbidden host or browser origin");
    }
    if !bearer_valid(headers, &st.service.owner_token) {
        return api_error(
            StatusCode::UNAUTHORIZED,
            "missing or invalid owner bearer token",
        );
    }
    let mut res = next.run(req).await;
    res.headers_mut()
        .insert(header::CACHE_CONTROL, "no-store".parse().unwrap());
    res.headers_mut()
        .insert("x-content-type-options", "nosniff".parse().unwrap());
    res
}

async fn get_wallet(State(st): State<OwnerState>) -> Response {
    Json(st.service.wallet_info()).into_response()
}

async fn list_accounts(State(st): State<OwnerState>) -> Response {
    Json(json!({ "accounts": st.service.list_accounts().await })).into_response()
}

async fn connect_account(
    State(st): State<OwnerState>,
    Json(req): Json<ConnectAccountRequest>,
) -> Response {
    match st.service.connect_account(req.handle, req.credential).await {
        Ok(summary) => (StatusCode::CREATED, Json(summary)).into_response(),
        Err(_) => api_error(
            StatusCode::BAD_REQUEST,
            "wallet declined account connection",
        ),
    }
}

async fn delete_account(State(st): State<OwnerState>, Path(handle): Path<String>) -> Response {
    match st.service.disconnect_account(&handle).await {
        Ok(()) => Json(json!({ "deleted": handle })).into_response(),
        Err(_) => api_error(StatusCode::NOT_FOUND, "unknown account handle"),
    }
}

async fn create_challenge(
    State(st): State<OwnerState>,
    Json(req): Json<ChallengeRequest>,
) -> Response {
    match st.service.create_challenge(&req.did).await {
        Ok(challenge) => {
            (StatusCode::CREATED, Json(json!({ "challenge": challenge }))).into_response()
        }
        Err(_) => api_error(StatusCode::BAD_REQUEST, "invalid agent DID"),
    }
}

async fn enroll_agent(State(st): State<OwnerState>, Json(req): Json<EnrollRequest>) -> Response {
    match st.service.enroll_agent(&req.proof).await {
        Ok(agent) => (StatusCode::CREATED, Json(agent)).into_response(),
        Err(_) => api_error(StatusCode::BAD_REQUEST, "enrollment verification failed"),
    }
}

async fn list_agents(State(st): State<OwnerState>) -> Response {
    match st.service.list_agents().await {
        Ok(agents) => Json(json!({ "agents": agents })).into_response(),
        Err(_) => api_error(StatusCode::SERVICE_UNAVAILABLE, "policy store unavailable"),
    }
}

async fn create_grant(State(st): State<OwnerState>, Json(grant): Json<Grant>) -> Response {
    match st.service.create_grant(&grant).await {
        Ok(grant_id) => {
            (StatusCode::CREATED, Json(json!({ "grant_id": grant_id }))).into_response()
        }
        Err(_) => api_error(StatusCode::BAD_REQUEST, "wallet declined grant"),
    }
}

async fn list_grants(State(st): State<OwnerState>) -> Response {
    match st.service.list_grants().await {
        Ok(grants) => Json(json!({ "grants": grants })).into_response(),
        Err(_) => api_error(StatusCode::SERVICE_UNAVAILABLE, "policy store unavailable"),
    }
}

async fn revoke_grant(State(st): State<OwnerState>, Path(id): Path<String>) -> Response {
    match st.service.revoke_grant(&id).await {
        Ok(()) => Json(json!({ "revoked": id })).into_response(),
        Err(_) => api_error(
            StatusCode::BAD_REQUEST,
            "grant is unknown or already revoked",
        ),
    }
}

async fn list_attempts(State(st): State<OwnerState>) -> Response {
    match st.service.list_attempts().await {
        Ok(attempts) => Json(json!({ "attempts": attempts })).into_response(),
        Err(_) => api_error(StatusCode::SERVICE_UNAVAILABLE, "policy store unavailable"),
    }
}

async fn approve_attempt(State(st): State<OwnerState>, Path(id): Path<String>) -> Response {
    match st.service.approve_attempt(&id).await {
        Ok(summary) => Json(summary).into_response(),
        Err(_) => api_error(
            StatusCode::BAD_REQUEST,
            "approval expired, revoked, or invalid",
        ),
    }
}

async fn deny_attempt(State(st): State<OwnerState>, Path(id): Path<String>) -> Response {
    match st.service.deny_attempt(&id).await {
        Ok(summary) => Json(summary).into_response(),
        Err(_) => api_error(StatusCode::BAD_REQUEST, "attempt is not pending"),
    }
}

async fn create_host(State(st): State<OwnerState>, Json(req): Json<CreateHostRequest>) -> Response {
    match st.service.create_host(&req.label).await {
        Ok(created) => (StatusCode::CREATED, Json(created)).into_response(),
        Err(_) => api_error(StatusCode::BAD_REQUEST, "invalid host label"),
    }
}

async fn list_hosts(State(st): State<OwnerState>) -> Response {
    match st.service.list_hosts().await {
        Ok(hosts) => Json(json!({ "hosts": hosts })).into_response(),
        Err(_) => api_error(StatusCode::SERVICE_UNAVAILABLE, "policy store unavailable"),
    }
}

async fn revoke_host(State(st): State<OwnerState>, Path(id): Path<String>) -> Response {
    match st.service.revoke_host(&id).await {
        Ok(()) => Json(json!({ "revoked": id })).into_response(),
        Err(_) => api_error(StatusCode::BAD_REQUEST, "unknown or already revoked host"),
    }
}

async fn list_access_requests(State(st): State<OwnerState>) -> Response {
    match st.service.list_access_requests().await {
        Ok(requests) => Json(json!({ "access_requests": requests })).into_response(),
        Err(_) => api_error(StatusCode::SERVICE_UNAVAILABLE, "policy store unavailable"),
    }
}

async fn approve_access_request(
    State(st): State<OwnerState>,
    Path(id): Path<String>,
    Json(approval): Json<AccessRequestApproval>,
) -> Response {
    match st.service.approve_access_request(&id, &approval).await {
        Ok(summary) => Json(summary).into_response(),
        Err(_) => api_error(
            StatusCode::BAD_REQUEST,
            "access request approval invalid, expired, or credential mismatched",
        ),
    }
}

async fn deny_access_request(State(st): State<OwnerState>, Path(id): Path<String>) -> Response {
    match st.service.deny_access_request(&id).await {
        Ok(summary) => Json(summary).into_response(),
        Err(_) => api_error(StatusCode::BAD_REQUEST, "access request is not pending"),
    }
}

async fn events_sse(
    State(st): State<OwnerState>,
) -> Sse<impl Stream<Item = Result<Event, Infallible>>> {
    let rx = st.service.subscribe_events();
    let stream = BroadcastStream::new(rx).filter_map(|msg| {
        let evt = msg.ok()?;
        let data = serde_json::to_string(&evt).ok()?;
        Some(Ok(Event::default().event(evt.kind).data(data)))
    });
    Sse::new(stream).keep_alive(KeepAlive::new().interval(Duration::from_secs(15)))
}

pub fn allowed_loopback_hosts(addr: SocketAddr) -> Vec<String> {
    let port = addr.port();
    let ip = addr.ip();
    let mut hosts = vec![
        format!("{ip}:{port}").to_ascii_lowercase(),
        format!("localhost:{port}"),
    ];
    if ip.is_ipv6() {
        hosts.push(format!("[{ip}]:{port}").to_ascii_lowercase());
    }
    hosts
}

pub fn router(service: Arc<WalletService>, bound_addr: SocketAddr) -> Router {
    let state = OwnerState {
        service,
        allowed_hosts: Arc::new(allowed_loopback_hosts(bound_addr)),
    };
    let api: Router<OwnerState> = Router::new()
        .route("/wallet", get(get_wallet))
        .route("/accounts", get(list_accounts).post(connect_account))
        .route("/accounts/{handle}", delete(delete_account))
        .route("/agents", get(list_agents))
        .route("/agents/challenges", post(create_challenge))
        .route("/agents/enroll", post(enroll_agent))
        .route("/grants", get(list_grants).post(create_grant))
        .route("/grants/{id}/revoke", post(revoke_grant))
        .route("/attempts", get(list_attempts))
        .route("/attempts/{id}/approve", post(approve_attempt))
        .route("/attempts/{id}/deny", post(deny_attempt))
        .route("/hosts", get(list_hosts).post(create_host))
        .route("/hosts/{id}/revoke", post(revoke_host))
        .route("/access-requests", get(list_access_requests))
        .route(
            "/access-requests/{id}/approve",
            post(approve_access_request),
        )
        .route("/access-requests/{id}/deny", post(deny_access_request))
        .route("/events", get(events_sse));

    Router::new()
        .nest("/api/v1", api)
        .layer(middleware::from_fn_with_state(state.clone(), guard))
        .layer(DefaultBodyLimit::max(64 * 1024))
        .layer(ConcurrencyLimitLayer::new(32))
        .with_state(state)
}

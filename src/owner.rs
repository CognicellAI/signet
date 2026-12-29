//! Layer-3 Headless Owner Control API (`/api/v1/...` + SSE `/api/v1/events`, ADR-0007).
//!
//! No HTML templates, no browser cookies (`127.0.0.1` cross-port cookie risk eliminated).
//! Every request must pass strict `Host` validation, reject cross-site browser `Origin` /
//! `Sec-Fetch-Site` headers, and present an owner or scoped bridge bearer verified in
//! constant time.

mod bridge;
use crate::decisions::Action;

use crate::{
    identity::SignedConnectRequest,
    policy::{
        CardVisibility, STATE_AUTH_REQUIRED, StandingGrantOverrides, TaskApproval, TaskFilter,
        TaskRecord, authoring,
    },
    runtime::WalletService,
    telemetry::{AuditFields, ConnectionEventDraft, RecentEventsFilter, TraceContext, now_unix_ns},
    vault::Credential,
};
use axum::handler::Handler;
use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, Path, Query, State},
    http::{HeaderMap, Request, StatusCode, header},
    middleware::{self, Next},
    response::{
        IntoResponse, Response,
        sse::{Event, KeepAlive, Sse},
    },
    routing::{delete, get, post, put},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{convert::Infallible, net::SocketAddr, sync::Arc, time::Duration};
use subtle::ConstantTimeEq;
use tokio_stream::{Stream, StreamExt as _, wrappers::BroadcastStream};
use tower::limit::ConcurrencyLimitLayer;

#[derive(Clone)]
struct OwnerState {
    service: Arc<WalletService>,
    allowed_hosts: Arc<Vec<String>>,
    oauth: crate::oauth::Flow,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ConnectAccountRequest {
    handle: String,
    credential: Credential,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UpdateSettingsRequest {
    #[serde(default)]
    public_base_url: Option<String>,
    #[serde(default)]
    agent_card_visibility: Option<CardVisibility>,
    pdp_mode: Option<PdpMode>,
    pdp_url: Option<url::Url>,
    pdp_discover: Option<bool>,
    pdp_credential_handle: Option<String>,
    wallet_labels: Option<crate::pdp::Labels>,
    agent_labels: Option<std::collections::BTreeMap<String, crate::pdp::Labels>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum PdpMode {
    Cedar,
    Authzen,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SimulatePolicy {
    input: serde_json::Value,
    policy_source: Option<String>,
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

fn bearer_error(headers: &HeaderMap, expected: &str) -> Option<&'static str> {
    let mut auths = headers.get_all(header::AUTHORIZATION).iter();
    let Some(raw) = auths.next() else {
        return Some("missing_authorization");
    };
    if auths.next().is_some() {
        return Some("duplicate_authorization");
    }
    let Some(token) = raw
        .to_str()
        .ok()
        .and_then(|s| s.strip_prefix("Bearer "))
        .filter(|s| !s.trim().is_empty())
    else {
        return Some("malformed_bearer");
    };
    (!ct_matches(token.trim(), expected)).then_some("invalid_owner_token")
}

fn api_error(status: StatusCode, msg: &str) -> Response {
    (status, Json(json!({ "error": msg }))).into_response()
}

const CONSENT_HEADER: &str = "x-signet-owner-proof";
const MAX_CONSENT_BODY: usize = 8 * 1024 * 1024;

/// Proposal 34: on a protected wallet, every Class C mutation (authority
/// creation, expansion, redirection or transfer) requires a fresh Owner Key
/// signature binding the exact method, path and request body. The check lives
/// in this one place; the route table is the conformance checklist.
async fn consent_guard(
    State(st): State<OwnerState>,
    req: Request<axum::body::Body>,
    next: Next,
) -> Response {
    if !matches!(st.service.pack_store.protected().await, Ok(true)) {
        return next.run(req).await;
    }
    let (parts, body) = req.into_parts();
    let bytes = match axum::body::to_bytes(body, MAX_CONSENT_BODY).await {
        Ok(bytes) => bytes,
        Err(_) => return api_error(StatusCode::BAD_REQUEST, "unreadable request body"),
    };
    let proof_bytes = bytes.clone();
    let rejection = || {
        st.service
            .telemetry
            .metrics
            .record_auth_failure("owner", "owner_consent_rejected");
        api_error(
            StatusCode::UNAUTHORIZED,
            "owner consent signature required for this change",
        )
    };
    let Some(raw) = parts
        .headers
        .get(CONSENT_HEADER)
        .and_then(|v| v.to_str().ok())
    else {
        return rejection();
    };
    let Ok(proof) = serde_json::from_str::<crate::decisions::Proof>(raw) else {
        return rejection();
    };
    let method = parts.method.as_str().to_owned();
    let path = parts.uri.path().to_owned();
    let service = st.service.clone();
    let result = tokio::spawn(async move {
        service
            .verify_owner_consent(
                &proof,
                crate::decisions::OWNER_ADMIN,
                &method,
                &path,
                &proof_bytes,
            )
            .await
    })
    .await;
    match result {
        Ok(Ok(())) => {}
        Ok(Err(err)) if err.to_string().contains("replayed") => {
            return api_error(StatusCode::CONFLICT, "owner consent proof replayed")
        }
        _ => return rejection(),
    }
    next.run(Request::from_parts(
        parts,
        axum::body::Body::from(bytes),
    ))
    .await
}

async fn guard(
    State(st): State<OwnerState>,
    mut req: Request<axum::body::Body>,
    next: Next,
) -> Response {
    let trace = TraceContext::ingress(&req, "owner");
    let method = req.method().clone();
    let start = now_unix_ns();
    let headers = req.headers();
    let mut bridge_id = None;
    let rejection = if !host_allowed(headers, &st.allowed_hosts) {
        Some(("owner.csrf_blocked", "host_rejected", StatusCode::FORBIDDEN))
    } else if !browser_headers_safe(headers) {
        Some((
            "owner.csrf_blocked",
            if headers.contains_key(header::ORIGIN) {
                "origin_present"
            } else {
                "sec_fetch_site_rejected"
            },
            StatusCode::FORBIDDEN,
        ))
    } else {
        let err = bearer_error(headers, &st.service.owner_token);
        if err == Some("invalid_owner_token")
            && let Some(raw) = headers
                .get(header::AUTHORIZATION)
                .and_then(|h| h.to_str().ok())
            && let Some(token) = raw.strip_prefix("Bearer brg_")
        {
            bridge_id = st
                .service
                .pack_store
                .authenticate_bridge(token)
                .await
                .ok()
                .flatten();
        }
        err.filter(|_| bridge_id.is_none())
            .map(|r| ("owner.auth_rejected", r, StatusCode::UNAUTHORIZED))
    };
    let response = if let Some((event, reason, status)) = rejection {
        let origin = headers
            .get(header::ORIGIN)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| url::Url::parse(s).ok())
            .filter(|u| matches!(u.scheme(), "http" | "https"))
            .map(|u| u.origin().ascii_serialization());
        st.service
            .telemetry
            .metrics
            .record_auth_failure("owner", reason);
        st.service.telemetry.emit_event(
            &trace,
            ConnectionEventDraft {
                category: "owner",
                event_type: event,
                outcome: "denied",
                audit: AuditFields {
                    csrf_origin: origin,
                    ..Default::default()
                },
                decision: Some("deny".into()),
                reason_code: Some(reason.into()),
                ..Default::default()
            },
        );
        api_error(
            status,
            if status == StatusCode::FORBIDDEN {
                "forbidden host or browser origin"
            } else {
                "missing or invalid owner bearer token"
            },
        )
    } else if let Some(id) = bridge_id {
        // A bridge never enters the administrative router, including on newly added routes.
        bridge::dispatch(&st, id, req, &trace).await
    } else {
        req.extensions_mut().insert(trace.clone());
        next.run(req).await
    };
    let mut res = st
        .service
        .telemetry
        .finish_http(&trace, &method, start, response);
    res.headers_mut()
        .insert(header::CACHE_CONTROL, "no-store".parse().unwrap());
    res.headers_mut()
        .insert("x-content-type-options", "nosniff".parse().unwrap());
    res
}

async fn get_wallet(State(st): State<OwnerState>) -> Response {
    match st.service.wallet_info().await {
        Ok(info) => Json(info).into_response(),
        Err(_) => api_error(StatusCode::SERVICE_UNAVAILABLE, "wallet unavailable"),
    }
}

async fn put_settings(
    State(st): State<OwnerState>,
    Json(req): Json<UpdateSettingsRequest>,
) -> Response {
    match apply_settings(&st.service, req).await {
        Ok(settings) => Json(settings).into_response(),
        Err(_) => api_error(StatusCode::BAD_REQUEST, "invalid wallet settings"),
    }
}

async fn apply_settings(
    service: &WalletService,
    req: UpdateSettingsRequest,
) -> anyhow::Result<crate::policy::WalletSettings> {
    let previous = service.store.settings().await?.authorization;
    let mut next = previous.clone();
    if let Some(labels) = req.wallet_labels {
        next.wallet_labels = labels;
    }
    if let Some(labels) = req.agent_labels {
        next.agent_labels = labels;
    }
    let remote_configured =
        req.pdp_url.is_some() || req.pdp_discover.is_some() || req.pdp_credential_handle.is_some();
    if matches!(req.pdp_mode, Some(PdpMode::Cedar)) {
        anyhow::ensure!(!remote_configured, "remote settings require AuthZEN");
        next.authzen = None;
    } else if remote_configured || matches!(req.pdp_mode, Some(PdpMode::Authzen)) {
        let old = next.authzen.as_ref();
        let url = req
            .pdp_url
            .or_else(|| old.map(|config| config.pdp_url.clone()))
            .ok_or_else(|| anyhow::anyhow!("AuthZEN URL required"))?;
        let discover = req
            .pdp_discover
            .or_else(|| old.map(|config| config.discover))
            .unwrap_or(false);
        let credential_handle = req
            .pdp_credential_handle
            .or_else(|| old.and_then(|config| config.credential_handle.clone()))
            .filter(|handle| !handle.is_empty());
        if let Some(handle) = &credential_handle {
            anyhow::ensure!(
                service
                    .custody
                    .accounts()
                    .await
                    .get(handle)
                    .is_some_and(|provider| provider == "authzen"),
                "unknown AuthZEN credential"
            );
        }
        let endpoint = crate::pdp::authzen_endpoint(&service.egress, &url, discover).await?;
        next.authzen = Some(crate::pdp::AuthZenSettings {
            pdp_url: url,
            access_evaluation_endpoint: endpoint,
            discover,
            credential_handle,
        });
    }
    service
        .store
        .update_settings_with_policy(
            req.public_base_url.as_deref(),
            req.agent_card_visibility,
            (next != previous).then_some((&previous, &next)),
        )
        .await
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct InstallPack {
    bundle: crate::packs::Bundle,
    expected_publisher: Option<String>,
    #[serde(default)]
    allow_unsigned: bool,
}

async fn list_packs(State(st): State<OwnerState>) -> Response {
    match st.service.list_packs().await {
        Ok(packs) => Json(json!({"packs":packs})).into_response(),
        Err(_) => api_error(StatusCode::SERVICE_UNAVAILABLE, "packs unavailable"),
    }
}

async fn install_pack(
    State(st): State<OwnerState>,
    axum::Extension(trace): axum::Extension<TraceContext>,
    Json(document): Json<crate::providers::declarative::document::Document>,
) -> Response {
    let result = async {
        let request: InstallPack = serde_json::from_value(document.0)?;
        let pack = request
            .bundle
            .verify(
                request.expected_publisher.as_deref(),
                request.allow_unsigned,
                st.service.history_dir.as_deref(),
            )
            .await?;
        st.service.install_pack(pack, trace).await
    }
    .await;
    match result {
        Ok(receipt) => Json(receipt).into_response(),
        Err(e) if e.is::<crate::packs::InstallConflict>() => {
            api_error(StatusCode::CONFLICT, &e.to_string())
        }
        Err(_) => api_error(
            StatusCode::BAD_REQUEST,
            "pack verification or installation failed",
        ),
    }
}

async fn list_policies(State(st): State<OwnerState>) -> Response {
    match st.service.store.list_policies().await {
        Ok(policies) => Json(json!({"policies":policies})).into_response(),
        Err(_) => api_error(StatusCode::SERVICE_UNAVAILABLE, "policies unavailable"),
    }
}

async fn grant_revisions(State(st): State<OwnerState>, Path(id): Path<String>) -> Response {
    match st.service.store.grant_revisions(&id).await {
        Ok(rows) if rows.is_empty() => api_error(StatusCode::NOT_FOUND, "unknown grant"),
        Ok(rows) => Json(json!({"revisions":rows})).into_response(),
        Err(_) => api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "grant revisions unavailable",
        ),
    }
}

async fn draft(
    State(st): State<OwnerState>,
    Json(ReviewedJson(input)): Json<ReviewedJson<crate::policy::guided::Draft>>,
) -> Response {
    answer(crate::policy::guided::expand(&st.service.registry(), input))
}
async fn describe(State(st): State<OwnerState>) -> Response {
    answer(authoring::describe(&st.service.registry()))
}
fn answer(result: anyhow::Result<Value>) -> Response {
    match result {
        Ok(value) => Json(value).into_response(),
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(json!({"diagnostic":authoring::Diagnostic::from_error(&e)})),
        )
            .into_response(),
    }
}
async fn validate(
    State(st): State<OwnerState>,
    Json(policy): Json<authoring::Publication>,
) -> Response {
    answer(policy.validate(&st.service.registry()).map(|p| json!(p)))
}
// Untagged simulations and nested consent maps otherwise collapse duplicate keys.
struct ReviewedJson<T>(T);
impl<'de, T: serde::de::DeserializeOwned> Deserialize<'de> for ReviewedJson<T> {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let parsed = crate::providers::declarative::document::Document::<false>::deserialize(d)?;
        serde_json::from_value(parsed.0)
            .map(Self)
            .map_err(serde::de::Error::custom)
    }
}

async fn prepare(
    State(st): State<OwnerState>,
    Json(ReviewedJson(change)): Json<ReviewedJson<authoring::Change>>,
) -> Response {
    let _guard = st.service.authoring_lock.lock().await;
    let ctx = authoring::ContextData {
        registry: &st.service.registry(),
        accounts: &st.service.custody.accounts().await,
    };
    answer(st.service.store.prepare(&ctx, &change).await)
}
async fn confirm(
    State(st): State<OwnerState>,
    axum::Extension(trace): axum::Extension<TraceContext>,
    Json(ReviewedJson(req)): Json<ReviewedJson<authoring::Confirmation>>,
) -> Response {
    let _guard = st.service.authoring_lock.lock().await;
    let ctx = authoring::ContextData {
        registry: &st.service.registry(),
        accounts: &st.service.custody.accounts().await,
    };
    match st.service.store.confirm(&ctx, &req).await {
        Ok((true, mut review)) => {
            if let Some(claims) = review
                .as_object_mut()
                .and_then(|v| v.remove("receipt_claims"))
            {
                let Ok((_, receipt)) = st.service.seal_observation(claims).await else {
                    return api_error(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "change committed, recover receipt with identical proof",
                    );
                };
                review["receipt"] = json!(receipt);
                if review["recovered"] == true {
                    return Json(review).into_response();
                }
            }
            let policy = req.change.policy.as_ref();
            let issued =
                serde_json::from_value::<crate::policy::GrantSummary>(review["issued"].clone())
                    .ok();
            if let Some(g) = &issued {
                st.service
                    .telemetry
                    .metrics
                    .record_grant_decision(&g.op, "created");
            }
            for (event_type, category, active) in [
                ("policy.saved", "policy", policy.is_some()),
                ("policy.deleted", "policy", req.change.delete.is_some()),
                ("grant.created", "grant", req.change.grant.is_some()),
                ("grant.rebound", "grant", !req.change.rebind.is_empty()),
            ] {
                if active {
                    st.service.telemetry.emit_event(
                        &trace,
                        ConnectionEventDraft {
                            category,
                            event_type,
                            grant_id: review["issued"]["id"].as_str().map(String::from),
                            agent_did: review["issued"]["agent_did"].as_str().map(String::from),
                            op: review["issued"]["op"].as_str().map(String::from),
                            surface: Some("owner"),
                            outcome: "ok",
                            audit: AuditFields {
                                policy_id: policy
                                    .map(|p| p.policy_id.clone())
                                    .or_else(|| req.change.delete.clone()),
                                policy_revision: review["published"]["policy_revision"]
                                    .as_str()
                                    .map(String::from),

                                ..issued
                                    .as_ref()
                                    .map(|g| st.service.grant_audit(g))
                                    .unwrap_or_default()
                            },
                            ..Default::default()
                        },
                    );
                }
            }
            Json(review).into_response()
        }
        Ok((false, review)) => (StatusCode::CONFLICT, Json(review)).into_response(),
        Err(e) => (
            StatusCode::CONFLICT,
            Json(
                json!({"diagnostic":authoring::Diagnostic::from_error(&e),"refresh_required":true}),
            ),
        )
            .into_response(),
    }
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Simulation {
    Wallet(Box<WalletSimulation>),
    Synthetic(SimulatePolicy),
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WalletSimulation {
    #[serde(default)]
    change: authoring::Change,
    scenarios: Vec<authoring::Scenario>,
}
// Allow JSON escapes (up to six bytes per input byte) and envelope overhead
// around a 64 KiB input and 16 KiB draft. The evaluator enforces both field caps.
const MAX_SIMULATION_BODY_BYTES: usize = 512 * 1024;

async fn simulate_policy(
    State(st): State<OwnerState>,
    Json(ReviewedJson(sim)): Json<ReviewedJson<Simulation>>,
) -> Response {
    let req = match sim {
        Simulation::Synthetic(req) => req,
        Simulation::Wallet(req) => {
            let _guard = st.service.authoring_lock.lock().await;
            let ctx = authoring::ContextData {
                registry: &st.service.registry(),
                accounts: &st.service.custody.accounts().await,
            };
            return answer(
                st.service
                    .store
                    .preview(&ctx, &req.change, &req.scenarios)
                    .await,
            );
        }
    };
    let Ok((settings, policies)) = st.service.store.policy_snapshot().await else {
        return api_error(StatusCode::SERVICE_UNAVAILABLE, "policies unavailable");
    };
    match crate::pdp::simulate(
        &st.service.registry(),
        &settings,
        &policies,
        &req.input,
        req.policy_source,
    )
    .await
    {
        Ok(result) => Json(result).into_response(),
        Err(error) => api_error(StatusCode::BAD_REQUEST, &error.to_string()),
    }
}

async fn oauth_callback(
    State(st): State<OwnerState>,
    headers: HeaderMap,
    query: Result<Query<crate::oauth::Callback>, axum::extract::rejection::QueryRejection>,
) -> Response {
    let trace = TraceContext::from_traceparent(None);
    let result = async {
        if !host_allowed(&headers, &st.allowed_hosts) {
            return Err((StatusCode::FORBIDDEN, "host_rejected"));
        }
        let Query(reply) =
            query.map_err(|_| (StatusCode::BAD_REQUEST, "oauth_callback_malformed"))?;
        let (handle, credential) = st
            .oauth
            .finish(&st.service.egress, reply)
            .await
            .map_err(|reason| (StatusCode::BAD_REQUEST, reason))?;
        st.service
            .connect_account_traced(handle, credential, &trace)
            .await
            .map_err(|_| (StatusCode::BAD_REQUEST, "oauth_account_rejected"))?;
        Ok(())
    }
    .await;
    let mut response = match result {
        Ok(()) => (
            StatusCode::OK,
            "Provider connected. You may close this page.",
        )
            .into_response(),
        Err((status, reason)) => {
            st.service.telemetry.emit_event(
                &trace,
                ConnectionEventDraft {
                    category: "account",
                    event_type: "account.oauth_callback_failed",
                    surface: Some("owner"),
                    outcome: "denied",
                    reason_code: Some(reason.into()),
                    ..Default::default()
                },
            );
            (
                status,
                "Connection failed. Start a new authorization in Signet.",
            )
                .into_response()
        }
    };
    for (name, value) in [
        ("cache-control", "no-store"),
        ("referrer-policy", "no-referrer"),
        (
            "content-security-policy",
            "default-src 'none'; frame-ancestors 'none'",
        ),
        ("x-content-type-options", "nosniff"),
    ] {
        response.headers_mut().insert(name, value.parse().unwrap());
    }
    response
}

async fn start_oauth(
    State(st): State<OwnerState>,
    Json(setup): Json<crate::oauth::Connect>,
) -> Response {
    match st.oauth.start(&st.service.egress, setup).await {
        Ok(url) => Json(json!({"authorization_url":url})).into_response(),
        Err(_) => api_error(StatusCode::BAD_REQUEST, "provider discovery failed"),
    }
}

async fn list_accounts(State(st): State<OwnerState>) -> Response {
    let _guard = st.service.authoring_lock.lock().await;
    let accounts = st.service.list_accounts().await;
    Json(json!({"accounts":accounts})).into_response()
}

async fn connect_account(
    State(st): State<OwnerState>,
    axum::Extension(trace): axum::Extension<TraceContext>,
    Json(req): Json<ConnectAccountRequest>,
) -> Response {
    match st
        .service
        .connect_account_traced(req.handle, req.credential, &trace)
        .await
    {
        Ok(summary) => (StatusCode::CREATED, Json(summary)).into_response(),
        Err(_) => api_error(
            StatusCode::BAD_REQUEST,
            "wallet declined account connection",
        ),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TrustReview {
    review_id: String,
}

async fn preview_network(State(st): State<OwnerState>, Path(handle): Path<String>) -> Response {
    match st.service.preview_network(&handle).await {
        Ok(review) => Json(review).into_response(),
        Err(_) => api_error(
            StatusCode::BAD_REQUEST,
            "unable to verify provider address and TLS",
        ),
    }
}

async fn change_network(
    st: OwnerState,
    handle: String,
    trace: TraceContext,
    id: Option<&str>,
) -> Response {
    match st.service.change_network_trust(&handle, id, &trace).await {
        Ok(()) => Json(json!({"network_approved":id.is_some()})).into_response(),
        Err(_) => api_error(
            StatusCode::CONFLICT,
            "network change failed, review the connection again",
        ),
    }
}

async fn trust_network(
    State(st): State<OwnerState>,
    Path(handle): Path<String>,
    axum::Extension(trace): axum::Extension<TraceContext>,
    Json(review): Json<TrustReview>,
) -> Response {
    change_network(st, handle, trace, Some(&review.review_id)).await
}

async fn revoke_network(
    State(st): State<OwnerState>,
    Path(handle): Path<String>,
    axum::Extension(trace): axum::Extension<TraceContext>,
) -> Response {
    change_network(st, handle, trace, None).await
}

async fn delete_account(
    State(st): State<OwnerState>,
    axum::Extension(trace): axum::Extension<TraceContext>,
    Path(handle): Path<String>,
) -> Response {
    match st.service.disconnect_account_traced(&handle, &trace).await {
        Ok(()) => Json(json!({ "deleted": handle })).into_response(),
        Err(_) => api_error(StatusCode::NOT_FOUND, "unknown account handle"),
    }
}

async fn list_agents(State(st): State<OwnerState>) -> Response {
    match st.service.list_agents().await {
        Ok(agents) => Json(json!({ "agents": agents })).into_response(),
        Err(_) => api_error(StatusCode::SERVICE_UNAVAILABLE, "policy store unavailable"),
    }
}

async fn disconnect_agent(
    State(st): State<OwnerState>,
    axum::Extension(trace): axum::Extension<TraceContext>,
    Path(did): Path<String>,
) -> Response {
    match st.service.disconnect_agent_traced(&did, &trace).await {
        Ok(()) => Json(json!({ "disconnected": did })).into_response(),
        Err(_) => api_error(StatusCode::NOT_FOUND, "agent is unknown or not connected"),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct OperationListings {
    operations: Vec<String>,
}

async fn list_operation_listings(
    State(st): State<OwnerState>,
    Path(did): Path<String>,
) -> Response {
    match st.service.store.list_operation_listings(&did).await {
        Ok(operations) => Json(json!({ "operations": operations })).into_response(),
        Err(_) => api_error(
            StatusCode::BAD_REQUEST,
            "inactive pairing or unavailable listings",
        ),
    }
}

async fn set_listings(
    State(st): State<OwnerState>,
    Path(did): Path<String>,
    axum::Extension(trace): axum::Extension<TraceContext>,
    Json(req): Json<OperationListings>,
) -> Response {
    match st
        .service
        .store
        .set_operation_listings(&did, &req.operations, &st.service.registry())
        .await
    {
        Ok(()) => {
            st.service.telemetry.emit_event(
                &trace,
                ConnectionEventDraft {
                    category: "agent",
                    event_type: "agent.operation_listings_updated",
                    surface: Some("owner"),
                    outcome: "ok",
                    agent_did: Some(did),
                    decision: Some("updated".into()),
                    ..Default::default()
                },
            );
            Json(json!({"operations":req.operations})).into_response()
        }
        Err(_) => api_error(
            StatusCode::BAD_REQUEST,
            "inactive pairing or invalid operation listing",
        ),
    }
}

async fn inspect_connect(
    State(st): State<OwnerState>,
    axum::Extension(trace): axum::Extension<TraceContext>,
    Json(req): Json<SignedConnectRequest>,
) -> Response {
    match st
        .service
        .inspect_connect_request_traced(&req, &trace)
        .await
    {
        Ok(inspected) => Json(inspected).into_response(),
        Err(_) => api_error(StatusCode::BAD_REQUEST, "invalid connect request"),
    }
}

async fn confirm_connect(
    State(st): State<OwnerState>,
    axum::Extension(trace): axum::Extension<TraceContext>,
    Json(req): Json<SignedConnectRequest>,
) -> Response {
    match st.service.confirm_connect_traced(&req, &trace).await {
        Ok(confirmed) => (StatusCode::CREATED, Json(confirmed)).into_response(),
        Err(_) => api_error(StatusCode::BAD_REQUEST, "connect confirmation failed"),
    }
}

async fn list_grants(State(st): State<OwnerState>) -> Response {
    match st.service.list_grants().await {
        Ok(grants) => Json(json!({ "grants": grants })).into_response(),
        Err(_) => api_error(StatusCode::SERVICE_UNAVAILABLE, "policy store unavailable"),
    }
}

/// Deterministic authority summary for an installed operation, computed from
/// the exact manifest digest the registry will execute.
async fn operation_inspection(State(st): State<OwnerState>, Path(op): Path<String>) -> Response {
    match st.service.operation_inspection(&op) {
        Ok(summary) => Json(summary).into_response(),
        Err(_) => api_error(StatusCode::NOT_FOUND, "unknown operation"),
    }
}

async fn revoke_grant(
    State(st): State<OwnerState>,
    axum::Extension(trace): axum::Extension<TraceContext>,
    Path(id): Path<String>,
) -> Response {
    match st.service.local_revoke(&id, &trace).await {
        Ok(result) => Json(result).into_response(),
        Err(e) => bridge::decision_error(&e),
    }
}

#[derive(Serialize)]
struct OwnerTask {
    #[serde(skip_serializing_if = "Option::is_none")]
    approval_request_jws: Option<String>,
    proposed_target: Option<Value>,
    required_acknowledgements: Vec<String>,
    metered: bool,
    artifact_ttl_cap: Option<u64>,
    approval_current: bool,
    decision: Option<crate::pdp::LocalDecision>,
    #[serde(flatten)]
    task: TaskRecord,
    approval_summary: Option<Value>,
}

async fn list_tasks(State(st): State<OwnerState>, Query(filter): Query<TaskFilter>) -> Response {
    match st.service.list_tasks(filter).await {
        Ok(tasks) => {
            let registry = st.service.registry();
            let mut rows = Vec::with_capacity(tasks.len());
            for task in tasks {
                let pending = task.state == STATE_AUTH_REQUIRED;
                let approval_current = pending
                    && st
                        .service
                        .store
                        .approval_current(&task, &registry)
                        .await
                        .unwrap_or(false);
                let approval_summary = if pending && task.action == "invoke" {
                    task.summarize_args(&registry)
                } else {
                    None
                };
                let meta = task
                    .op
                    .as_deref()
                    .and_then(|op| registry.get(op).ok())
                    .map(|a| a.meta());
                let metered = meta.as_ref().is_some_and(|m| m.budget_field.is_some());
                let artifact_ttl_cap = meta.and_then(|m| match m.boundary {
                    crate::providers::EnforcementBoundary::TargetEnforced { max_ttl_secs } => {
                        Some(max_ttl_secs)
                    }
                    _ => None,
                });
                let required_acknowledgements = task
                    .jit_grant
                    .as_ref()
                    .filter(|_| pending && task.grant_id.is_none())
                    .map(|j| {
                        crate::policy::required_acknowledgements(
                            j.requested_limit,
                            j.requested_ttl_secs,
                            j.requested_budget_max,
                            metered,
                        )
                    })
                    .unwrap_or_default();
                let proposed_target = if pending && task.grant_id.is_none() {
                    if task.action == "request_grant" {
                        task.payload.get("args").cloned()
                    } else {
                        task.op
                            .as_deref()
                            .and_then(|op| registry.get(op).ok())
                            .and_then(|adapter| {
                                adapter.invocation_target(&task.payload["args"]).ok()
                            })
                    }
                } else {
                    None
                };
                let approval_request_jws = if approval_current {
                    st.service
                        .approval_review(&task)
                        .await
                        .ok()
                        .flatten()
                        .map(|r| r.jws)
                } else {
                    None
                };
                rows.push(OwnerTask {
                    approval_request_jws,
                    proposed_target,
                    required_acknowledgements,
                    metered,
                    artifact_ttl_cap,
                    approval_current,
                    approval_summary,
                    decision: task.decision.clone(),
                    task,
                });
            }
            Json(json!({ "tasks": rows })).into_response()
        }
        Err(_) => api_error(StatusCode::SERVICE_UNAVAILABLE, "policy store unavailable"),
    }
}

fn owner_decision_response(task: TaskRecord, receipt: Value) -> Response {
    let mut response = json!(task);
    response["receipt"] = receipt;
    Json(response).into_response()
}

async fn owner_status(State(st): State<OwnerState>) -> Response {
    let protected = matches!(st.service.pack_store.protected().await, Ok(true));
    let payload = if protected {
        let generation = st.service.pack_store.generation().await.unwrap_or(0);
        let key = st.service.pack_store.owner_key().await.ok().flatten();
        json!({"protected": true, "generation": generation, "wallet_scid": st.service.store.wallet_scid(), "owner_key": key})
    } else {
        json!({"protected": false, "wallet_scid": st.service.store.wallet_scid()})
    };
    Json(payload).into_response()
}

async fn owner_replace(
    State(st): State<OwnerState>,
    axum::Extension(trace): axum::Extension<TraceContext>,
    Json(ReviewedJson(req)): Json<ReviewedJson<OwnerReplacement>>,
) -> Response {
    let _ = trace;
    let Ok(new_key) = crate::decisions::parse_owner_key(&req.new_key) else {
        return api_error(StatusCode::BAD_REQUEST, "invalid replacement owner key");
    };
    match st.service.owner_rekey(&req.proof, &new_key).await {
        Ok(generation) => Json(json!({"generation": generation})).into_response(),
        Err(err) if err.to_string().contains("replayed") => {
            api_error(StatusCode::CONFLICT, "owner consent proof replayed")
        }
        Err(_) => api_error(StatusCode::UNAUTHORIZED, "owner replacement rejected"),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct OwnerReplacement {
    proof: crate::decisions::Proof,
    new_key: String,
}

async fn approve_task(
    State(st): State<OwnerState>,
    axum::Extension(trace): axum::Extension<TraceContext>,
    Path(id): Path<String>,
    req: Request<axum::body::Body>,
) -> Response {
    // JIT decisions mint authority that did not exist before, so on a
    // protected wallet only the Owner Key may confirm them. Standing-grant
    // step-ups exercise pre-existing conditional authority and keep the
    // delegated approver path.
    let consent_raw: Option<String> = req
        .headers()
        .get(CONSENT_HEADER)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_owned());
    let body = match axum::body::to_bytes(req.into_body(), 256 * 1024).await {
        Ok(bytes) => bytes,
        Err(_) => return api_error(StatusCode::BAD_REQUEST, "unreadable approval"),
    };
    let proof_body = body.clone();
    if matches!(st.service.pack_store.protected().await, Ok(true)) {
        let is_jit = st
            .service
            .store
            .get_task(&id)
            .await
            .ok()
            .flatten()
            .is_some_and(|task| task.grant_id.is_none());
        if is_jit {
            let rejection = || {
                api_error(
                    StatusCode::UNAUTHORIZED,
                    "owner consent signature required for new authority",
                )
            };
            let Some(raw) = consent_raw else {
                return rejection();
            };
            let Ok(proof) = serde_json::from_str::<crate::decisions::Proof>(&raw) else {
                return rejection();
            };
            let path = format!("/tasks/{id}/approve");
            let service = st.service.clone();
            let result = tokio::spawn(async move {
                service
                    .verify_owner_consent(
                        &proof,
                        crate::decisions::OWNER_ADMIN,
                        "POST",
                        &path,
                        &proof_body,
                    )
                    .await
            })
            .await;
            match result {
                Ok(Ok(())) => {}
                Ok(Err(err)) if err.to_string().contains("replayed") => {
                    return api_error(StatusCode::CONFLICT, "owner consent proof replayed")
                }
                _ => return rejection(),
            }
        }
    }
    let approval = match serde_json::from_slice::<
        crate::providers::declarative::document::Document<false>,
    >(&body)
    .and_then(|document| serde_json::from_value::<TaskApproval>(document.0))
    {
        Ok(approval) => approval,
        Err(_) => return api_error(StatusCode::BAD_REQUEST, "invalid approval"),
    };
    match st
        .service
        .local_task(Action::Approve, &id, approval, &trace)
        .await
    {
        Ok((task, receipt)) => owner_decision_response(task, receipt),
        Err(err) if err.is::<crate::policy::AuthZenUnavailable>() => api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            &crate::policy::AuthZenUnavailable.to_string(),
        ),
        Err(err) if err.is::<crate::policy::PolicyDenied>() => {
            api_error(StatusCode::FORBIDDEN, &err.to_string())
        }
        Err(err) if err.is::<StandingGrantOverrides>() => {
            api_error(StatusCode::BAD_REQUEST, &StandingGrantOverrides.to_string())
        }
        Err(_) => api_error(
            StatusCode::BAD_REQUEST,
            "task approval expired, revoked, or credential mismatched",
        ),
    }
}

async fn deny_task(
    State(st): State<OwnerState>,
    axum::Extension(trace): axum::Extension<TraceContext>,
    Path(id): Path<String>,
) -> Response {
    match st
        .service
        .local_task(Action::Deny, &id, TaskApproval::default(), &trace)
        .await
    {
        Ok((task, receipt)) => owner_decision_response(task, receipt),
        Err(_) => api_error(StatusCode::BAD_REQUEST, "task is not awaiting approval"),
    }
}

async fn recent_events(
    State(st): State<OwnerState>,
    Query(filter): Query<RecentEventsFilter>,
) -> Response {
    Json(json!({ "events": st.service.telemetry.recent_events(&filter) })).into_response()
}

async fn openmetrics(State(st): State<OwnerState>) -> Response {
    let body = st
        .service
        .telemetry
        .metrics
        .render_openmetrics(st.service.telemetry.wallet_scid());
    (
        StatusCode::OK,
        [(
            header::CONTENT_TYPE,
            "text/plain; version=0.0.4; charset=utf-8",
        )],
        body,
    )
        .into_response()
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
    let oauth = crate::oauth::Flow::new(bound_addr);
    let state = OwnerState {
        oauth,
        service,
        allowed_hosts: Arc::new(allowed_loopback_hosts(bound_addr)),
    };
    // Class C consent layer (Proposal 34). A no-op on unprotected wallets.
    let consent = middleware::from_fn_with_state(state.clone(), consent_guard);
    let api: Router<OwnerState> = Router::new()
        .route("/wallet", get(get_wallet))
        .route("/owner", get(owner_status))
        .route("/owner/replace", post(owner_replace))
        .route(
            "/approvers",
            get(bridge::approvers).merge(post(bridge::enroll).layer(consent.clone())),
        )
        .route(
            "/approvers/{id}",
            delete(bridge::remove_approver).layer(consent.clone()),
        )
        .route(
            "/bridge-tokens",
            get(bridge::list).merge(post(bridge::issue).layer(consent.clone())),
        )
        .route("/bridge-tokens/{id}", delete(bridge::revoke))
        .route("/tasks/{id}", get(bridge::owner_task))
        .route(
            "/packs",
            get(list_packs).merge(
                post(install_pack.layer(DefaultBodyLimit::max(crate::packs::MAX_BUNDLE_BYTES)))
                    .layer(consent.clone()),
            ),
        )
        .route("/settings", put(put_settings.layer(consent.clone())))
        .route("/authorization/draft", post(draft))
        .route("/authorization/describe", get(describe))
        .route("/authorization/validate", post(validate))
        .route("/authorization/prepare", post(prepare))
        .route("/authorization/confirm", post(confirm))
        .route("/grants/{id}/revisions", get(grant_revisions))
        .route("/policies", get(list_policies))
        .route(
            "/policies/simulate",
            post(simulate_policy).layer(DefaultBodyLimit::max(MAX_SIMULATION_BODY_BYTES)),
        )
        .route("/oauth/start", post(start_oauth.layer(consent.clone())))
        .route(
            "/accounts",
            get(list_accounts).merge(post(connect_account.layer(consent.clone()))),
        )
        .route(
            "/accounts/{handle}",
            delete(delete_account.layer(consent.clone())),
        )
        .route("/accounts/{handle}/network/preview", post(preview_network))
        .route(
            "/accounts/{handle}/network",
            post(trust_network)
                .delete(revoke_network)
                .layer(consent.clone()),
        )
        .route("/agents", get(list_agents))
        .route(
            "/agents/{did}/operation-listings",
            get(list_operation_listings).put(set_listings.layer(consent.clone())),
        )
        .route("/agents/{did}/disconnect", post(disconnect_agent))
        .route("/connect/inspect", post(inspect_connect))
        .route("/connect/confirm", post(confirm_connect))
        .route("/grants", get(list_grants))
        .route("/grants/{id}/revoke", post(revoke_grant))
        .route("/operations/{op}/inspection", get(operation_inspection))
        .route("/tasks", get(list_tasks))
        .route("/tasks/{id}/approve", post(approve_task))
        .route("/tasks/{id}/deny", post(deny_task))
        .route("/events", get(events_sse))
        .route("/events/recent", get(recent_events))
        .route("/metrics", get(openmetrics));

    Router::new()
        .nest("/api/v1", api)
        .layer(middleware::from_fn_with_state(state.clone(), guard))
        .route("/oauth/callback", get(oauth_callback))
        .layer(DefaultBodyLimit::max(64 * 1024))
        .layer(ConcurrencyLimitLayer::new(32))
        .with_state(state)
}

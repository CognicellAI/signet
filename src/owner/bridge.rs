//! A closed dispatch table. No owner response passes through this path.
use super::*;
use crate::decisions::{Action, DecisionError, Proof};
use axum::{extract::FromRequest, http::Method};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Issue {
    label: String,
}

pub(super) async fn issue(
    State(st): State<OwnerState>,
    headers: HeaderMap,
    Json(ReviewedJson(input)): Json<ReviewedJson<Issue>>,
) -> Response {
    let consent = match super::extract_consent(&headers) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    match st
        .service
        .issue_bridge_consented(&input.label, consent.as_ref())
        .await
    {
        Ok(value) => (StatusCode::CREATED, Json(value)).into_response(),
        Err(err) => super::consent_error(&err)
            .unwrap_or_else(|| api_error(StatusCode::BAD_REQUEST, "cannot issue token")),
    }
}

pub(super) async fn list(State(st): State<OwnerState>) -> Response {
    match st.service.pack_store.bridge_tokens().await {
        Ok(tokens) => Json(json!({"bridge_tokens":tokens})).into_response(),
        Err(_) => unavailable(),
    }
}

pub(super) async fn revoke(State(st): State<OwnerState>, Path(id): Path<String>) -> Response {
    match st.service.pack_store.revoke_bridge(&id).await {
        Ok(true) => StatusCode::NO_CONTENT.into_response(),
        Ok(false) => api_error(StatusCode::NOT_FOUND, "unknown token"),
        Err(_) => unavailable(),
    }
}

pub(super) fn decision_error(err: &anyhow::Error) -> Response {
    if let Some(typed) = err.downcast_ref::<DecisionError>() {
        let status = match typed {
            DecisionError::UnknownGrant => StatusCode::NOT_FOUND,
            DecisionError::Conflict | DecisionError::InProgress => StatusCode::CONFLICT,
        };
        api_error(status, &typed.to_string())
    } else if err.is::<crate::policy::AuthZenUnavailable>() {
        unavailable()
    } else {
        api_error(StatusCode::FORBIDDEN, "decision rejected")
    }
}

fn unavailable() -> Response {
    api_error(StatusCode::SERVICE_UNAVAILABLE, "wallet unavailable")
}

pub(super) async fn owner_task(State(st): State<OwnerState>, Path(id): Path<String>) -> Response {
    match st.service.store.get_task(&id).await {
        Ok(Some(task)) => {
            let mut value = json!(task);
            if let Ok(Some(jws)) = st.service.pack_store.task_receipt(&id).await {
                value["receipt"] = json!(jws);
            }
            match st.service.approval_review(&task).await {
                Ok(Some(r)) => {
                    value["approval_request_jws"] = json!(r.jws);
                    value["approval_summary"] = r.claims["approval_summary"].clone();
                }
                Ok(None) => {}
                Err(_) => return unavailable(),
            }
            Json(value).into_response()
        }
        Ok(None) => api_error(StatusCode::NOT_FOUND, "unknown task"),
        Err(_) => unavailable(),
    }
}

async fn task_view(svc: &WalletService, t: &TaskRecord) -> anyhow::Result<Value> {
    let review = svc.approval_review(t).await?;
    Ok(
        json!({"task_id":t.id,"state":t.state,"action":t.action,"op":t.op,
      "grant_id":t.grant_id,"agent_did":t.iss,"request_digest":t.canonical_request_digest,
      "approval_current":review.is_some(),"approval_summary":review.as_ref().map(|r|&r.claims["approval_summary"]),
      "approval_request_jws":review.map(|r|r.jws),"outcome_unknown":t.error.as_deref()==Some("outcome_unknown"),
      "created_at":t.created_at,"expires_at":t.expires_at}),
    )
}

fn stream(svc: &Arc<WalletService>, id: String) -> Response {
    let rx = svc.subscribe_events();
    let service = svc.clone();
    let events=BroadcastStream::new(rx).then(move |message| {
        let svc=service.clone();
        let id=id.clone();
        async move {
            let event=message.ok()?;
            if !svc.pack_store.bridge_active(&id).await.unwrap_or(false) { return None; }
            let data=json!({"kind":event.kind,"task_id":event.task_id,"grant_id":event.grant_id,
                "state":event.state,"op":event.op,"agent_did":event.iss});
            Some(Ok::<_,Infallible>(Event::default().event(event.kind).data(data.to_string())))
        }
    }).take_while(Option::is_some).filter_map(|x|x);
    Sse::new(events)
        .keep_alive(KeepAlive::new().interval(Duration::from_secs(15)))
        .into_response()
}

pub(super) async fn dispatch(
    st: &OwnerState,
    id: String,
    req: Request<axum::body::Body>,
    trace: &TraceContext,
) -> Response {
    let svc = &st.service;
    // The admin router may be nested. Never infer privilege from an unmatched path.
    let uri = req.uri().clone();
    let path = uri.path().strip_prefix("/api/v1/").unwrap_or("");
    let parts = path.split('/').collect::<Vec<_>>();
    if req.method() == Method::POST {
        let (action, target) = match parts.as_slice() {
            ["tasks", t, "approve"] => (Action::Approve, *t),
            ["tasks", t, "deny"] => (Action::Deny, *t),
            ["grants", g, "revoke"] => (Action::Revoke, *g),
            _ => return api_error(StatusCode::FORBIDDEN, "bridge access denied"),
        };
        let audit_rejection = || {
            svc.owner_failure(
                trace,
                "owner",
                "bridge.decision_rejected",
                "invalid_decision",
                None,
                None,
            )
        };
        let Ok(Json(ReviewedJson(proof))) =
            Json::<ReviewedJson<Proof>>::from_request(req, st).await
        else {
            audit_rejection();
            return api_error(StatusCode::FORBIDDEN, "signed decision required");
        };
        let target = target.to_owned();
        let service = svc.clone();
        let trace = trace.clone();
        // A disconnected relay cannot cancel the transition between dispatch and receipt.
        let result = tokio::spawn(async move {
            service
                .bridge_decision(id, action, &target, proof, &trace)
                .await
        })
        .await;
        return match result {
            Ok(Ok(response)) => Json(response).into_response(),
            Ok(Err(err)) => {
                let response = decision_error(&err);
                if response.status() == StatusCode::FORBIDDEN {
                    audit_rejection();
                }
                response
            }
            Err(_) => unavailable(),
        };
    }
    if req.method() != Method::GET {
        return api_error(StatusCode::FORBIDDEN, "bridge access denied");
    }
    let result:anyhow::Result<Response>=async {
        let value=match parts.as_slice() {
            ["wallet"]=>{
                let did=svc.store.wallet_did();
                json!({"wallet_did":did,"wallet_scid":svc.store.wallet_scid(),"wallet_version_id":svc.wallet_version()?,"wallet_epoch":svc.pack_store.wallet_epoch().await?,"status":"active"})
            }
            ["agents"]=>json!({"agents":svc.pack_store.bridge_agents().await?}),
            ["grants"]=>json!({"grants":svc.pack_store.bridge_grants().await?}),
            ["tasks"]=>{
                let Ok(Query(filter))=Query::<TaskFilter>::try_from_uri(&uri) else {return Ok(api_error(StatusCode::BAD_REQUEST,"invalid filter"))};
                let mut tasks=Vec::new();
                for task in svc.list_tasks(filter).await? { tasks.push(task_view(svc,&task).await?); }
                json!({"tasks":tasks})
            }
            ["tasks",task_id]=>{
                let Some(task)=svc.store.get_task(task_id).await? else { return Ok(api_error(StatusCode::NOT_FOUND,"unknown task")) };
                task_view(svc,&task).await?
            }
            ["events"]=>return Ok(stream(svc,id)),
            ["events","decisions"]=>{
                let recent=svc.telemetry.recent_events(&RecentEventsFilter { category:Some("policy".into()),limit:Some(32),..Default::default() });
                let decisions=recent.iter().filter_map(observation).collect::<Vec<_>>();
                json!({"decisions":decisions})
            }
            ["events","recent"]=>{
                let Ok(Query(filter))=Query::<RecentEventsFilter>::try_from_uri(&uri) else {return Ok(api_error(StatusCode::BAD_REQUEST,"invalid filter"))};
                let recent=svc.telemetry.recent_events(&filter);
                let events=recent.into_iter().map(|e|json!({
                    "seq":e.seq,"kind":e.event_type,"task_id":e.task_id,"grant_id":e.grant_id,
                    "occurred_at":e.occurred_at,"outcome":e.outcome
                })).collect::<Vec<_>>();
                json!({"events":events})
            }
            _=>return Ok(api_error(StatusCode::FORBIDDEN,"bridge access denied")),
        };
        Ok(Json(value).into_response())
    }.await;
    result.unwrap_or_else(|_| unavailable())
}

pub(super) async fn enroll(
    State(st): State<OwnerState>,
    headers: HeaderMap,
    Json(ReviewedJson(key)): Json<ReviewedJson<crate::decisions::Approver>>,
) -> Response {
    let consent = match super::extract_consent(&headers) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    match st
        .service
        .enroll_approver_consented(&key, consent.as_ref())
        .await
    {
        Ok(value) => (StatusCode::CREATED, Json(value)).into_response(),
        Err(err) => super::consent_error(&err)
            .unwrap_or_else(|| api_error(StatusCode::BAD_REQUEST, "invalid or duplicate approver")),
    }
}
pub(super) async fn approvers(State(st): State<OwnerState>) -> Response {
    match st.service.pack_store.approvers().await {
        Ok(keys) => Json(json!({"approvers":keys})).into_response(),
        Err(_) => unavailable(),
    }
}
pub(super) async fn remove_approver(
    State(st): State<OwnerState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let consent = match super::extract_consent(&headers) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    match st
        .service
        .remove_approver_consented(&id, consent.as_ref())
        .await
    {
        Ok(Some(_)) => StatusCode::NO_CONTENT.into_response(),
        Ok(None) => api_error(StatusCode::NOT_FOUND, "unknown approver"),
        Err(err) => super::consent_error(&err).unwrap_or_else(unavailable),
    }
}

// Opaque correlations are local to the lifetime of the in-memory observation window.
fn observation(event: &crate::telemetry::ConnectionEvent) -> Option<Value> {
    use hmac::{Hmac, Mac};
    static KEY: std::sync::LazyLock<[u8; 32]> = std::sync::LazyLock::new(rand::random);
    if event.event_type != "pdp.evaluated" {
        return None;
    }
    let d = event.audit.authorization.as_ref()?;
    let reference = |domain: &str, value: &str| {
        let mut mac = Hmac::<sha2::Sha256>::new_from_slice(&*KEY).expect("valid HMAC key");
        for part in [domain, event.wallet_scid.as_str(), value] {
            mac.update(&(part.len() as u64).to_be_bytes());
            mac.update(part.as_bytes());
        }
        crate::identity::sha256_hex(&mac.finalize().into_bytes())
    };
    Some(json!({"seq":event.seq,"occurred_at":event.occurred_at,
        "decision_ref":reference("evaluation",&event.seq.to_string()),
        "request_ref":reference("request",&d.request_digest),
        "grant_id":d.selected_grant_id,"grant_revision":d.grant_revision,"task_id":event.task_id,
        "verdict":d.verdict.label(),"cause":d.cause,
        "stage":if d.external_check.is_some() {"external"}else{"local"}
    }))
}

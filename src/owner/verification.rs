//! Short-lived consent and process-local evidence. Restart always clears both.
use super::*;

use crate::identity;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Consent {
    review_id: Option<String>,
}
pub(super) async fn verify(
    State(st): State<OwnerState>,
    Path(handle): Path<String>,
    Json(ReviewedJson(input)): Json<ReviewedJson<Consent>>,
) -> Response {
    let svc = &st.service;
    let _guard = svc.authoring_lock.lock().await;
    let accounts = svc.custody.accounts().await;
    let Some(provider) = accounts.get(&handle) else {
        return api_error(StatusCode::NOT_FOUND, "unknown account");
    };
    let Some(destination) = crate::providers::verification_destination(provider) else {
        return api_error(
            StatusCode::BAD_REQUEST,
            "account mode verification unavailable",
        );
    };
    let now = identity::now();
    let mut checks = svc.account_checks.lock().await;
    let Some(id) = input.review_id else {
        let id = identity::nonce();
        checks
            .pending
            .insert(handle.clone(), (id.clone(), now + 120, provider.clone()));
        return Json(json!({"handle":handle,"review_id":id,"expires_at":now+120,"method":"GET","destination":destination,"purpose":"Check account mode with the stored bearer credential. Discard all other fields."})).into_response();
    };
    if !matches!(checks.pending.remove(&handle),Some((expected,expires,p)) if expected==id && expires>now && p==*provider)
    {
        return api_error(StatusCode::CONFLICT, "expired or stale verification review");
    }
    checks.clear(&handle);
    let Ok(_lease) = svc.pack_store.writer_lease() else {
        return api_error(StatusCode::CONFLICT, "wallet unavailable");
    };
    if svc.pack_store.invalidate_reviews().await.is_err() {
        return api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "cannot invalidate existing reviews",
        );
    }
    let result =
        crate::providers::verify_mode(provider, &handle, svc.custody.as_ref(), &svc.egress).await;
    if let Ok(mode) = result {
        checks.evidence.insert(handle.clone(),json!({"mode":mode,"verified_at":identity::now(),"destination":destination,"provider":provider}));
    }
    Json(checks.display(&handle)).into_response()
}

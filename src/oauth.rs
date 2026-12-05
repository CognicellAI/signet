//! Loopback authorization-code flow. Only an authenticated owner can pin a resource,
//! issuer and client. One in-memory transaction binds the callback to those choices.
use crate::{
    http_auth::{ClientAuthMethod, HttpAuthScheme, OAuthClient, Secret, https_url},
    identity,
    providers::{EgressClient, bounded_json},
    runtime::WalletService,
    vault::Credential,
};
use anyhow::{Context, Result, ensure};
use axum::{
    Form, Router,
    extract::{Query, State},
    http::{HeaderMap, StatusCode, header},
    response::{Html, IntoResponse, Redirect, Response},
    routing::get,
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::Deserialize;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, HashMap},
    net::SocketAddr,
    sync::{Arc, Mutex},
};
use url::Url;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Connect {
    pub handle: String,
    pub provider: String,
    pub issuer: String,
    pub resource: String,
    pub client_id: String,
    pub client_auth_method: ClientAuthMethod,
    pub client_secret: Option<Secret>,
    #[serde(default)]
    pub scopes: Vec<String>,
}
struct Pending {
    setup: Connect,
    client: OAuthClient,
    verifier: Secret,
    expires: i64,
}
#[derive(Clone)]
pub struct Flow {
    pending: Arc<Mutex<HashMap<String, Pending>>>,
    callback: String,
}
impl Flow {
    pub fn new(addr: SocketAddr) -> Self {
        Self {
            pending: Default::default(),
            callback: format!("http://{addr}/oauth/callback"),
        }
    }
    pub async fn start(&self, e: &EgressClient, setup: Connect) -> Result<String> {
        let issuer = https_url(&setup.issuer)?;
        let resource = https_url(&setup.resource)?;
        ensure!(
            issuer.query().is_none()
                && resource.query().is_none()
                && identity::valid_request_id(&setup.handle)
                && identity::valid_request_id(&setup.provider),
            "invalid setup"
        );
        let protected = metadata(e, &resource, "oauth-protected-resource").await?;
        ensure!(
            protected["resource"] == setup.resource
                && includes(&protected["authorization_servers"], &setup.issuer),
            "resource or issuer mismatch"
        );
        let server = metadata(e, &issuer, "oauth-authorization-server").await?;
        ensure!(
            server["issuer"] == setup.issuer
                && includes(&server["code_challenge_methods_supported"], "S256")
                && server["authorization_response_iss_parameter_supported"] == true,
            "issuer lacks required bindings"
        );
        let mut auth = https_url(
            server["authorization_endpoint"]
                .as_str()
                .context("authorization endpoint required")?,
        )?;
        let token = https_url(
            server["token_endpoint"]
                .as_str()
                .context("token endpoint required")?,
        )?;
        ensure!(
            auth.query().is_none() && token.query().is_none(),
            "ambiguous OAuth endpoint"
        );
        let client = OAuthClient {
            client_id: setup.client_id.clone(),
            client_secret: setup.client_secret.clone(),
            client_auth_method: setup.client_auth_method,
            resource: Some(setup.resource.clone()),
            scopes: setup.scopes.clone(),
            token_url: token.into(),
        };
        client.validate()?;
        let state = identity::nonce();
        let verifier = Secret::new(format!("{}{}", identity::nonce(), identity::nonce()));
        let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
        auth.query_pairs_mut()
            .append_pair("response_type", "code")
            .append_pair("client_id", &client.client_id)
            .append_pair("resource", &setup.resource)
            .append_pair("redirect_uri", &self.callback)
            .append_pair("code_challenge", &challenge)
            .append_pair("code_challenge_method", "S256")
            .append_pair("state", &state);
        if !client.scopes.is_empty() {
            auth.query_pairs_mut()
                .append_pair("scope", &client.scopes.join(" "));
        }
        let mut pending = self.pending.lock().unwrap();
        pending.retain(|_, p| p.expires > identity::now());
        ensure!(pending.len() < 32, "too many pending connections");
        pending.insert(
            state,
            Pending {
                setup,
                client,
                verifier,
                expires: identity::now() + 300,
            },
        );
        Ok(auth.into())
    }
    async fn finish(&self, e: &EgressClient, reply: Callback) -> Result<(String, Credential)> {
        let p = self
            .pending
            .lock()
            .unwrap()
            .remove(&reply.state)
            .context("unknown OAuth transaction")?;
        ensure!(
            p.expires > identity::now() && reply.iss == p.setup.issuer && !reply.code.is_empty(),
            "invalid OAuth callback"
        );
        let t = p
            .client
            .exchange(
                e,
                BTreeMap::from([
                    ("grant_type", "authorization_code".into()),
                    ("code", reply.code),
                    ("redirect_uri", self.callback.clone()),
                    ("code_verifier", p.verifier.to_string()),
                ]),
            )
            .await?;
        let expiry = t.expiry()?;
        let auth = HttpAuthScheme::OAuth2 {
            client: p.client,
            access_token: Some(t.access_token),
            access_token_expires_at: Some(expiry),
            refresh_token: t.refresh_token.context("refresh token required")?,
        };
        Ok((
            p.setup.handle,
            Credential::HttpAuth {
                provider: p.setup.provider,
                origin: https_url(&p.setup.resource)?.origin().ascii_serialization(),
                auth: Box::new(auth),
            },
        ))
    }
}
fn includes(list: &Value, item: &str) -> bool {
    list.as_array().is_some_and(|a| a.iter().any(|v| v == item))
}
async fn metadata(e: &EgressClient, base: &Url, kind: &str) -> Result<Value> {
    let mut url = base.clone();
    url.set_path(&format!(
        "/.well-known/{kind}{}",
        base.path().trim_end_matches('/')
    ));
    let resp = e
        .send(
            e.client()
                .get(url)
                .header("Accept", "application/json")
                .build()?,
        )
        .await?;
    ensure!(resp.status().is_success(), "OAuth metadata unavailable");
    bounded_json(resp).await
}
#[derive(Deserialize)]
struct Callback {
    state: String,
    iss: String,
    code: String,
}

#[derive(Clone)]
struct Browser {
    flow: Flow,
    service: Arc<WalletService>,
    addr: SocketAddr,
}
impl Browser {
    fn correct_host(&self, h: &HeaderMap) -> bool {
        h.get(header::HOST).and_then(|v| v.to_str().ok()) == Some(self.addr.to_string().as_str())
    }
}
pub fn router(service: Arc<WalletService>, addr: SocketAddr, flow: Flow) -> Router {
    Router::new()
        .route("/oauth/connect", get(page).post(begin))
        .route("/oauth/callback", get(callback))
        .with_state(Browser {
            flow,
            service,
            addr,
        })
        .layer(axum::extract::DefaultBodyLimit::max(64 * 1024))
        .layer(tower::limit::ConcurrencyLimitLayer::new(32))
        .layer(axum::middleware::map_response(browser_headers))
}

async fn browser_headers(mut response: Response) -> Response {
    for (name, value) in [
        ("cache-control", "no-store"),
        ("referrer-policy", "no-referrer"),
        (
            "content-security-policy",
            "default-src 'none'; form-action 'self' https:; frame-ancestors 'none'; base-uri 'none'",
        ),
        ("x-content-type-options", "nosniff"),
    ] {
        response.headers_mut().insert(name, value.parse().unwrap());
    }
    response
}
async fn page(State(st): State<Browser>, h: HeaderMap) -> Response {
    if !st.correct_host(&h) {
        return StatusCode::FORBIDDEN.into_response();
    }
    Html(r#"<!doctype html><meta charset=utf-8><title>Connect a provider to Signet</title><h1>Connect a provider to Signet</h1><form method=post autocomplete=off><p><label>Owner token <input type=password name=owner required></label><p><label>Account handle <input name=handle required></label><p><label>Provider <input name=provider required></label><p><label>Protected resource URL <input type=url name=resource required></label><p><label>Authorization issuer URL <input type=url name=issuer required></label><p><label>Client ID <input name=client_id required></label><p><label>Client authentication <select name=method><option>none<option>client_secret_basic<option>client_secret_post</select></label><p><label>Client secret <input type=password name=secret></label><p><label>Scopes (space-separated) <input name=scopes></label><p><button>Continue to provider</button></form>"#).into_response()
}
#[derive(Deserialize)]
struct StartForm {
    owner: Secret,
    handle: String,
    provider: String,
    resource: String,
    issuer: String,
    client_id: String,
    method: ClientAuthMethod,
    secret: Secret,
    scopes: String,
}
async fn begin(State(st): State<Browser>, h: HeaderMap, Form(f): Form<StartForm>) -> Response {
    if !st.correct_host(&h)
        || h.get(header::ORIGIN).and_then(|v| v.to_str().ok())
            != Some(format!("http://{}", st.addr).as_str())
        || !crate::owner::ct_matches(&f.owner, &st.service.owner_token)
    {
        return StatusCode::FORBIDDEN.into_response();
    }
    let setup = Connect {
        handle: f.handle,
        provider: f.provider,
        issuer: f.issuer,
        resource: f.resource,
        client_id: f.client_id,
        client_auth_method: f.method,
        client_secret: (!f.secret.is_empty()).then_some(f.secret),
        scopes: f
            .scopes
            .split_ascii_whitespace()
            .map(str::to_owned)
            .collect(),
    };
    match st.flow.start(&st.service.egress, setup).await {
        Ok(url) => Redirect::to(&url).into_response(),
        Err(_) => (StatusCode::BAD_REQUEST, "Provider discovery failed").into_response(),
    }
}
async fn callback(
    State(st): State<Browser>,
    h: HeaderMap,
    Query(reply): Query<Callback>,
) -> Response {
    if !st.correct_host(&h) {
        return StatusCode::FORBIDDEN.into_response();
    }
    if let Ok((handle, cred)) = st.flow.finish(&st.service.egress, reply).await
        && st.service.connect_account(handle, cred).await.is_ok()
    {
        return "Provider connected. You may close this page.".into_response();
    }
    (
        StatusCode::BAD_REQUEST,
        "Connection failed. Start a new authorization in Signet.",
    )
        .into_response()
}

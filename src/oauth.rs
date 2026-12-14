//! Loopback authorization-code flow. Only an authenticated owner can pin a resource,
//! issuer and client. One in-memory transaction binds the callback to those choices.
use crate::{
    http_auth::{ClientAuthMethod, HttpAuthScheme, OAuthClient, Secret, https_url},
    identity,
    providers::{EgressClient, bounded_json},
    vault::Credential,
};
use anyhow::{Context, Result, ensure};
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
    /// Compatibility for issuers that require RFC 6749 section 4.1.3.
    #[serde(default)]
    pub oauth20_token_redirect_uri: bool,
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
    pub async fn finish(
        &self,
        e: &EgressClient,
        reply: Callback,
    ) -> Result<(String, Credential), &'static str> {
        let mut p = self
            .pending
            .lock()
            .unwrap()
            .remove(&reply.state)
            .ok_or("oauth_state_unknown")?;
        if p.expires <= identity::now() {
            return Err("oauth_state_expired");
        }
        if reply.iss.as_deref() != Some(p.setup.issuer.as_str()) {
            return Err("oauth_issuer_mismatch");
        }
        if reply.error.is_some() {
            return Err("oauth_provider_denied");
        }
        let code = reply
            .code
            .filter(|v| !v.is_empty())
            .ok_or("oauth_code_missing")?;
        let mut params = BTreeMap::from([
            ("grant_type", "authorization_code".into()),
            ("code", code),
            ("code_verifier", p.verifier.to_string()),
        ]);
        if p.setup.oauth20_token_redirect_uri {
            params.insert("redirect_uri", self.callback.clone());
        }
        let t = p
            .client
            .exchange(e, params)
            .await
            .map_err(|_| "oauth_exchange_failed")?;
        let expiry = t.expiry().map_err(|_| "oauth_token_invalid")?;
        p.client.scopes = crate::http_auth::granted_scopes(&p.client.scopes, t.scope.as_deref())
            .map_err(|_| "oauth_scope_rejected")?;
        let auth = HttpAuthScheme::OAuth2 {
            client: p.client,
            access_token: Some(t.access_token),
            access_token_expires_at: Some(expiry),
            refresh_token: t.refresh_token.ok_or("oauth_refresh_token_missing")?,
        };
        Ok((
            p.setup.handle,
            Credential::HttpAuth {
                provider: p.setup.provider,
                origin: https_url(&p.setup.resource)
                    .map_err(|_| "oauth_resource_invalid")?
                    .origin()
                    .ascii_serialization(),
                auth: Box::new(auth),
                network: None,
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
pub struct Callback {
    state: String,
    iss: Option<String>,
    code: Option<String>,
    error: Option<String>,
}

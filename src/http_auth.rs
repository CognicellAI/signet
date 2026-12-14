//! Owner-supplied HTTP credentials. Provider and token endpoints are pinned independently.
use crate::{identity, providers::EgressClient};
use anyhow::{Context, Result, bail, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use reqwest::{
    Request,
    header::{AUTHORIZATION, HeaderName, HeaderValue},
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use url::Url;
use zeroize::{Zeroize, Zeroizing};

pub type Secret = Zeroizing<String>;

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Zeroize)]
#[serde(rename_all = "snake_case")]
pub enum ClientAuthMethod {
    ClientSecretBasic,
    ClientSecretPost,
    None,
}

#[derive(Clone, Serialize, Deserialize, Zeroize)]
#[serde(deny_unknown_fields)]
pub struct OAuthClient {
    pub token_url: String,
    pub client_id: String,
    pub client_auth_method: ClientAuthMethod,
    pub client_secret: Option<Secret>,
    #[serde(default)]
    pub scopes: Vec<String>,
    pub resource: Option<String>,
}

#[derive(Clone, Serialize, Deserialize, Zeroize)]
#[serde(tag = "scheme", rename_all = "snake_case", deny_unknown_fields)]
pub enum HttpAuthScheme {
    Bearer {
        token: Secret,
    },
    HeaderKey {
        header_name: String,
        prefix: Option<String>,
        key: Secret,
    },
    Basic {
        username: String,
        password: Secret,
    },
    #[serde(rename = "oauth2")]
    OAuth2 {
        #[serde(flatten)]
        client: OAuthClient,
        access_token: Option<Secret>,
        access_token_expires_at: Option<i64>,
        refresh_token: Secret,
    },
}

fn parse_https(raw: &str) -> Result<Url> {
    let url = Url::parse(raw)?;
    ensure!(
        url.scheme() == "https"
            && url.username().is_empty()
            && url.password().is_none()
            && url.fragment().is_none(),
        "expected HTTPS URL without userinfo or fragment"
    );
    Ok(url)
}

pub fn https_url(raw: &str) -> Result<Url> {
    let url = parse_https(raw)?;
    didwebvh_rs::prelude::HostPolicy::PublicOnly
        .check_host(url.host_str().context("missing host")?)?;
    Ok(url)
}
/// Canonical provider origin syntax only. Never grants transport access.
pub fn origin(raw: &str) -> Result<Url> {
    let url = parse_https(raw)?;
    ensure!(
        url.origin().ascii_serialization() == raw,
        "expected canonical HTTPS origin"
    );
    Ok(url)
}
pub fn header(raw: &str) -> Result<HeaderName> {
    let name = HeaderName::from_bytes(raw.as_bytes())?;
    let s = name.as_str();
    ensure!(
        !matches!(
            s,
            "host"
                | "content-length"
                | "content-type"
                | "transfer-encoding"
                | "cookie"
                | "set-cookie"
                | "origin"
                | "authorization"
                | "forwarded"
                | "connection"
                | "upgrade"
                | "te"
                | "trailer"
                | "expect"
                | "user-agent"
                | "accept"
                | "accept-encoding"
                | "mcp-session-id"
                | "mcp-protocol-version"
                | "x-http-method-override"
                | "x-http-method"
                | "x-method-override"
                | "x-original-url"
                | "x-rewrite-url"
                | "keep-alive"
        ) && !["x-forwarded-", "proxy-", "sec-", "content-"]
            .iter()
            .any(|p| s.starts_with(p)),
        "protected HTTP header"
    );
    Ok(name)
}
fn safe_secret(value: &str) -> bool {
    !value.is_empty() && value.len() <= 16384 && value.bytes().all(|b| (0x21..=0x7e).contains(&b))
}

// RFC 6749 section 3.3: scope tokens are case sensitive and separated by ASCII spaces.
fn valid_scope_token(value: &str) -> bool {
    safe_secret(value) && !value.bytes().any(|b| matches!(b, b'"' | b'\\'))
}

pub(crate) fn granted_scopes(requested: &[String], response: Option<&str>) -> Result<Vec<String>> {
    let Some(scope) = response else {
        return Ok(requested.to_vec());
    };
    let mut granted = Vec::new();
    for token in scope.split(' ') {
        ensure!(valid_scope_token(token), "invalid OAuth scope response");
        ensure!(
            requested.is_empty() || requested.iter().any(|s| s == token),
            "OAuth scope exceeds request"
        );
        if !granted.iter().any(|s| s == token) {
            granted.push(token.to_owned());
        }
    }
    Ok(granted)
}

impl OAuthClient {
    pub fn validate(&self) -> Result<()> {
        https_url(&self.token_url)?;
        ensure!(
            safe_secret(&self.client_id)
                && self.client_secret.is_some()
                    == (self.client_auth_method != ClientAuthMethod::None),
            "invalid OAuth client configuration"
        );
        if let Some(secret) = &self.client_secret {
            ensure!(safe_secret(secret), "invalid OAuth secret");
        }
        if let Some(resource) = &self.resource {
            https_url(resource)?;
        }
        ensure!(
            self.scopes.iter().all(|s| valid_scope_token(s)),
            "invalid OAuth scopes"
        );
        Ok(())
    }
    pub async fn exchange(
        &self,
        egress: &EgressClient,
        mut params: BTreeMap<&str, String>,
    ) -> Result<TokenReply> {
        self.validate()?;
        if let Some(r) = &self.resource {
            params.insert("resource", r.clone());
        }
        let mut req = egress
            .client()
            .post(&self.token_url)
            .header("Accept", "application/json");
        match self.client_auth_method {
            ClientAuthMethod::ClientSecretBasic => {
                let escape = |s: &str| {
                    form_urlencoded::Serializer::new(String::new())
                        .append_pair("", s)
                        .finish()[1..]
                        .to_owned()
                };
                req = req.basic_auth(
                    escape(&self.client_id),
                    Some(escape(self.client_secret.as_ref().unwrap())),
                );
            }
            ClientAuthMethod::ClientSecretPost => {
                params.insert("client_id", self.client_id.clone());
                params.insert(
                    "client_secret",
                    self.client_secret.as_ref().unwrap().to_string(),
                );
            }
            ClientAuthMethod::None => {
                params.insert("client_id", self.client_id.clone());
            }
        }
        let encoded = form_urlencoded::Serializer::new(String::new())
            .extend_pairs(params.iter())
            .finish();
        let response = egress
            .send(
                req.header("Content-Type", "application/x-www-form-urlencoded")
                    .body(encoded)
                    .build()?,
            )
            .await?;
        ensure!(
            response.status().is_success(),
            "OAuth token exchange rejected"
        );
        let reply: TokenReply =
            serde_json::from_value(crate::providers::bounded_json(response).await?)
                .map_err(|_| anyhow::anyhow!("invalid OAuth token response"))?;
        ensure!(
            reply.token_type.eq_ignore_ascii_case("bearer")
                && safe_secret(&reply.access_token)
                && reply.expires_in > 0,
            "invalid OAuth token response"
        );
        if let Some(t) = &reply.refresh_token {
            ensure!(safe_secret(t), "invalid rotated token");
        }
        Ok(reply)
    }
}
#[derive(Deserialize)]
pub struct TokenReply {
    pub access_token: Secret,
    pub refresh_token: Option<Secret>,
    pub(crate) scope: Option<String>,
    token_type: String,
    expires_in: i64,
}
impl TokenReply {
    pub fn expiry(&self) -> Result<i64> {
        identity::now()
            .checked_add(self.expires_in)
            .context("invalid token expiry")
    }
}
impl HttpAuthScheme {
    pub fn kind(&self) -> &str {
        match self {
            Self::Bearer { .. } => "bearer",
            Self::HeaderKey { .. } => "header_key",
            Self::Basic { .. } => "basic",
            Self::OAuth2 { .. } => "oauth2",
        }
    }
    pub fn validate(&self) -> Result<()> {
        match self {
            Self::Bearer { token } => ensure!(safe_secret(token), "invalid bearer token"),
            Self::HeaderKey {
                header_name,
                prefix,
                key,
            } => {
                header(header_name)?;
                ensure!(
                    safe_secret(key)
                        && prefix.as_ref().is_none_or(
                            |s| s.len() <= 64 && s.bytes().all(|b| (32..=126).contains(&b))
                        ),
                    "invalid header key"
                );
            }
            Self::Basic { username, password } => ensure!(
                !username.contains(':')
                    && !username.is_empty()
                    && !password.is_empty()
                    && !username.chars().any(char::is_control),
                "invalid basic credentials"
            ),
            Self::OAuth2 {
                client,
                access_token,
                access_token_expires_at,
                refresh_token,
            } => {
                client.validate()?;
                ensure!(
                    safe_secret(refresh_token)
                        && access_token.is_some() == access_token_expires_at.is_some()
                        && access_token.as_ref().is_none_or(|s| safe_secret(s)),
                    "invalid OAuth credentials"
                );
            }
        };
        Ok(())
    }
    pub fn needs_refresh(&self) -> bool {
        matches!(self,Self::OAuth2{access_token_expires_at,..} if access_token_expires_at.is_none_or(|exp|exp<=identity::now()+30))
    }
    pub async fn refresh(&mut self, egress: &EgressClient) -> Result<()> {
        let Self::OAuth2 {
            client,
            access_token,
            access_token_expires_at,
            refresh_token,
        } = self
        else {
            bail!("not an OAuth credential")
        };
        let mut params = BTreeMap::from([
            ("grant_type", "refresh_token".into()),
            ("refresh_token", refresh_token.to_string()),
        ]);
        if !client.scopes.is_empty() {
            params.insert("scope", client.scopes.join(" "));
        }
        let r = client.exchange(egress, params).await?;
        let scopes = granted_scopes(&client.scopes, r.scope.as_deref())?;
        *access_token_expires_at = Some(r.expiry()?);
        client.scopes = scopes;
        *access_token = Some(r.access_token);
        if let Some(t) = r.refresh_token {
            *refresh_token = t;
        }
        Ok(())
    }
    pub fn attach(&self, req: &mut Request) -> Result<()> {
        let (name, text) = match self {
            Self::Bearer { token } => (AUTHORIZATION, format!("Bearer {}", token.as_str())),
            Self::Basic { username, password } => (
                AUTHORIZATION,
                format!(
                    "Basic {}",
                    STANDARD.encode(format!("{username}:{}", password.as_str()))
                ),
            ),
            Self::HeaderKey {
                header_name,
                prefix,
                key,
            } => (
                header(header_name)?,
                format!("{}{}", prefix.as_deref().unwrap_or(""), key.as_str()),
            ),
            Self::OAuth2 { access_token, .. } => (
                AUTHORIZATION,
                format!(
                    "Bearer {}",
                    access_token
                        .as_ref()
                        .context("missing access token")?
                        .as_str()
                ),
            ),
        };
        ensure!(
            !req.headers().contains_key(&name),
            "credential header collision"
        );
        let mut value = HeaderValue::from_str(&text)?;
        value.set_sensitive(true);
        req.headers_mut().insert(name, value);
        Ok(())
    }
}

#[cfg(test)]
mod scope_tests {
    use super::*;
    #[test]
    fn preserves_omitted_scopes_and_rejects_widening() {
        let request = vec!["read".to_owned(), "profile".to_owned()];
        assert_eq!(granted_scopes(&request, None).unwrap(), request);
        assert_eq!(granted_scopes(&request, Some("read")).unwrap(), ["read"]);
        assert_eq!(granted_scopes(&[], Some("profile")).unwrap(), ["profile"]);
        for response in [
            "read write",
            "Read",
            "read  profile",
            "read\tprofile",
            "read\"",
        ] {
            assert!(granted_scopes(&request, Some(response)).is_err());
        }
    }
}

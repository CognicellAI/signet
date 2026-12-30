//! Pure key and secret custody boundary (`CustodyBackend`, ADR-0007).
//!
//! `CustodyBackend` owns non-extractable keys, sealed credentials, wallet DID signing,
//! and pure cryptographic capability minting (such as SigV4 presigning). It never
//! executes arbitrary outbound provider HTTP calls—`WalletExecuted` adapters build pinned
//! requests and ask custody only to attach authorization headers at dispatch.

use crate::vault::{Credential, Vault};
use age::secrecy::SecretString;
use anyhow::{Context, Result, ensure};
use async_trait::async_trait;
use chrono::{DateTime, Utc};
use hmac::{Hmac, Mac};
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, utf8_percent_encode};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{collections::BTreeMap, path::PathBuf, sync::Arc};
use tokio::sync::Mutex;
use url::Url;

type HmacSha256 = Hmac<Sha256>;

/// RFC 3986 unreserved characters NOT encoded in SigV4 URI encoding (`-`, `_`, `.`, `~`).
const SIGV4_UNRESERVED: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'_')
    .remove(b'.')
    .remove(b'~');

#[derive(Debug, Clone)]
pub struct PresignedCapability {
    pub method: &'static str,
    pub url: String,
    pub ttl_seconds: u64,
    pub expires_at: i64,
}

#[async_trait]
pub trait CustodyBackend: Send + Sync {
    /// Non-secret mapping of connected account handle -> pack provider identifier.
    async fn accounts(&self) -> BTreeMap<String, String>;

    /// Non-secret connection metadata. Never return provider tokens.
    async fn connection(&self, handle: &str) -> Option<crate::network::Connection>;
    async fn set_network_trust(&self, handle: &str, review_id: Option<&str>) -> Result<()>;

    /// Store a validated credential under `handle`.
    async fn connect(&self, handle: String, credential: Credential) -> Result<()>;

    /// Remove a stored credential handle.
    async fn disconnect(&self, handle: &str) -> Result<()>;

    /// Sign a compact JWS using the wallet's active DID authentication key.
    async fn sign_jws(&self, typ: &str, payload: &Value) -> Result<String>;

    /// Sign an A2A 1.0 Agent Card using the wallet's active DID authentication key.
    async fn sign_agent_card(&self, card: Value) -> Result<Value>;

    /// `WalletExecuted` secret injection: attach provider authorization to a pre-validated
    /// outbound request without returning raw secret strings to external callers or adapters.
    async fn inject_http_auth(
        &self,
        handle: &str,
        provider: &str,
        scheme: &str,
        request: &mut reqwest::Request,
        egress: &crate::providers::EgressClient,
    ) -> Result<()>;

    /// `TargetEnforced` pure cryptographic capability minting: presign an SigV4 GET request
    /// without network I/O.
    async fn presign_get(
        &self,
        handle: &str,
        provider: &str,
        service: &str,
        path: &str,
        adapter_limit: u64,
        permit: &crate::policy::DispatchPermit,
    ) -> Result<PresignedCapability>;
}

pub struct LocalCustody {
    path: PathBuf,
    passphrase: SecretString,
    vault: Arc<Mutex<Vault>>,
    handle_locks: Mutex<BTreeMap<String, std::sync::Weak<Mutex<()>>>>,
}

impl LocalCustody {
    pub fn new(path: PathBuf, passphrase: SecretString, vault: Vault) -> Self {
        Self {
            handle_locks: Mutex::default(),
            path,
            passphrase,
            vault: Arc::new(Mutex::new(vault)),
        }
    }

    async fn handle_lock(&self, handle: &str) -> tokio::sync::OwnedMutexGuard<()> {
        let lock = {
            let mut locks = self.handle_locks.lock().await;
            locks.retain(|_, v| v.strong_count() > 0);
            let entry = locks.entry(handle.into()).or_default();
            entry.upgrade().unwrap_or_else(|| {
                let lock = Arc::new(Mutex::new(()));
                *entry = Arc::downgrade(&lock);
                lock
            })
        };
        lock.lock_owned().await
    }

    // Called after validation, before the first durable account change. A
    // cancellation or ambiguous I/O failure must leave the marker in place.
    async fn persist_account_locked(&self, vault: &Vault) -> Result<()> {
        if vault.ownership.is_some() {
            crate::vault::begin_account_change(
                self.path.parent().context("missing wallet directory")?,
            )?;
        }
        self.persist_locked(vault).await
    }

    async fn persist_locked(&self, vault: &Vault) -> Result<()> {
        let plain_json = zeroize::Zeroizing::new(serde_json::to_vec(vault)?);
        let pass = self.passphrase.clone();
        // Only encryption can outlive a canceled request. Never let a detached
        // writer replace the vault after the wallet releases its instance lock.
        let encrypted = tokio::task::spawn_blocking(move || {
            age::encrypt(&age::scrypt::Recipient::new(pass), &plain_json)
        })
        .await??;
        Vault::write_encrypted(&self.path, &encrypted, false)
    }
}

#[async_trait]
impl CustodyBackend for LocalCustody {
    async fn accounts(&self) -> BTreeMap<String, String> {
        self.vault
            .lock()
            .await
            .credentials
            .iter()
            .map(|(id, cred)| (id.clone(), cred.provider_kind().to_owned()))
            .collect()
    }

    async fn connection(&self, handle: &str) -> Option<crate::network::Connection> {
        self.vault
            .lock()
            .await
            .credentials
            .get(handle)?
            .connection()
    }

    async fn set_network_trust(&self, handle: &str, review_id: Option<&str>) -> Result<()> {
        let _guard = self.handle_lock(handle).await;
        let mut vault = self.vault.lock().await;
        let credential = vault
            .credentials
            .get_mut(handle)
            .context("missing account")?;
        let connection = credential.connection().context("no private network")?;
        if let Some(id) = review_id {
            ensure!(
                connection.review(handle)?.review_id == id,
                "stale network review"
            );
        }
        credential
            .network_mut()
            .context("missing network")?
            .reset(review_id.is_some());
        if let Err(err) = self.persist_account_locked(&vault).await {
            *vault
                .credentials
                .get_mut(handle)
                .and_then(Credential::network_mut)
                .context("missing network")? = connection.network;
            return Err(err);
        }
        connection.network.invalidate();
        Ok(())
    }

    async fn connect(&self, handle: String, credential: Credential) -> Result<()> {
        let _guard = self.handle_lock(&handle).await;
        let mut vault = self.vault.lock().await;
        vault.insert(handle.clone(), credential)?;
        if let Err(err) = self.persist_account_locked(&vault).await {
            vault.credentials.remove(&handle);
            return Err(err);
        }
        Ok(())
    }

    async fn disconnect(&self, handle: &str) -> Result<()> {
        let _guard = self.handle_lock(handle).await;
        let mut vault = self.vault.lock().await;
        let removed = vault
            .credentials
            .remove(handle)
            .context("unknown credential handle")?;
        if let Err(err) = self.persist_account_locked(&vault).await {
            vault.credentials.insert(handle.to_owned(), removed);
            return Err(err);
        }
        if let Some(connection) = removed.connection() {
            connection.network.invalidate();
        }
        Ok(())
    }

    async fn sign_jws(&self, typ: &str, payload: &Value) -> Result<String> {
        let identity = {
            let vault = self.vault.lock().await;
            vault
                .identity
                .as_ref()
                .context("wallet identity missing")?
                .clone()
        };
        identity.sign(typ, payload).await
    }

    async fn sign_agent_card(&self, card: Value) -> Result<Value> {
        let identity = {
            let vault = self.vault.lock().await;
            vault
                .identity
                .as_ref()
                .context("wallet identity missing")?
                .clone()
        };
        identity.sign_agent_card(card).await
    }

    async fn inject_http_auth(
        &self,
        handle: &str,
        provider: &str,
        scheme: &str,
        request: &mut reqwest::Request,
        egress: &crate::providers::EgressClient,
    ) -> Result<()> {
        let _guard = self.handle_lock(handle).await;
        let mut auth = {
            let vault = self.vault.lock().await;
            let credential = vault
                .credentials
                .get(handle)
                .context("credential unavailable")?;
            match credential {
                Credential::HttpAuth {
                    provider: p,
                    origin,
                    auth,
                    network,
                } => {
                    egress.validate_http_auth(request, network.as_deref())?;
                    ensure!(
                        p == provider
                            && auth.kind() == scheme
                            && request.url().origin().ascii_serialization() == *origin,
                        "credential destination or scheme mismatch"
                    );
                    auth.validate()?;
                    if !auth.needs_refresh() {
                        return auth.attach(request);
                    }
                    auth.clone()
                }
                _ => anyhow::bail!("unsupported credential"),
            }
        };
        auth.refresh(egress).await?;
        let mut vault = self.vault.lock().await;
        let Some(Credential::HttpAuth { auth: stored, .. }) = vault.credentials.get_mut(handle)
        else {
            anyhow::bail!("credential disconnected")
        };
        let previous = std::mem::replace(stored, auth.clone());
        if let Err(e) = self.persist_locked(&vault).await {
            if let Some(Credential::HttpAuth { auth: stored, .. }) =
                vault.credentials.get_mut(handle)
            {
                *stored = previous;
            }
            return Err(e);
        }
        auth.attach(request)
    }

    async fn presign_get(
        &self,
        handle: &str,
        provider: &str,
        service: &str,
        path: &str,
        adapter_limit: u64,
        permit: &crate::policy::DispatchPermit,
    ) -> Result<PresignedCapability> {
        let (region, endpoint, access_key, secret_key) = {
            let vault = self.vault.lock().await;
            let cred = vault
                .credentials
                .get(handle)
                .context("credential unavailable")?;
            cred.validate()?;
            match cred {
                Credential::Sigv4 {
                    provider: bound,
                    service: signing,
                    region,
                    endpoint,
                    access_key,
                    secret_key,
                } if bound == provider && signing == service => (
                    region.clone(),
                    endpoint.clone(),
                    access_key.clone(),
                    secret_key.clone(),
                ),
                _ => anyhow::bail!("credential class mismatch"),
            }
        };
        permit.check().await?;
        let now_dt = Utc::now();
        let ttl_seconds = permit.artifact_lifetime(now_dt.timestamp(), adapter_limit)?;
        ensure!((1..=604_800).contains(&ttl_seconds), "invalid SigV4 TTL");
        let url = sigv4_presign_get(
            &endpoint,
            &region,
            &access_key,
            secret_key.as_str(),
            service,
            path,
            ttl_seconds,
            now_dt,
        )?;
        Ok(PresignedCapability {
            method: "GET",
            url,
            ttl_seconds,
            expires_at: now_dt
                .timestamp()
                .checked_add(i64::try_from(ttl_seconds)?)
                .context("invalid artifact deadline")?,
        })
    }
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> Result<Vec<u8>> {
    let mut mac = HmacSha256::new_from_slice(key)?;
    mac.update(data);
    Ok(mac.finalize().into_bytes().to_vec())
}

fn sigv4_encode(input: &str, encode_slash: bool) -> String {
    let mut out = String::with_capacity(input.len());
    for byte in input.as_bytes() {
        if *byte == b'/' && !encode_slash {
            out.push('/');
        } else {
            let s = std::str::from_utf8(std::slice::from_ref(byte)).unwrap_or("");
            if s.is_empty() {
                out.push_str(&format!("%{:02X}", byte));
            } else {
                out.push_str(&utf8_percent_encode(s, SIGV4_UNRESERVED).to_string());
            }
        }
    }
    out
}

/// Signature Version 4 presigned GET URL generator.
#[allow(clippy::too_many_arguments)]
pub fn sigv4_presign_get(
    endpoint: &str,
    region: &str,
    access_key: &str,
    secret_key: &str,
    service: &str,
    path: &str,
    ttl_seconds: u64,
    now: DateTime<Utc>,
) -> Result<String> {
    let base = Url::parse(endpoint)?;
    let host = base
        .host_str()
        .ok_or_else(|| anyhow::anyhow!("SigV4 endpoint missing host"))?;
    let host_header = match base.port() {
        Some(port) => format!("{host}:{port}"),
        None => host.to_owned(),
    };
    let base_path = base.path().trim_end_matches('/');
    ensure!(
        path.starts_with('/')
            && path[1..].split('/').all(|part| !part.is_empty()
                && part != "."
                && part != ".."
                && !part.chars().any(char::is_control)),
        "invalid signing path"
    );
    let canonical_uri = format!("{}{}", base_path, sigv4_encode(path, false));

    let amz_date = now.format("%Y%m%dT%H%M%SZ").to_string();
    let date_stamp = now.format("%Y%m%d").to_string();
    let scope = format!("{date_stamp}/{region}/{service}/aws4_request");
    let credential = format!("{access_key}/{scope}");

    let mut params = [
        ("X-Amz-Algorithm", "AWS4-HMAC-SHA256".to_owned()),
        ("X-Amz-Credential", credential),
        ("X-Amz-Date", amz_date),
        ("X-Amz-Expires", ttl_seconds.to_string()),
        ("X-Amz-SignedHeaders", "host".to_owned()),
    ];
    params.sort_by(|a, b| a.0.cmp(b.0));

    let canonical_query = params
        .iter()
        .map(|(k, v)| format!("{}={}", sigv4_encode(k, true), sigv4_encode(v, true)))
        .collect::<Vec<_>>()
        .join("&");

    let canonical_headers = format!("host:{host_header}\n");
    let canonical_request = format!(
        "GET\n{canonical_uri}\n{canonical_query}\n{canonical_headers}\nhost\nUNSIGNED-PAYLOAD"
    );

    let hashed_req = hex::encode(Sha256::digest(canonical_request.as_bytes()));
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{}\n{scope}\n{hashed_req}",
        now.format("%Y%m%dT%H%M%SZ")
    );

    let k_date = hmac_sha256(
        format!("AWS4{secret_key}").as_bytes(),
        date_stamp.as_bytes(),
    )?;
    let k_region = hmac_sha256(&k_date, region.as_bytes())?;
    let k_service = hmac_sha256(&k_region, service.as_bytes())?;
    let k_signing = hmac_sha256(&k_service, b"aws4_request")?;
    let signature = hex::encode(hmac_sha256(&k_signing, string_to_sign.as_bytes())?);

    let mut out = base;
    out.set_path(&canonical_uri);
    out.set_query(Some(&format!(
        "{canonical_query}&X-Amz-Signature={signature}"
    )));
    Ok(out.to_string())
}

//! Pure key and secret custody boundary.
//!
//! `CustodyBackend` owns non-extractable keys, sealed credentials, and pure cryptographic
//! capability minting (such as S3 SigV4 presigning or VC presentations). It never executes
//! arbitrary outbound provider HTTP calls—Mode A adapters build pinned requests and ask
//! custody only to attach authorization headers or mint capabilities at dispatch.

use crate::vault::{Credential, Vault};
use age::secrecy::SecretString;
use anyhow::{Context, Result, ensure};
use async_trait::async_trait;
use chrono::{DateTime, Utc};
use hmac::{Hmac, Mac};
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, utf8_percent_encode};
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
}

#[async_trait]
pub trait CustodyBackend: Send + Sync {
    /// Non-secret mapping of connected account handle -> provider kind (`stripe`, `github`, `s3`).
    async fn accounts(&self) -> BTreeMap<String, String>;

    /// Store a validated credential under `handle`.
    async fn connect(&self, handle: String, credential: Credential) -> Result<()>;

    /// Remove a stored credential handle.
    async fn disconnect(&self, handle: &str) -> Result<()>;

    /// Mode A secret injection: attach provider authorization to a pre-validated outbound request
    /// without returning raw secret strings to external callers or adapters.
    async fn inject_bearer(
        &self,
        handle: &str,
        expected_provider: &str,
        request: &mut reqwest::Request,
    ) -> Result<()>;

    /// Mode B pure cryptographic capability minting: presign an S3 GET request without network I/O.
    async fn presign_s3_get(
        &self,
        handle: &str,
        bucket: &str,
        key: &str,
        ttl_seconds: u64,
    ) -> Result<PresignedCapability>;
}

pub struct LocalCustody {
    path: PathBuf,
    passphrase: SecretString,
    vault: Arc<Mutex<Vault>>,
}

impl LocalCustody {
    pub fn new(path: PathBuf, passphrase: SecretString, vault: Vault) -> Self {
        Self {
            path,
            passphrase,
            vault: Arc::new(Mutex::new(vault)),
        }
    }

    async fn persist_locked(&self, vault: &Vault) -> Result<()> {
        let plain_json = zeroize::Zeroizing::new(serde_json::to_vec(vault)?);
        let pass = self.passphrase.clone();
        let path = self.path.clone();
        tokio::task::spawn_blocking(move || {
            let encrypted = age::encrypt(&age::scrypt::Recipient::new(pass), &plain_json)?;
            Vault::write_encrypted(&path, &encrypted, false)
        })
        .await?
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

    async fn connect(&self, handle: String, credential: Credential) -> Result<()> {
        let mut vault = self.vault.lock().await;
        vault.insert(handle.clone(), credential)?;
        if let Err(err) = self.persist_locked(&vault).await {
            vault.credentials.remove(&handle);
            return Err(err);
        }
        Ok(())
    }

    async fn disconnect(&self, handle: &str) -> Result<()> {
        let mut vault = self.vault.lock().await;
        let removed = vault
            .credentials
            .remove(handle)
            .context("unknown credential handle")?;
        if let Err(err) = self.persist_locked(&vault).await {
            vault.credentials.insert(handle.to_owned(), removed);
            return Err(err);
        }
        Ok(())
    }

    async fn inject_bearer(
        &self,
        handle: &str,
        expected_provider: &str,
        request: &mut reqwest::Request,
    ) -> Result<()> {
        let vault = self.vault.lock().await;
        let cred = vault
            .credentials
            .get(handle)
            .context("credential unavailable")?;
        cred.validate()?;
        ensure!(
            cred.provider_kind() == expected_provider,
            "credential provider mismatch"
        );
        let secret: &str = match cred {
            Credential::Stripe { api_key } => api_key.as_str(),
            Credential::Github { token } => token.as_str(),
            Credential::S3 { .. } => anyhow::bail!("S3 credentials do not use bearer injection"),
        };
        let mut value = reqwest::header::HeaderValue::from_str(&format!("Bearer {secret}"))?;
        value.set_sensitive(true);
        request
            .headers_mut()
            .insert(reqwest::header::AUTHORIZATION, value);
        Ok(())
    }

    async fn presign_s3_get(
        &self,
        handle: &str,
        bucket: &str,
        key: &str,
        ttl_seconds: u64,
    ) -> Result<PresignedCapability> {
        ensure!((1..=604_800).contains(&ttl_seconds), "invalid S3 TTL");
        let (region, endpoint, access_key, secret_key) = {
            let vault = self.vault.lock().await;
            let cred = vault
                .credentials
                .get(handle)
                .context("credential unavailable")?;
            cred.validate()?;
            match cred {
                Credential::S3 {
                    region,
                    endpoint,
                    access_key,
                    secret_key,
                } => (
                    region.clone(),
                    endpoint.clone(),
                    access_key.clone(),
                    secret_key.clone(),
                ),
                _ => anyhow::bail!("credential class mismatch"),
            }
        };
        let url = sigv4_presign_get(
            &endpoint,
            &region,
            &access_key,
            secret_key.as_str(),
            bucket,
            key,
            ttl_seconds,
            Utc::now(),
        )?;
        Ok(PresignedCapability {
            method: "GET",
            url,
            ttl_seconds,
        })
    }
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> Result<[u8; 32]> {
    let mut mac =
        HmacSha256::new_from_slice(key).map_err(|_| anyhow::anyhow!("invalid HMAC key"))?;
    mac.update(data);
    Ok(mac.finalize().into_bytes().into())
}

fn sigv4_encode(input: &str) -> String {
    utf8_percent_encode(input, SIGV4_UNRESERVED).to_string()
}

/// Pure AWS Signature Version 4 path-style S3 GET presigner (no `aws-sdk-s3` dependency).
#[allow(clippy::too_many_arguments)]
pub fn sigv4_presign_get(
    endpoint: &str,
    region: &str,
    access_key: &str,
    secret_key: &str,
    bucket: &str,
    key: &str,
    ttl_seconds: u64,
    timestamp: DateTime<Utc>,
) -> Result<String> {
    crate::vault::validate_s3_endpoint(endpoint)?;
    ensure!((1..=604_800).contains(&ttl_seconds), "invalid presign TTL");

    let base = Url::parse(endpoint)?;
    let host_only = base
        .host_str()
        .ok_or_else(|| anyhow::anyhow!("missing S3 endpoint host"))?;
    let host_header = match base.port() {
        Some(port) => format!("{host_only}:{port}"),
        None => host_only.to_owned(),
    };

    let base_prefix = base.path().trim_end_matches('/');
    let encoded_bucket = sigv4_encode(bucket);
    let encoded_key = key
        .split('/')
        .map(sigv4_encode)
        .collect::<Vec<_>>()
        .join("/");
    let canonical_uri = if base_prefix.is_empty() {
        format!("/{encoded_bucket}/{encoded_key}")
    } else {
        let encoded_prefix = base_prefix
            .trim_start_matches('/')
            .split('/')
            .map(sigv4_encode)
            .collect::<Vec<_>>()
            .join("/");
        format!("/{encoded_prefix}/{encoded_bucket}/{encoded_key}")
    };

    let amz_date = timestamp.format("%Y%m%dT%H%M%SZ").to_string();
    let date_stamp = timestamp.format("%Y%m%d").to_string();
    let credential_scope = format!("{date_stamp}/{region}/s3/aws4_request");
    let credential_param = format!("{access_key}/{credential_scope}");
    let expires_str = ttl_seconds.to_string();

    let mut query_pairs = [
        ("X-Amz-Algorithm".to_owned(), "AWS4-HMAC-SHA256".to_owned()),
        ("X-Amz-Credential".to_owned(), credential_param),
        ("X-Amz-Date".to_owned(), amz_date.clone()),
        ("X-Amz-Expires".to_owned(), expires_str),
        ("X-Amz-SignedHeaders".to_owned(), "host".to_owned()),
    ];
    query_pairs.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));

    let canonical_query = query_pairs
        .iter()
        .map(|(k, v)| format!("{}={}", sigv4_encode(k), sigv4_encode(v)))
        .collect::<Vec<_>>()
        .join("&");

    let canonical_headers = format!("host:{}\n", host_header.to_ascii_lowercase());
    let canonical_request = format!(
        "GET\n{canonical_uri}\n{canonical_query}\n{canonical_headers}\nhost\nUNSIGNED-PAYLOAD"
    );

    let hashed_request = hex::encode(Sha256::digest(canonical_request.as_bytes()));
    let string_to_sign =
        format!("AWS4-HMAC-SHA256\n{amz_date}\n{credential_scope}\n{hashed_request}");

    let k_date = hmac_sha256(
        format!("AWS4{secret_key}").as_bytes(),
        date_stamp.as_bytes(),
    )?;
    let k_region = hmac_sha256(&k_date, region.as_bytes())?;
    let k_service = hmac_sha256(&k_region, b"s3")?;
    let k_signing = hmac_sha256(&k_service, b"aws4_request")?;
    let signature = hex::encode(hmac_sha256(&k_signing, string_to_sign.as_bytes())?);

    let scheme = base.scheme();
    Ok(format!(
        "{scheme}://{host_header}{canonical_uri}?{canonical_query}&X-Amz-Signature={signature}"
    ))
}

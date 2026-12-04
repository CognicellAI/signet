use anyhow::{Result, anyhow, bail, ensure};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use didwebvh_rs::{DIDWebVHState, log_entry::LogEntry};
use ed25519_dalek::VerifyingKey;
use p256::ecdsa::{Signature as P256Signature, VerifyingKey as P256Key, signature::Verifier};
use rand::{RngCore, rngs::OsRng};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::Value;
use std::{
    collections::BTreeMap,
    sync::OnceLock,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

pub const ENROLL_TYP: &str = "signet-enroll+jwt";
pub const LEGACY_AGS_ENROLL_TYP: &str = "ags-agent-authentication+jwt";
pub const INTENT_TYP: &str = "signet-intent+jwt";
pub const RESULT_TYP: &str = "signet-attempt-query+jwt";
pub const ACCESS_REQUEST_TYP: &str = "signet-access-request+jwt";

pub fn sha256_hex(input: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    hex::encode(Sha256::digest(input))
}

pub fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock before Unix epoch")
        .as_secs() as i64
}

pub fn nonce() -> String {
    let mut bytes = [0u8; 16];
    OsRng.fill_bytes(&mut bytes);
    B64.encode(bytes)
}

/// Deterministic, caller-recoverable attempt identifier derived from `(iss, jti)`.
/// If a network response is lost in transit, the caller already knows `attempt_id_for(&iss, &jti)`
/// and can query `POST /v1/attempts/{attempt_id}/result` without creating a duplicate payout.
pub fn attempt_id_for(iss: &str, jti: &str) -> String {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(format!("{iss}:{jti}").as_bytes());
    B64.encode(&digest[..16])
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Header {
    pub alg: String,
    pub typ: String,
    pub kid: String,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Intent {
    pub ver: u8,
    pub iss: String,
    pub aud: String,
    pub sub: String,
    pub op: String,
    pub args: Value,
    pub iat: i64,
    pub exp: i64,
    pub jti: String,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Enrollment {
    pub iss: String,
    pub aud: String,
    pub nonce: String,
    pub purpose: String,
    pub iat: i64,
    pub exp: i64,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AttemptQuery {
    pub ver: u8,
    pub iss: String,
    pub aud: String,
    pub attempt_id: String,
    pub iat: i64,
    pub exp: i64,
    pub jti: String,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AccessRequestClaims {
    pub ver: u8,
    pub iss: String,
    pub aud: String,
    pub host_id: String,
    pub request_id: String,
    pub op: String,
    pub target: Value,
    pub limit: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub daily_limit: Option<i64>,
    pub expires_in: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub step_up: Option<bool>,
    pub iat: i64,
    pub exp: i64,
    pub jti: String,
}

#[derive(Debug, Clone)]
pub struct History {
    pub did: String,
    pub scid: String,
    pub document: Value,
    pub versions: Vec<String>,
    pub auth_keys: BTreeMap<String, String>,
    pub deactivated: bool,
    pub pre_rotation: bool,
    pub portable: bool,
}

/// Compact verified projection cached in `PolicyStore` so hot-path calls avoid re-verifying
/// full `did.jsonl` DataIntegrityProof chains inside database write transactions.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentProjection {
    pub did: String,
    pub version_id: String,
    pub auth_keys: BTreeMap<String, String>,
    pub deactivated: bool,
    pub pre_rotation: bool,
    pub portable: bool,
    pub refreshed: i64,
}

impl History {
    pub fn projection(&self, refreshed: i64) -> Result<AgentProjection> {
        let version_id = self
            .versions
            .last()
            .ok_or_else(|| anyhow!("missing DID history version"))?
            .clone();
        Ok(AgentProjection {
            did: self.did.clone(),
            version_id,
            auth_keys: self.auth_keys.clone(),
            deactivated: self.deactivated,
            pre_rotation: self.pre_rotation,
            portable: self.portable,
            refreshed,
        })
    }
}

pub fn extract_auth_keys(did: &str, doc: &Value) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    let Some(auth) = doc["authentication"].as_array() else {
        return out;
    };
    let Some(methods) = doc["verificationMethod"].as_array() else {
        return out;
    };
    for key_ref in auth.iter().filter_map(Value::as_str) {
        if !key_ref.starts_with(&format!("{did}#")) {
            continue;
        }
        if let Some(m) = methods.iter().find(|m| m["id"].as_str() == Some(key_ref))
            && m["controller"].as_str() == Some(did)
            && m["type"].as_str() == Some("Multikey")
            && let Some(mb) = m["publicKeyMultibase"].as_str()
        {
            out.insert(key_ref.to_owned(), mb.to_owned());
        }
    }
    out
}

pub fn validate_history(did: &str, raw: &str) -> Result<History> {
    ensure!(
        did.starts_with("did:webvh:") && raw.len() <= 1024 * 1024,
        "invalid DID history"
    );
    let mut entries = Vec::new();
    let mut versions = Vec::new();
    for line in raw.lines() {
        ensure!(entries.len() < 512, "history too long");
        let entry: LogEntry = serde_json::from_str(line)?;
        use didwebvh_rs::prelude::LogEntryMethods;
        versions.push(entry.get_version_id().to_owned());
        entries.push(entry);
    }
    ensure!(!entries.is_empty(), "empty history");
    let mut state = DIDWebVHState::from_log_entries(entries);
    state.validate()?.assert_complete()?;
    let last = state
        .log_entries()
        .last()
        .ok_or_else(|| anyhow!("empty history"))?;
    let document = last.get_did_document()?;
    ensure!(
        document["id"].as_str() == Some(did) && did.split(':').nth(2) == Some(state.scid()),
        "identity mismatch"
    );
    let auth_keys = extract_auth_keys(did, &document);
    let params = &last.validated_parameters;
    Ok(History {
        did: did.to_owned(),
        scid: state.scid().to_owned(),
        document,
        versions,
        auth_keys,
        deactivated: state.deactivated(),
        pre_rotation: params.pre_rotation_active,
        portable: params.portable.unwrap_or(false),
    })
}

pub fn inspect<T: DeserializeOwned>(token: &str) -> Result<(Header, T)> {
    ensure!(token.len() <= 6144, "proof too large");
    let parts: Vec<_> = token.split('.').collect();
    ensure!(
        parts.len() == 3 && parts.iter().all(|part| !part.is_empty()),
        "invalid JWS"
    );
    Ok((
        serde_json::from_slice(&B64.decode(parts[0])?)?,
        serde_json::from_slice(&B64.decode(parts[1])?)?,
    ))
}

pub fn verify_with_keys(
    token: &str,
    hdr: &Header,
    allowed_typs: &[&str],
    did: &str,
    deactivated: bool,
    auth_keys: &BTreeMap<String, String>,
) -> Result<()> {
    ensure!(
        !deactivated && allowed_typs.contains(&hdr.typ.as_str()),
        "invalid signing purpose or inactive DID"
    );
    ensure!(
        hdr.kid.starts_with(&format!("{did}#")),
        "key outside enrolled DID"
    );
    let multibase = auth_keys
        .get(&hdr.kid)
        .and_then(|s| s.strip_prefix('z'))
        .ok_or_else(|| anyhow!("unauthorized or unknown key"))?;
    let bytes = bs58::decode(multibase).into_vec()?;
    let (input, signature) = token
        .rsplit_once('.')
        .ok_or_else(|| anyhow!("invalid JWS"))?;
    let sig = B64.decode(signature)?;
    match (&*hdr.alg, bytes.as_slice()) {
        ("EdDSA", [0xed, 0x01, rest @ ..]) => VerifyingKey::from_bytes(rest.try_into()?)?
            .verify_strict(
                input.as_bytes(),
                &ed25519_dalek::Signature::from_slice(&sig)?,
            )?,
        ("ES256", [0x80, 0x24, rest @ ..]) => P256Key::from_sec1_bytes(rest)?
            .verify(input.as_bytes(), &P256Signature::from_slice(&sig)?)?,
        _ => bail!("unsupported key and algorithm pairing"),
    }
    Ok(())
}

pub fn verify(token: &str, hdr: &Header, typ: &str, hist: &History) -> Result<()> {
    verify_with_keys(
        token,
        hdr,
        &[typ],
        &hist.did,
        hist.deactivated,
        &hist.auth_keys,
    )
}

pub fn verify_enrollment(token: &str, hdr: &Header, hist: &History) -> Result<()> {
    verify_with_keys(
        token,
        hdr,
        &[ENROLL_TYP, LEGACY_AGS_ENROLL_TYP],
        &hist.did,
        hist.deactivated,
        &hist.auth_keys,
    )
}

impl Intent {
    pub fn check(&self, audience: &str, op: &str, args: &Value, time: i64) -> Result<()> {
        ensure!(
            self.ver == 1 && self.aud == audience && self.op == op && &self.args == args,
            "wrong audience or tool call"
        );
        ensure!(
            self.iat <= time + 5
                && self.exp > time
                && (1..=60).contains(&self.exp.saturating_sub(self.iat)),
            "invalid intent lifetime"
        );
        ensure!(B64.decode(&self.jti)?.len() == 16, "invalid request id");
        Ok(())
    }
}

impl AttemptQuery {
    pub fn check(&self, audience: &str, attempt_id: &str, time: i64) -> Result<()> {
        ensure!(
            self.ver == 1 && self.aud == audience && self.attempt_id == attempt_id,
            "wrong audience or attempt"
        );
        ensure!(
            self.iat <= time + 5
                && self.exp > time
                && (1..=60).contains(&self.exp.saturating_sub(self.iat)),
            "invalid query lifetime"
        );
        ensure!(B64.decode(&self.jti)?.len() == 16, "invalid request id");
        Ok(())
    }
}

impl AccessRequestClaims {
    pub fn check(&self, audience: &str, host_id: &str, time: i64) -> Result<()> {
        ensure!(
            self.ver == 1 && self.aud == audience && self.host_id == host_id,
            "wrong wallet audience or host binding"
        );
        ensure!(
            !self.request_id.is_empty()
                && self.request_id.len() <= 128
                && self
                    .request_id
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b)),
            "invalid client request_id"
        );
        ensure!(
            self.limit > 0
                && self.daily_limit.is_none_or(|d| d > 0)
                && (1..=31_536_000).contains(&self.expires_in),
            "invalid requested grant bounds"
        );
        ensure!(
            self.iat <= time + 5
                && self.exp > time
                && (1..=60).contains(&self.exp.saturating_sub(self.iat)),
            "invalid access-request lifetime"
        );
        ensure!(B64.decode(&self.jti)?.len() == 16, "invalid jti");
        Ok(())
    }

    pub fn canonical_content_hash(&self) -> Result<String> {
        let canonical = serde_json::json!({
            "iss": self.iss,
            "aud": self.aud,
            "host_id": self.host_id,
            "op": self.op,
            "target": self.target,
            "limit": self.limit,
            "daily_limit": self.daily_limit,
            "expires_in": self.expires_in,
            "step_up": self.step_up,
        });
        Ok(sha256_hex(&serde_json::to_vec(&canonical)?))
    }

    pub fn canonical_target_hash(&self) -> Result<String> {
        Ok(sha256_hex(&serde_json::to_vec(&self.target)?))
    }
}

fn history_http_client() -> Result<&'static reqwest::Client> {
    static CLIENT: OnceLock<reqwest::Client> = OnceLock::new();
    if let Some(c) = CLIENT.get() {
        return Ok(c);
    }
    let built = reqwest::Client::builder()
        .no_proxy()
        .https_only(true)
        .dns_resolver(didwebvh_rs::host_policy::guarded_dns_resolver())
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(5))
        .build()?;
    let _ = CLIENT.set(built);
    Ok(CLIENT.get().expect("initialized history client"))
}

/// Resolver uses the method library's public-only DNS resolver for the actual connection.
pub async fn fetch_history(did: &str) -> Result<String> {
    use didwebvh_rs::{prelude::HostPolicy, url::WebVHURL};
    let url = WebVHURL::parse_did_url(did)?.get_fetch_url("did.jsonl", HostPolicy::PublicOnly)?;
    let mut response = history_http_client()?
        .get(url)
        .send()
        .await?
        .error_for_status()?;
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        ensure!(
            bytes.len() + chunk.len() <= 1024 * 1024,
            "history too large"
        );
        bytes.extend_from_slice(&chunk);
    }
    Ok(String::from_utf8(bytes)?)
}

pub fn domain_of_did(did: &str) -> Option<String> {
    did.split(':').nth(3).map(str::to_owned)
}

#[derive(Serialize, Deserialize)]
pub struct LocalIdentity {
    pub history: String,
    pub did: String,
    pub update: didwebvh_rs::prelude::Secret,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_update: Option<didwebvh_rs::prelude::Secret>,
    pub authentication: didwebvh_rs::prelude::Secret,
}

impl LocalIdentity {
    pub async fn create(address: &str, p256: bool) -> Result<Self> {
        use didwebvh_rs::prelude::*;
        let (_, update) = generate_did_key(KeyType::Ed25519)?;
        let (_, next_update) = generate_did_key(KeyType::Ed25519)?;
        let next_pub = next_update.get_public_keymultibase()?;
        let next_hash = Secret::base58_hash_string(&next_pub)?;
        let (_, authentication) = generate_did_key(if p256 {
            KeyType::P256
        } else {
            KeyType::Ed25519
        })?;
        let config = CreateDIDConfig::<Secret, Secret>::builder_generic()
            .address(address)
            .authorization_key(update.clone())
            .parameters(Parameters {
                update_keys: Some(std::sync::Arc::new(vec![Multibase::new(
                    &update.get_public_keymultibase()?,
                )])),
                next_key_hashes: Some(std::sync::Arc::new(vec![Multibase::new(next_hash)])),
                portable: Some(true),
                ..Default::default()
            })
            .did_document(serde_json::json!({
                "@context":["https://www.w3.org/ns/did/v1","https://w3id.org/security/multikey/v1"],
                "id":"{DID}",
                "verificationMethod":[{
                    "id":"{DID}#authentication",
                    "controller":"{DID}",
                    "type":"Multikey",
                    "publicKeyMultibase":authentication.get_public_keymultibase()?
                }],
                "authentication":["{DID}#authentication"]
            }))
            .build()?;
        let created = create_did(config).await?;
        let did = created.did().to_string();
        let history = format!("{}\n", serde_json::to_string(created.log_entry())?);
        let validated = validate_history(&did, &history)?;
        ensure!(validated.pre_rotation, "pre-rotation failed to activate");
        Ok(Self {
            history,
            did,
            update,
            next_update: Some(next_update),
            authentication,
        })
    }

    pub async fn sign(&self, typ: &str, payload: &Value) -> Result<String> {
        use didwebvh_rs::prelude::{KeyType, Signer};
        let alg = match self.authentication.key_type() {
            KeyType::Ed25519 => "EdDSA",
            KeyType::P256 => "ES256",
            _ => bail!("unsupported key"),
        };
        let h = Header {
            typ: typ.into(),
            alg: alg.into(),
            kid: format!("{}#authentication", self.did),
        };
        let input = format!(
            "{}.{}",
            B64.encode(serde_json::to_vec(&h)?),
            B64.encode(serde_json::to_vec(payload)?)
        );
        let sig = self.authentication.sign(input.as_bytes()).await?;
        Ok(format!("{input}.{}", B64.encode(sig)))
    }
}

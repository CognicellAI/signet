use anyhow::{Result, anyhow, bail, ensure};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use chrono::{DateTime, FixedOffset};
use didwebvh_rs::{
    DIDWebVHState,
    log_entry::{LogEntry, LogEntryMethods},
};
use ed25519_dalek::VerifyingKey;
use p256::ecdsa::{Signature as P256Signature, VerifyingKey as P256Key, signature::Verifier};
use rand::{RngCore, rngs::OsRng};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::{Map, Value};
use std::{
    collections::BTreeMap,
    sync::OnceLock,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

pub const REQUEST_PROOF_TYP: &str = "request-proof+jwt";
pub const AGS_REQUEST_PROOF_TYP: &str = "ags-request-proof+jwt";
pub const REQUEST_PROOF_TYPS: [&str; 2] = [REQUEST_PROOF_TYP, AGS_REQUEST_PROOF_TYP];
pub const CONNECT_PROOF_TYP: &str = "signet-connect-proof+jwt";
pub const REQUEST_INTEGRITY_PURPOSE: &str = "request-integrity";
pub const PEER_ONBOARDING_PURPOSE: &str = "peer-onboarding";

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

pub fn valid_token_id(id: &str) -> bool {
    (16..=128).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

pub fn valid_request_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
}

pub fn valid_sha256_hex(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Canonicalize JSON deterministically (sorted object keys recursively, compact serialization).
pub fn canonical_json_bytes(value: &Value) -> Result<Vec<u8>> {
    fn sort_value(v: &Value) -> Value {
        match v {
            Value::Object(map) => {
                let mut entries: Vec<_> = map.iter().collect();
                entries.sort_by_key(|(a, _)| *a);
                let mut sorted = Map::new();
                for (k, val) in entries {
                    sorted.insert(k.clone(), sort_value(val));
                }
                Value::Object(sorted)
            }
            Value::Array(arr) => Value::Array(arr.iter().map(sort_value).collect()),
            other => other.clone(),
        }
    }
    Ok(serde_json::to_vec(&sort_value(value))?)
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
pub struct CardSignatureHeader {
    pub alg: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub typ: Option<String>,
    pub kid: String,
}

/// Signet-agnostic, content-bound request proof carried in `Authorization: SignetProof <jws>`.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RequestProofClaims {
    pub iss: String,
    pub aud: String,
    pub purpose: String,
    pub content_sha256: String,
    pub jti: String,
    pub iat: i64,
    pub exp: i64,
}

impl RequestProofClaims {
    pub fn check(&self, expected_wallet_did: &str, raw_body: &[u8], time: i64) -> Result<()> {
        self.check_with_purposes(
            expected_wallet_did,
            raw_body,
            time,
            &[REQUEST_INTEGRITY_PURPOSE],
        )
    }

    pub fn check_with_purposes(
        &self,
        expected_wallet_did: &str,
        raw_body: &[u8],
        time: i64,
        allowed_purposes: &[&str],
    ) -> Result<()> {
        self.validate_claims(expected_wallet_did, raw_body, time, allowed_purposes)
            .map_err(|code| anyhow::anyhow!(code))
    }

    pub fn validate_claims(
        &self,
        expected_wallet_did: &str,
        raw_body: &[u8],
        time: i64,
        allowed_purposes: &[&str],
    ) -> std::result::Result<(), &'static str> {
        if self.aud != expected_wallet_did {
            return Err("audience_mismatch");
        }
        if !allowed_purposes.contains(&self.purpose.as_str()) {
            return Err("purpose_rejected");
        }
        if !valid_sha256_hex(&self.content_sha256) {
            return Err("malformed_digest");
        }
        if !bool::from(subtle::ConstantTimeEq::ct_eq(
            self.content_sha256.as_bytes(),
            sha256_hex(raw_body).as_bytes(),
        )) {
            return Err("digest_mismatch");
        }
        if !valid_token_id(&self.jti) {
            return Err("invalid_jti");
        }
        if self.iat > time.saturating_add(30)
            || self.exp <= time.saturating_sub(30)
            || !(1..=120).contains(&self.exp.saturating_sub(self.iat))
        {
            return Err("proof_expired_or_skewed");
        }
        Ok(())
    }
}

/// Session-bound browser Connect request generated by the calling web application.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SignedConnectRequest {
    pub proof_jws: String,
    pub payload_json: String,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ConnectPayload {
    pub wallet_did: String,
    pub app_origin: String,
    pub account_label: String,
    pub account_id_hash: String,
    pub challenge: String,
    pub callback_url: String,
}

impl ConnectPayload {
    pub fn check(&self, wallet: &str) -> Result<()> {
        ensure!(self.wallet_did == wallet, "connect wallet mismatch");
        ensure!(
            !self.account_label.trim().is_empty()
                && self.account_label.len() <= 256
                && valid_sha256_hex(&self.account_id_hash)
                && valid_token_id(&self.challenge)
                && self.app_origin.len() <= 256
                && self.callback_url.len() <= 512,
            "invalid connect request parameters"
        );
        let origin = url::Url::parse(&self.app_origin)?;
        let callback = url::Url::parse(&self.callback_url)?;
        ensure!(
            matches!(origin.scheme(), "https" | "http")
                && origin.origin().ascii_serialization() == self.app_origin
                && origin.origin() == callback.origin()
                && callback.username().is_empty()
                && callback.password().is_none()
                && callback.fragment().is_none(),
            "connect callback must share verified app origin"
        );
        Ok(())
    }
}

/// Owner-confirmed Connect proof returned through the initiating browser session.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ConnectProofClaims {
    pub iss: String,
    pub wallet_scid: String,
    pub aud: String,
    pub app_origin: String,
    pub account_id_hash: String,
    pub challenge: String,
    pub card_sha256: String,
    pub iat: i64,
    pub exp: i64,
}

#[derive(Debug, Clone)]
pub struct History {
    pub did: String,
    pub scid: String,
    pub genesis_did: String,
    pub document: Value,
    pub versions: Vec<String>,
    pub auth_keys: BTreeMap<String, String>,
    pub also_known_as: Vec<String>,
    pub service_endpoints: Vec<String>,
    pub deactivated: bool,
    pub pre_rotation: bool,
    pub portable: bool,
}

/// Compact verified projection cached in `PolicyStore` so hot-path calls avoid re-verifying
/// full `did.jsonl` DataIntegrityProof chains inside database write transactions.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentProjection {
    pub did: String,
    pub scid: String,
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
            scid: self.scid.clone(),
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
    let Some(methods) = doc["verificationMethod"].as_array() else {
        return out;
    };
    let mut refs = Vec::new();
    for rel in ["authentication", "assertionMethod"] {
        if let Some(arr) = doc[rel].as_array() {
            refs.extend(arr.iter().filter_map(Value::as_str));
        }
    }
    for key_ref in refs {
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
    for line in raw.lines().filter(|l| !l.trim().is_empty()) {
        ensure!(entries.len() < 512, "history too long");
        let entry: LogEntry = serde_json::from_str(line)?;
        versions.push(entry.get_version_id().to_owned());
        entries.push(entry);
    }
    ensure!(!entries.is_empty(), "empty history");
    let mut state = DIDWebVHState::from_log_entries(entries);
    state.validate()?.assert_complete()?;
    let first_doc = state
        .log_entries()
        .first()
        .ok_or_else(|| anyhow!("empty history"))?
        .get_did_document()?;
    let genesis_did = first_doc["id"]
        .as_str()
        .ok_or_else(|| anyhow!("missing genesis DID id"))?
        .to_owned();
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
    let also_known_as = document["alsoKnownAs"]
        .as_array()
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default();
    let service_endpoints = document["service"]
        .as_array()
        .map(|arr| {
            arr.iter()
                .filter_map(|s| s["serviceEndpoint"].as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default();
    let params = &last.validated_parameters;
    Ok(History {
        did: did.to_owned(),
        scid: state.scid().to_owned(),
        genesis_did,
        document,
        versions,
        auth_keys,
        also_known_as,
        service_endpoints,
        deactivated: state.deactivated(),
        pre_rotation: params.pre_rotation_active,
        portable: params.portable.unwrap_or(false),
    })
}

/// Verify Case 5B (`did:webvh` portable domain rename) from genesis, even if the old host is offline.
pub fn validate_rename_continuity(
    old_did: &str,
    expected_scid: &str,
    new_did: &str,
    new_history: &str,
) -> Result<History> {
    let hist = validate_history(new_did, new_history)?;
    ensure!(!hist.deactivated, "migrated DID is deactivated");
    ensure!(
        hist.scid == expected_scid,
        "SCID changed across domain migration"
    );
    ensure!(
        hist.also_known_as.iter().any(|a| a == old_did) || hist.genesis_did == old_did,
        "migrated history lacks continuity link to prior DID"
    );
    Ok(hist)
}

pub fn inspect<T: DeserializeOwned>(token: &str) -> Result<(Header, T)> {
    ensure!(token.len() <= 8192, "proof too large");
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

fn verify_sig_bytes(alg: &str, multibase_key: &str, input: &[u8], sig: &[u8]) -> Result<()> {
    let multibase = multibase_key
        .strip_prefix('z')
        .ok_or_else(|| anyhow!("unsupported multibase prefix"))?;
    let bytes = bs58::decode(multibase).into_vec()?;
    match (alg, bytes.as_slice()) {
        ("EdDSA", [0xed, 0x01, rest @ ..]) => VerifyingKey::from_bytes(rest.try_into()?)?
            .verify_strict(input, &ed25519_dalek::Signature::from_slice(sig)?)?,
        ("ES256", [0x80, 0x24, rest @ ..]) => {
            P256Key::from_sec1_bytes(rest)?.verify(input, &P256Signature::from_slice(sig)?)?
        }
        _ => bail!("unsupported key and algorithm pairing"),
    }
    Ok(())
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
        .ok_or_else(|| anyhow!("unauthorized or unknown key"))?;
    let (input, signature) = token
        .rsplit_once('.')
        .ok_or_else(|| anyhow!("invalid JWS"))?;
    let sig = B64.decode(signature)?;
    verify_sig_bytes(&hdr.alg, multibase, input.as_bytes(), &sig)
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

/// Verify an A2A 1.0 Agent Card signed with JWS JSON Serialization (`signatures[0]`).
pub fn verify_agent_card(card: &Value, hist: &History) -> Result<()> {
    ensure!(!hist.deactivated, "wallet DID deactivated");
    let sig_obj = card["signatures"]
        .as_array()
        .and_then(|arr| arr.first())
        .ok_or_else(|| anyhow!("agent card missing signature"))?;
    let protected_b64 = sig_obj["protected"]
        .as_str()
        .ok_or_else(|| anyhow!("missing protected header"))?;
    let sig_b64 = sig_obj["signature"]
        .as_str()
        .ok_or_else(|| anyhow!("missing signature"))?;
    let hdr: CardSignatureHeader = serde_json::from_slice(&B64.decode(protected_b64)?)?;
    ensure!(
        hdr.typ.as_deref().is_none_or(|t| t == "JOSE"),
        "unexpected card signature typ"
    );
    ensure!(
        hdr.kid.starts_with(&format!("{}#", hist.did)),
        "card signature key outside wallet DID"
    );
    let multibase = hist
        .auth_keys
        .get(&hdr.kid)
        .ok_or_else(|| anyhow!("unknown card signing key"))?;
    let mut unsigned = card.clone();
    if let Some(obj) = unsigned.as_object_mut() {
        obj.remove("signatures");
    }
    let payload_b64 = B64.encode(canonical_json_bytes(&unsigned)?);
    let signing_input = format!("{protected_b64}.{payload_b64}");
    let sig = B64.decode(sig_b64)?;
    verify_sig_bytes(&hdr.alg, multibase, signing_input.as_bytes(), &sig)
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

/// Fetch `did.jsonl` using `didwebvh-rs`'s public-only DNS resolver.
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

#[derive(Serialize, Deserialize, Clone)]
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
        Self::create_with_service(address, p256, None, None).await
    }

    pub async fn create_with_service(
        address: &str,
        p256: bool,
        service_url: Option<&str>,
        version_time: Option<DateTime<FixedOffset>>,
    ) -> Result<Self> {
        use didwebvh_rs::prelude::*;
        let (_, authentication) = generate_did_key(if p256 {
            KeyType::P256
        } else {
            KeyType::Ed25519
        })?;
        Self::create_with_authentication(address, service_url, version_time, authentication).await
    }

    pub async fn create_with_authentication(
        address: &str,
        service_url: Option<&str>,
        version_time: Option<DateTime<FixedOffset>>,
        authentication: didwebvh_rs::prelude::Secret,
    ) -> Result<Self> {
        use didwebvh_rs::prelude::*;
        let (_, update) = generate_did_key(KeyType::Ed25519)?;
        let (_, next_update) = generate_did_key(KeyType::Ed25519)?;
        let next_pub = next_update.get_public_keymultibase()?;
        let next_hash = Secret::base58_hash_string(&next_pub)?;
        let mut doc = serde_json::json!({
            "@context":["https://www.w3.org/ns/did/v1","https://w3id.org/security/multikey/v1"],
            "id":"{DID}",
            "verificationMethod":[{
                "id":"{DID}#authentication",
                "controller":"{DID}",
                "type":"Multikey",
                "publicKeyMultibase":authentication.get_public_keymultibase()?
            }],
            "authentication":["{DID}#authentication"],
            "assertionMethod":["{DID}#authentication"]
        });
        if let Some(svc_url) = service_url {
            doc["service"] = serde_json::json!([{
                "id": "{DID}#a2a",
                "type": "A2AAgent",
                "serviceEndpoint": svc_url
            }]);
        }
        let mut builder = CreateDIDConfig::<Secret, Secret>::builder_generic()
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
            .did_document(doc);
        if let Some(vt) = version_time {
            builder = builder.version_time(vt);
        }
        let config = builder.build()?;
        let created = create_did(config).await?;
        let did = created.did().to_string();
        let history = format!("{}\n", serde_json::to_string(created.log_entry())?);
        let validated = validate_history(&did, &history)?;
        ensure!(validated.pre_rotation, "pre-rotation failed to activate");
        ensure!(validated.portable, "portability failed to activate");
        Ok(Self {
            history,
            did,
            update,
            next_update: Some(next_update),
            authentication,
        })
    }

    pub fn scid(&self) -> Result<String> {
        Ok(validate_history(&self.did, &self.history)?.scid)
    }

    pub fn kid(&self) -> String {
        format!("{}#authentication", self.did)
    }

    pub fn alg(&self) -> Result<&'static str> {
        use didwebvh_rs::prelude::{KeyType, Signer};
        match self.authentication.key_type() {
            KeyType::Ed25519 => Ok("EdDSA"),
            KeyType::P256 => Ok("ES256"),
            _ => bail!("unsupported key"),
        }
    }

    pub async fn sign_request(&self, wallet: String, bytes: &[u8], typ: &str) -> Result<String> {
        let iat = now();
        let claims = RequestProofClaims {
            iss: self.did.clone(),
            aud: wallet,
            purpose: REQUEST_INTEGRITY_PURPOSE.into(),
            content_sha256: sha256_hex(bytes),
            jti: nonce(),
            iat,
            exp: iat + 120,
        };
        self.sign(typ, &serde_json::to_value(claims)?).await
    }

    pub async fn sign(&self, typ: &str, payload: &Value) -> Result<String> {
        use didwebvh_rs::prelude::Signer;
        let h = Header {
            typ: typ.into(),
            alg: self.alg()?.into(),
            kid: self.kid(),
        };
        let input = format!(
            "{}.{}",
            B64.encode(serde_json::to_vec(&h)?),
            B64.encode(serde_json::to_vec(payload)?)
        );
        let sig = self.authentication.sign(input.as_bytes()).await?;
        Ok(format!("{input}.{}", B64.encode(sig)))
    }

    pub async fn sign_agent_card(&self, mut card: Value) -> Result<Value> {
        use didwebvh_rs::prelude::Signer;
        if let Some(obj) = card.as_object_mut() {
            obj.remove("signatures");
        }
        let hdr = CardSignatureHeader {
            alg: self.alg()?.into(),
            typ: Some("JOSE".into()),
            kid: self.kid(),
        };
        let protected_b64 = B64.encode(serde_json::to_vec(&hdr)?);
        let payload_b64 = B64.encode(canonical_json_bytes(&card)?);
        let signing_input = format!("{protected_b64}.{payload_b64}");
        let sig = self.authentication.sign(signing_input.as_bytes()).await?;
        card["signatures"] = serde_json::json!([{
            "protected": protected_b64,
            "signature": B64.encode(sig)
        }]);
        Ok(card)
    }

    /// Case 5A (Service Host Move, same DID) or Case 5B (Portable Domain Rename).
    /// Note: `didwebvh-rs::update_did` ignores `config.document` when `migrate_to` is set,
    /// so when migrating domains AND updating service/auth keys, we execute `migrate_to` first
    /// (with pre-rotation key reveal) and then apply document/auth-key updates in the next entry.
    pub async fn update_endpoint_or_domain(
        &mut self,
        new_address: Option<&str>,
        new_service_url: Option<&str>,
        rotate_auth_key: bool,
        version_time: Option<DateTime<FixedOffset>>,
    ) -> Result<()> {
        if let Some(addr) = new_address {
            self.apply_did_update(Some(addr), None, false, version_time)
                .await?;
            if new_service_url.is_some() || rotate_auth_key {
                let next_vt = version_time.map(|vt| vt + chrono::Duration::seconds(1));
                self.apply_did_update(None, new_service_url, rotate_auth_key, next_vt)
                    .await?;
            }
            return Ok(());
        }
        self.apply_did_update(None, new_service_url, rotate_auth_key, version_time)
            .await
    }

    async fn apply_did_update(
        &mut self,
        new_address: Option<&str>,
        new_service_url: Option<&str>,
        rotate_auth_key: bool,
        version_time: Option<DateTime<FixedOffset>>,
    ) -> Result<()> {
        use didwebvh_rs::prelude::*;
        let entries = self
            .history
            .lines()
            .filter(|l| !l.trim().is_empty())
            .map(serde_json::from_str::<LogEntry>)
            .collect::<std::result::Result<Vec<_>, _>>()?;
        let mut state = DIDWebVHState::from_log_entries(entries);
        state.validate()?.assert_complete()?;

        if version_time.is_none()
            && let Some(last_line) = self.history.lines().rfind(|l| !l.trim().is_empty())
            && let Ok(v) = serde_json::from_str::<Value>(last_line)
            && let Some(vt) = v["versionTime"].as_str()
            && let Ok(prev_dt) = chrono::DateTime::parse_from_rfc3339(vt)
        {
            while chrono::Utc::now().timestamp() <= prev_dt.timestamp() {
                tokio::time::sleep(std::time::Duration::from_millis(150)).await;
            }
        }

        let last = state
            .log_entries()
            .last()
            .ok_or_else(|| anyhow!("empty DID history"))?;
        let mut doc = last.get_state().clone();

        let new_auth = if rotate_auth_key {
            let kt = self.authentication.key_type();
            let (_, fresh) = generate_did_key(kt)?;
            if let Some(methods) = doc["verificationMethod"].as_array_mut()
                && let Some(first) = methods.first_mut()
            {
                first["publicKeyMultibase"] = Value::String(fresh.get_public_keymultibase()?);
            }
            Some(fresh)
        } else {
            None
        };

        if let Some(svc_url) = new_service_url {
            doc["service"] = serde_json::json!([{
                "id": format!("{}#a2a", self.did),
                "type": "A2AAgent",
                "serviceEndpoint": svc_url
            }]);
        }

        // Reveal pre-rotated key if active, and commit a fresh next_update hash.
        let signing_key = self
            .next_update
            .clone()
            .unwrap_or_else(|| self.update.clone());
        let signing_pub = signing_key.get_public_keymultibase()?;
        let (_, future_update) = generate_did_key(KeyType::Ed25519)?;
        let future_hash = Secret::base58_hash_string(&future_update.get_public_keymultibase()?)?;

        let mut builder = UpdateDIDConfig::<Secret, Secret>::builder_generic()
            .state(state)
            .signing_key(signing_key.clone())
            .update_keys(vec![Multibase::new(&signing_pub)])
            .next_key_hashes(vec![Multibase::new(&future_hash)]);
        if let Some(addr) = new_address {
            builder = builder.migrate_to(addr);
        } else {
            builder = builder.document(doc);
        }
        if let Some(vt) = version_time {
            builder = builder.version_time(vt);
        }
        let result = update_did(builder.build()?).await?;
        let entry_line = serde_json::to_string(result.log_entry())?;
        let new_did = result.did().to_string();
        let new_history = format!("{}\n{entry_line}\n", self.history.trim_end_matches('\n'));
        validate_history(&new_did, &new_history)?;

        self.did = new_did;
        self.history = new_history;
        self.update = signing_key;
        self.next_update = Some(future_update);
        if let Some(fresh_auth) = new_auth {
            self.authentication = fresh_auth;
        }
        Ok(())
    }
}

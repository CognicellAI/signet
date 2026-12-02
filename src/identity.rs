use anyhow::{Result, anyhow, bail, ensure};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use didwebvh_rs::{DIDWebVHState, log_entry::LogEntry};
use ed25519_dalek::VerifyingKey;
use p256::ecdsa::{Signature as P256Signature, VerifyingKey as P256Key, signature::Verifier};
use rand::{RngCore, rngs::OsRng};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::Value;
use std::time::{SystemTime, UNIX_EPOCH};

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

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Header {
    pub alg: String,
    pub typ: String,
    pub kid: String,
}

#[derive(Debug, Deserialize, Serialize)]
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

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Enrollment {
    pub iss: String,
    pub aud: String,
    pub nonce: String,
    pub purpose: String,
    pub iat: i64,
    pub exp: i64,
}

pub struct History {
    pub did: String,
    pub document: Value,
    pub versions: Vec<String>,
    pub deactivated: bool,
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
        let value: Value = serde_json::from_str(line)?;
        versions.push(
            value["versionId"]
                .as_str()
                .ok_or_else(|| anyhow!("missing version"))?
                .to_owned(),
        );
        entries.push(entry);
    }
    ensure!(!entries.is_empty(), "empty history");
    let mut state = DIDWebVHState::from_log_entries(entries);
    state.validate()?.assert_complete()?;
    let document = state.log_entries().last().unwrap().get_did_document()?;
    ensure!(
        document["id"].as_str() == Some(did) && did.split(':').nth(2) == Some(state.scid()),
        "identity mismatch"
    );
    Ok(History {
        did: did.to_owned(),
        document,
        versions,
        deactivated: state.deactivated(),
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

pub fn verify(token: &str, hdr: &Header, typ: &str, hist: &History) -> Result<()> {
    ensure!(
        !hist.deactivated && hdr.typ == typ,
        "invalid signing purpose or inactive DID"
    );
    let kid = &hdr.kid;
    ensure!(
        kid.starts_with(&format!("{}#", hist.did)),
        "key outside enrolled DID"
    );
    let doc = &hist.document;
    ensure!(
        doc["authentication"]
            .as_array()
            .is_some_and(|keys| keys.iter().any(|v| v.as_str() == Some(kid))),
        "unauthorized key"
    );
    let method = doc["verificationMethod"]
        .as_array()
        .and_then(|methods| methods.iter().find(|m| m["id"].as_str() == Some(kid)))
        .ok_or_else(|| anyhow!("unknown key"))?;
    ensure!(
        method["controller"] == hist.did && method["type"] == "Multikey",
        "unexpected key controller"
    );
    let multibase = method["publicKeyMultibase"]
        .as_str()
        .and_then(|s| s.strip_prefix('z'))
        .ok_or_else(|| anyhow!("invalid multikey"))?;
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

/// Resolver uses the method library's public-only DNS resolver for the actual connection.
pub async fn fetch_history(did: &str) -> Result<String> {
    use didwebvh_rs::{prelude::HostPolicy, url::WebVHURL};
    let url = WebVHURL::parse_did_url(did)?.get_fetch_url("did.jsonl", HostPolicy::PublicOnly)?;
    let client = reqwest::Client::builder()
        .no_proxy()
        .https_only(true)
        .dns_resolver(didwebvh_rs::host_policy::guarded_dns_resolver())
        .redirect(reqwest::redirect::Policy::none())
        .timeout(std::time::Duration::from_secs(5))
        .build()?;
    let mut response = client.get(url).send().await?.error_for_status()?;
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

#[derive(Serialize, Deserialize)]
pub struct LocalIdentity {
    pub history: String,
    pub did: String,
    pub update: didwebvh_rs::prelude::Secret,
    pub authentication: didwebvh_rs::prelude::Secret,
}
impl LocalIdentity {
    pub async fn create(address: &str, p256: bool) -> Result<Self> {
        use didwebvh_rs::prelude::*;
        let (_, update) = generate_did_key(KeyType::Ed25519)?;
        let (_, authentication) = generate_did_key(if p256 {
            KeyType::P256
        } else {
            KeyType::Ed25519
        })?;
        let config=CreateDIDConfig::<Secret,Secret>::builder_generic().address(address)
            .authorization_key(update.clone()).parameters(Parameters{
                update_keys:Some(std::sync::Arc::new(vec![Multibase::new(&update.get_public_keymultibase()?)])),
                portable:Some(true),..Default::default()
            }).did_document(serde_json::json!({
                "@context":["https://www.w3.org/ns/did/v1","https://w3id.org/security/multikey/v1"],
                "id":"{DID}", "verificationMethod":[{"id":"{DID}#authentication","controller":"{DID}",
                "type":"Multikey","publicKeyMultibase":authentication.get_public_keymultibase()?}],
                "authentication":["{DID}#authentication"]})).build()?;
        let created = create_did(config).await?;
        let did = created.did().to_string();
        let history = format!("{}\n", serde_json::to_string(created.log_entry())?);
        validate_history(&did, &history)?;
        Ok(Self {
            history,
            did,
            update,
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

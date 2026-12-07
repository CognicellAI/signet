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
/// Synthetic `Header::typ` recorded for the RFC 9421 transport proof profile.
pub const RFC9421_PROFILE: &str = "rfc9421";
/// Signature algorithms accepted in the strict RFC 9421 `/a2a` profile.
pub const RFC9421_SUPPORTED_ALGS: [&str; 2] = ["ed25519", "ecdsa-p256-sha256"];
/// Component identifiers accepted in the strict RFC 9421 `/a2a` profile
/// (proxy-safe: never `@authority` or `@target-uri`).
pub const RFC9421_REQUIRED_COMPONENTS: [&str; 2] = ["content-digest", "a2a-target-did"];

pub fn sha256_hex(input: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    hex::encode(Sha256::digest(input))
}

pub fn sha256_bytes(input: &[u8]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    Sha256::digest(input).into()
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

// ---------- RFC 9421 HTTP Message Signatures + RFC 9530 Content-Digest ----------
//
// Strict `/a2a` profile: exactly one signature label, covered components limited
// to `content-digest`, `a2a-target-did` and optional `@method` (never proxy-rewritten
// derived components), `tag` fixed to the request-integrity purpose, and the raw
// body bound through the signed `Content-Digest` byte sequence.

const B64STD: base64::engine::GeneralPurpose = base64::engine::general_purpose::STANDARD;
const RFC9421_LABEL: &str = "sig1";
const RFC9421_ALLOWED_COMPONENTS: [&str; 3] = ["content-digest", "a2a-target-did", "@method"];

/// Structured-field parse failure carrying the deterministic audit reason code.
#[derive(Debug)]
pub struct HttpSignatureError {
    pub reason: &'static str,
    pub message: String,
}

impl std::fmt::Display for HttpSignatureError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} ({})", self.message, self.reason)
    }
}

impl std::error::Error for HttpSignatureError {}

fn sig_err<T>(reason: &'static str, message: impl Into<String>) -> Result<T, HttpSignatureError> {
    Err(HttpSignatureError {
        reason,
        message: message.into(),
    })
}

/// The four RFC 9421 header values for one `POST /a2a` transmission, exactly as transmitted.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct HttpMessageProof {
    #[serde(rename = "content-digest")]
    pub content_digest: String,
    #[serde(rename = "a2a-target-did")]
    pub a2a_target_did: String,
    #[serde(rename = "signature-input")]
    pub signature_input: String,
    #[serde(rename = "signature")]
    pub signature: String,
}

#[derive(Debug, Clone)]
pub struct ParsedMessageSignature {
    pub alg: String,
    pub kid: String,
    pub created: i64,
    pub expires: i64,
    pub nonce: String,
    pub tag: String,
    pub covered: Vec<String>,
    pub signature: Vec<u8>,
    /// Verbatim signature-parameters substring; the signature base must reproduce
    /// these exact bytes per RFC 9421 §2.5.
    pub params_raw: String,
}

fn split_top_level<'a>(
    value: &'a str,
    sep: char,
) -> std::result::Result<Vec<&'a str>, HttpSignatureError> {
    let mut members = Vec::new();
    let mut start = 0usize;
    let mut in_quotes = false;
    let mut escaped = false;
    for (i, ch) in value.char_indices() {
        if in_quotes {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_quotes = false;
            }
            continue;
        }
        match ch {
            '"' => in_quotes = true,
            c if c == sep => {
                members.push(&value[start..i]);
                start = i + c.len_utf8();
            }
            _ => {}
        }
    }
    members.push(&value[start..]);
    Ok(members)
}

fn is_token_char(b: u8) -> bool {
    matches!(
        b,
        b'!' | b'#'
            | b'$'
            | b'%'
            | b'&'
            | b'\''
            | b'*'
            | b'+'
            | b'-'
            | b'.'
            | b'^'
            | b'_'
            | b'`'
            | b'|'
            | b'~'
    ) || b.is_ascii_alphanumeric()
}

/// Parse an RFC 8941 quoted string starting at `input[0] == '"'`.
fn parse_quoted(input: &str) -> std::result::Result<(String, &str), HttpSignatureError> {
    let rest = input
        .strip_prefix('"')
        .ok_or_else(|| HttpSignatureError {
            reason: "malformed_signature_input",
            message: "expected quoted string".into(),
        })?;
    let mut out = String::new();
    let mut escaped = false;
    for (i, ch) in rest.char_indices() {
        if escaped {
            if !matches!(ch, '"' | '\\') {
                return sig_err(
                    "malformed_signature_input",
                    "invalid escape in quoted string",
                );
            }
            out.push(ch);
            escaped = false;
        } else {
            match ch {
                '\\' => escaped = true,
                '"' => return Ok((out, &rest[i + 1..])),
                c if (c as u32) >= 0x20 && c != '\x7F' => out.push(c),
                _ => {
                    return sig_err(
                        "malformed_signature_input",
                        "control character in quoted string",
                    )
                }
            }
        }
    }
    sig_err("malformed_signature_input", "unterminated quoted string")
}

#[derive(Debug, Clone)]
enum SfValue {
    Str(String),
    Integer(i64),
}

fn parse_params(
    raw: &str,
) -> std::result::Result<Vec<(String, SfValue)>, HttpSignatureError> {
    let mut out = Vec::new();
    for member in split_top_level(raw, ';')? {
        let member = member.trim();
        if member.is_empty() {
            return sig_err("malformed_signature_input", "empty signature parameter");
        }
        let (key, rest) = match member.split_once('=') {
            Some((k, r)) => (k.trim().to_ascii_lowercase(), Some(r.trim())),
            None => (member.to_ascii_lowercase(), None),
        };
        ensure_token_key(&key)?;
        let value = match rest {
            None => SfValue::Str(String::new()),
            Some(v) => {
                if let Some(s) = v.strip_prefix('"') {
                    let _ = s;
                    let (decoded, remainder) = parse_quoted(v)?;
                    if !remainder.trim().is_empty() {
                        return sig_err(
                            "malformed_signature_input",
                            "trailing characters after string parameter",
                        );
                    }
                    SfValue::Str(decoded)
                } else if v == "?true" || v == "?false" {
                    SfValue::Str(v.to_owned())
                } else if v.starts_with('-')
                    || v.starts_with(|c: char| c.is_ascii_digit())
                {
                    let parsed: i64 = v
                        .parse()
                        .map_err(|_| HttpSignatureError {
                            reason: "malformed_signature_input",
                            message: "invalid integer parameter".into(),
                        })?;
                    SfValue::Integer(parsed)
                } else {
                    if !v.bytes().all(is_token_char) {
                        return sig_err(
                            "malformed_signature_input",
                            "invalid parameter value",
                        );
                    }
                    SfValue::Str(v.to_owned())
                }
            }
        };
        out.push((key, value));
    }
    Ok(out)
}

fn ensure_token_key(key: &str) -> std::result::Result<(), HttpSignatureError> {
    if key.is_empty() || !key.bytes().all(is_token_char) {
        return sig_err("malformed_signature_input", "invalid parameter key");
    }
    Ok(())
}

fn parse_covered_list(
    input: &str,
) -> std::result::Result<(Vec<String>, &str), HttpSignatureError> {
    let mut rest = input.strip_prefix('(').ok_or_else(|| HttpSignatureError {
        reason: "malformed_signature_input",
        message: "expected covered component list".into(),
    })?;
    let mut covered = Vec::new();
    loop {
        rest = rest.trim_start();
        if rest.starts_with(')') && covered.is_empty() {
            return sig_err(
                "unsupported_covered_components",
                "covered component list is empty",
            );
        }
        let (id, remainder) = parse_quoted(rest)?;
        covered.push(id);
        rest = remainder.trim_start();
        if rest.starts_with(';') {
            return sig_err(
                "unsupported_covered_components",
                "covered component parameters are not accepted",
            );
        }
        if let Some(r) = rest.strip_prefix(')') {
            return Ok((covered, r));
        }
    }
}

/// Strict parser for the `Signature-Input` / `Signature` header pair.
pub fn parse_http_message_signature(
    signature_input: &str,
    signature_header: &str,
) -> std::result::Result<ParsedMessageSignature, HttpSignatureError> {
    for (name, value) in [("signature-input", signature_input), ("signature", signature_header)] {
        if value.len() > 4096 {
            return sig_err("malformed_signature_input", format!("{name} header too large"));
        }
        if !value.is_ascii() {
            return sig_err("malformed_signature_input", format!("{name} header not ASCII"));
        }
    }
    let si_members = split_top_level(signature_input.trim(), ',')?;
    if si_members.len() != 1 {
        return sig_err(
            "malformed_signature_input",
            "exactly one signature label is required",
        );
    }
    let member = si_members[0].trim();
    let (si_label, si_rest) = member.split_once('=').ok_or_else(|| HttpSignatureError {
        reason: "malformed_signature_input",
        message: "expected label=value".into(),
    })?;
    let si_label = si_label.trim();
    if si_label.is_empty() || !si_label.bytes().all(is_token_char) {
        return sig_err("malformed_signature_input", "invalid signature label");
    }
    let (covered_raw, after_list) = parse_covered_list(si_rest.trim())?;
    // Per RFC 9421 §2.5 the `@signature-params` value is the entire post-label
    // string (covered list + parameters), verbatim from the Signature-Input header.
    let params_raw = si_rest.trim();
    let mut covered = Vec::with_capacity(covered_raw.len());
    let mut seen: Vec<String> = Vec::new();
    for id in covered_raw {
        let lower = id.to_ascii_lowercase();
        if !RFC9421_ALLOWED_COMPONENTS.contains(&lower.as_str()) {
            return sig_err(
                "unsupported_covered_components",
                format!("covered component {id:?} is not accepted"),
            );
        }
        if seen.contains(&lower) {
            return sig_err(
                "unsupported_covered_components",
                "duplicate covered component",
            );
        }
        seen.push(lower.clone());
        covered.push(lower);
    }
    for required in RFC9421_REQUIRED_COMPONENTS {
        if !seen.iter().any(|s| s == required) {
            return sig_err(
                "unsupported_covered_components",
                format!("missing required covered component {required:?}"),
            );
        }
    }
    if params_raw.trim().is_empty() {
        return sig_err("malformed_signature_input", "missing signature parameters");
    }
    // Parse the parameters that follow the covered list (structural leading `;`).
    let params_for_parse = after_list
        .strip_prefix(';')
        .ok_or_else(|| HttpSignatureError {
            reason: "malformed_signature_input",
            message: "missing signature parameters".into(),
        })?;
    let params = parse_params(params_for_parse)?;
    let lookup = |key: &str| {
        params
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.clone())
    };
    let SfValue::Integer(created) =
        lookup("created").ok_or_else(|| HttpSignatureError {
            reason: "malformed_signature_input",
            message: "missing created parameter".into(),
        })?
    else {
        return sig_err("malformed_signature_input", "created must be an integer");
    };
    let SfValue::Integer(expires) =
        lookup("expires").ok_or_else(|| HttpSignatureError {
            reason: "malformed_signature_input",
            message: "missing expires parameter".into(),
        })?
    else {
        return sig_err("malformed_signature_input", "expires must be an integer");
    };
    let SfValue::Str(alg) = lookup("alg").ok_or_else(|| HttpSignatureError {
        reason: "malformed_signature_input",
        message: "missing alg parameter".into(),
    })?
    else {
        return sig_err("malformed_signature_input", "alg must be a string");
    };
    if !RFC9421_SUPPORTED_ALGS.contains(&alg.as_str()) {
        return sig_err("unsupported_signature_alg", format!("unsupported alg {alg:?}"));
    }
    let SfValue::Str(kid) = lookup("keyid").ok_or_else(|| HttpSignatureError {
        reason: "malformed_signature_input",
        message: "missing keyid parameter".into(),
    })?
    else {
        return sig_err("malformed_signature_input", "keyid must be a string");
    };
    if !kid.starts_with("did:webvh:") || !kid.contains('#') {
        return sig_err("malformed_signature_input", "keyid must be a did:webvh key reference");
    }
    let SfValue::Str(nonce) = lookup("nonce").ok_or_else(|| HttpSignatureError {
        reason: "malformed_signature_input",
        message: "missing nonce parameter".into(),
    })?
    else {
        return sig_err("malformed_signature_input", "nonce must be a string");
    };
    if !valid_token_id(&nonce) {
        return sig_err("invalid_nonce", "nonce must be 16..=128 URL-safe characters");
    }
    let SfValue::Str(tag) = lookup("tag").ok_or_else(|| HttpSignatureError {
        reason: "malformed_signature_input",
        message: "missing tag parameter".into(),
    })?
    else {
        return sig_err("malformed_signature_input", "tag must be a string");
    };
    if tag != REQUEST_INTEGRITY_PURPOSE {
        return sig_err(
            "purpose_rejected",
            format!("tag must be {REQUEST_INTEGRITY_PURPOSE:?}"),
        );
    }
    // Signature header: same single label, byte-sequence value.
    let sig_members = split_top_level(signature_header.trim(), ',')?;
    if sig_members.len() != 1 {
        return sig_err("malformed_signature", "exactly one signature label is required");
    }
    let sig_member = sig_members[0].trim();
    let (sig_label, sig_rest) = sig_member.split_once('=').ok_or_else(|| HttpSignatureError {
        reason: "malformed_signature",
        message: "expected label=value".into(),
    })?;
    if sig_label.trim() != si_label {
        return sig_err("malformed_signature", "signature label mismatch");
    }
    let encoded = sig_rest
        .trim()
        .strip_prefix(':')
        .and_then(|r| r.strip_suffix(':'))
        .ok_or_else(|| HttpSignatureError {
            reason: "malformed_signature",
            message: "signature must be an RFC 8941 byte sequence".into(),
        })?;
    let signature = B64STD
        .decode(encoded)
        .map_err(|_| HttpSignatureError {
            reason: "malformed_signature",
            message: "signature is not valid base64".into(),
        })?;
    if signature.len() != 64 {
        return sig_err("malformed_signature", "signature must be 64 bytes");
    }
    Ok(ParsedMessageSignature {
        alg,
        kid,
        created,
        expires,
        nonce,
        tag,
        covered,
        signature,
        params_raw: params_raw.to_owned(),
    })
}

/// Strict RFC 9530 parser: exactly one `sha-256` member as an RFC 8941 byte sequence.
pub fn parse_content_digest_value(
    value: &str,
) -> std::result::Result<[u8; 32], HttpSignatureError> {
    if value.len() > 512 || !value.is_ascii() {
        return sig_err("malformed_content_digest", "Content-Digest header invalid");
    }
    let members = split_top_level(value.trim(), ',')?;
    if members.len() != 1 {
        return sig_err(
            "malformed_content_digest",
            "exactly one sha-256 digest is required",
        );
    }
    let member = members[0].trim();
    let (algo, rest) = member.split_once('=').ok_or_else(|| HttpSignatureError {
        reason: "malformed_content_digest",
        message: "malformed digest member".into(),
    })?;
    if !algo.trim().eq_ignore_ascii_case("sha-256") {
        return sig_err("malformed_content_digest", "only sha-256 is accepted");
    }
    let encoded = rest.trim().strip_prefix(':').and_then(|r| r.strip_suffix(':'));
    let Some(encoded) = encoded else {
        return sig_err(
            "malformed_content_digest",
            "digest must be an RFC 8941 byte sequence",
        );
    };
    let bytes = B64STD.decode(encoded).map_err(|_| HttpSignatureError {
        reason: "malformed_content_digest",
        message: "digest is not valid base64".into(),
    })?;
    bytes.try_into().map_err(|_| {
        HttpSignatureError {
            reason: "malformed_content_digest",
            message: "sha-256 digest must be 32 bytes".into(),
        }
    })
}

/// RFC 9421 §2.5 signature base over the strict component set.
pub fn message_signature_base(
    covered: &[String],
    params_raw: &str,
    content_digest: &str,
    a2a_target_did: &str,
    method: &str,
) -> Result<String> {
    let mut base = String::new();
    for id in covered {
        let value = match id.as_str() {
            "content-digest" => content_digest,
            "a2a-target-did" => a2a_target_did,
            "@method" => method,
            other => bail!("unsupported covered component {other:?}"),
        };
        base.push('"');
        base.push_str(id);
        base.push_str("\": ");
        base.push_str(value);
        base.push('\n');
    }
    base.push_str("\"@signature-params\": ");
    base.push_str(params_raw);
    Ok(base)
}

/// Verify an RFC 9421 message signature against the enrolled agent keys.
pub fn verify_http_message_signature(
    parsed: &ParsedMessageSignature,
    content_digest_value: &str,
    a2a_target_did: &str,
    method: &str,
    did: &str,
    deactivated: bool,
    auth_keys: &BTreeMap<String, String>,
) -> Result<()> {
    ensure!(!deactivated, "inactive DID");
    ensure!(
        parsed.kid.starts_with(&format!("{did}#")),
        "key outside enrolled DID"
    );
    let multibase = auth_keys
        .get(&parsed.kid)
        .ok_or_else(|| anyhow!("unauthorized or unknown key"))?;
    let base = message_signature_base(
        &parsed.covered,
        &parsed.params_raw,
        content_digest_value,
        a2a_target_did,
        method,
    )?;
    let jws_alg = match parsed.alg.as_str() {
        "ed25519" => "EdDSA",
        "ecdsa-p256-sha256" => "ES256",
        other => bail!("unsupported signature algorithm {other}"),
    };
    verify_sig_bytes(jws_alg, multibase, base.as_bytes(), &parsed.signature)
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

    /// Sign the strict RFC 9421 + RFC 9530 `/a2a` profile over the exact POST body bytes.
    /// The wallet DID is bound through the signed `a2a-target-did` component, and the
    /// body through the signed `Content-Digest` byte sequence.
    pub async fn sign_http_message(&self, wallet: &str, raw_body: &[u8]) -> Result<HttpMessageProof> {
        use didwebvh_rs::prelude::Signer;
        let alg = match self.alg()? {
            "EdDSA" => "ed25519",
            "ES256" => "ecdsa-p256-sha256",
            other => bail!("unsupported key algorithm {other}"),
        };
        let created = now();
        let params_raw = format!(
            "(\"content-digest\" \"a2a-target-did\");alg=\"{alg}\";created={created};expires={};keyid=\"{}\";nonce=\"{}\";tag=\"{REQUEST_INTEGRITY_PURPOSE}\"",
            created + 120,
            self.kid(),
            nonce()
        );
        let content_digest = format!("sha-256=:{}:", B64STD.encode(sha256_bytes(raw_body)));
        let base = message_signature_base(
            &["content-digest".to_owned(), "a2a-target-did".to_owned()],
            &params_raw,
            &content_digest,
            wallet,
            "POST",
        )?;
        let signature = self.authentication.sign(base.as_bytes()).await?;
        Ok(HttpMessageProof {
            content_digest,
            a2a_target_did: wallet.to_owned(),
            signature_input: format!("{RFC9421_LABEL}={params_raw}"),
            signature: format!("{RFC9421_LABEL}=:{}:", B64STD.encode(signature)),
        })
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

#[cfg(test)]
mod rfc9421_tests {
    use super::*;

    fn valid_params(kid: &str) -> String {
        let t = now();
        format!(
            "(\"content-digest\" \"a2a-target-did\");alg=\"ed25519\";created={t};expires={};keyid=\"{kid}\";nonce=\"{}\";tag=\"request-integrity\"",
            t + 60,
            nonce()
        )
    }

    fn parse_pair(input: &str, signature: &str) -> std::result::Result<ParsedMessageSignature, HttpSignatureError> {
        parse_http_message_signature(input, signature)
    }

    #[test]
    fn signature_base_matches_rfc9421_layout() {
        let base = message_signature_base(
            &["content-digest".into(), "a2a-target-did".into()],
            "(\"content-digest\" \"a2a-target-did\");created=1",
            "sha-256=:abc:",
            "did:webvh:Qm:wallet.example",
            "POST",
        )
        .unwrap();
        assert_eq!(
            base,
            "\"content-digest\": sha-256=:abc:\n\
             \"a2a-target-did\": did:webvh:Qm:wallet.example\n\
             \"@signature-params\": (\"content-digest\" \"a2a-target-did\");created=1"
        );
        // Optional @method component is supported in the base.
        let with_method = message_signature_base(
            &["@method".into(), "content-digest".into()],
            "(\"@method\" \"content-digest\");created=1",
            "sha-256=:abc:",
            "w",
            "POST",
        )
        .unwrap();
        assert!(with_method.starts_with("\"@method\": POST\n"));
    }

    #[tokio::test]
    async fn roundtrip_sign_and_parse_ed25519_and_p256() {
        for p256 in [false, true] {
            let id = LocalIdentity::create("https://roundtrip.example", p256)
                .await
                .unwrap();
            let body = b"roundtrip body";
            let proof = id.sign_http_message("did:webvh:Qm:wallet.example", body).await.unwrap();
            let parsed = parse_http_message_signature(&proof.signature_input, &proof.signature).unwrap();
            assert_eq!(parsed.alg, if p256 { "ecdsa-p256-sha256" } else { "ed25519" });
            assert_eq!(parsed.kid, format!("{}#authentication", id.did));
            assert_eq!(parsed.tag, REQUEST_INTEGRITY_PURPOSE);
            let digest = parse_content_digest_value(&proof.content_digest).unwrap();
            assert_eq!(digest, sha256_bytes(body));
            let hist = validate_history(&id.did, &id.history).unwrap();
            verify_http_message_signature(
                &parsed,
                &proof.content_digest,
                &proof.a2a_target_did,
                "POST",
                &id.did,
                false,
                &hist.auth_keys,
            )
            .unwrap();
            // Tampered base fails verification.
            assert!(
                verify_http_message_signature(
                    &parsed,
                    "sha-256=:tampered:",
                    &proof.a2a_target_did,
                    "POST",
                    &id.did,
                    false,
                    &hist.auth_keys,
                )
                .is_err()
            );
        }
    }

    #[test]
    fn rejects_malformed_signature_headers() {
        let kid = "did:webvh:Qm:agent.example#authentication";
        let good = valid_params(kid);
        let good_sig = format!("sig1=:{}:", "A".repeat(86) + "==");

        // Two labels are rejected.
        let two_labels = format!("{good}, sig2={good}");
        assert_eq!(
            parse_pair(&two_labels, &good_sig).unwrap_err().reason,
            "malformed_signature_input"
        );

        // Label mismatch between the two headers.
        assert_eq!(
            parse_pair(&format!("sig1={good}"), &format!("other={good_sig}"))
                .unwrap_err()
                .reason,
            "malformed_signature"
        );

        // Missing required covered component.
        let t = now();
        let missing = format!(
            "(\"content-digest\");alg=\"ed25519\";created={t};expires={};keyid=\"{kid}\";nonce=\"{}\";tag=\"request-integrity\"",
            t + 60,
            nonce()
        );
        assert_eq!(
            parse_pair(&format!("sig1={missing}"), &good_sig)
                .unwrap_err()
                .reason,
            "unsupported_covered_components"
        );

        // Proxy-rewritten derived components are rejected.
        let rogue = good.replace(
            "(\"content-digest\" \"a2a-target-did\")",
            "(\"content-digest\" \"a2a-target-did\" \"@authority\")",
        );
        assert_eq!(
            parse_pair(&format!("sig1={rogue}"), &good_sig)
                .unwrap_err()
                .reason,
            "unsupported_covered_components"
        );

        // Per-component parameters are rejected.
        let with_params = good.replace("\"a2a-target-did\")", "\"a2a-target-did\";sf)");
        assert_eq!(
            parse_pair(&format!("sig1={with_params}"), &good_sig)
                .unwrap_err()
                .reason,
            "unsupported_covered_components"
        );

        // Wrong tag.
        assert_eq!(
            parse_pair(
                &format!("sig1={}", good.replace("tag=\"request-integrity\"", "tag=\"webbot-auth\"")),
                &good_sig
            )
            .unwrap_err()
            .reason,
            "purpose_rejected"
        );

        // Short nonce.
        assert_eq!(
            parse_pair(
                &format!("sig1={}", good.replace(&format!("nonce=\"{}\"", &good.split("nonce=\"").nth(1).unwrap().split('"').next().unwrap()), "nonce=\"short\"")),
                &good_sig
            )
            .unwrap_err()
            .reason,
            "invalid_nonce"
        );

        // Unsupported algorithm.
        assert_eq!(
            parse_pair(
                &format!("sig1={}", good.replace("alg=\"ed25519\"", "alg=\"rsa-v1_5-sha256\"")),
                &good_sig
            )
            .unwrap_err()
            .reason,
            "unsupported_signature_alg"
        );

        // Missing created.
        let t = now();
        let no_created = format!(
            "(\"content-digest\" \"a2a-target-did\");alg=\"ed25519\";expires={};keyid=\"{kid}\";nonce=\"{}\";tag=\"request-integrity\"",
            t + 60,
            nonce()
        );
        assert_eq!(
            parse_pair(&format!("sig1={no_created}"), &good_sig)
                .unwrap_err()
                .reason,
            "malformed_signature_input"
        );

        // Signature not a 64-byte sequence.
        assert_eq!(
            parse_pair(&format!("sig1={good}"), "sig1=:AAAA:")
                .unwrap_err()
                .reason,
            "malformed_signature"
        );
    }

    #[test]
    fn rejects_malformed_content_digest() {
        assert_eq!(
            parse_content_digest_value("sha-512=:AAAA:").unwrap_err().reason,
            "malformed_content_digest"
        );
        assert_eq!(
            parse_content_digest_value("sha-256=:not-base64!:").unwrap_err().reason,
            "malformed_content_digest"
        );
        assert_eq!(
            parse_content_digest_value("sha-256=:AAAA:").unwrap_err().reason,
            "malformed_content_digest"
        );
        assert_eq!(
            parse_content_digest_value("sha-256=:AAAA:,sha-256=:AAAA:")
                .unwrap_err()
                .reason,
            "malformed_content_digest"
        );
        // Accepted canonical form round-trips through the body digest.
        let value = format!("sha-256=:{}:", B64STD.encode(sha256_bytes(b"x")));
        assert_eq!(
            parse_content_digest_value(&value).unwrap(),
            sha256_bytes(b"x")
        );
    }
}

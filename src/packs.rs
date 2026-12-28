//! A pack groups immutable, independently authorized operations for distribution.
use crate::{
    discovery, identity,
    providers::{
        CapabilityAdapter,
        declarative::{DeclarativeAdapter, document::Document},
    },
    runtime::identity_filename,
};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::Read,
    path::Path,
};

/// Admission lint over the complete manifest, including nested literal values.
/// Reviewers still decide whether values are public provider constants.
pub(crate) fn portable_literals(document: &Value) -> bool {
    fn allowed(s: &str) -> bool {
        !s.chars().any(char::is_control)
            && ![
                "sk_live_",
                "sk_test_",
                "rk_live_",
                "rk_test_",
                "ghp_",
                "github_pat_",
                "xoxb-",
                "-----BEGIN PRIVATE KEY",
                "Bearer ",
            ]
            .iter()
            .any(|prefix| s.contains(prefix))
    }
    fn portable(v: &Value) -> bool {
        match v {
            Value::String(s) => allowed(s),
            Value::Array(a) => a.iter().all(portable),
            Value::Object(o) => o.iter().all(|(key, value)| {
                allowed(key)
                    && !matches!(
                        key.to_ascii_lowercase().as_str(),
                        "api_key"
                            | "apikey"
                            | "access_token"
                            | "password"
                            | "client_secret"
                            | "private_key"
                            | "authorization"
                            | "refresh_token"
                    )
                    && portable(value)
            }),
            _ => true,
        }
    }
    document.is_object() && portable(document)
}

pub const MAX_OPERATIONS: usize = 32;
pub const MAX_MANIFESTS: i64 = 128;
pub const MAX_BUNDLE_BYTES: usize = 1024 * 1024;

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Entry {
    pub op: String,
    pub manifest_sha256: String,
    pub file: String,
    pub discovery_safe: bool,
}
impl Entry {
    pub fn from_manifest(raw: &[u8]) -> Result<Self> {
        let adapter = DeclarativeAdapter::parse(raw)?;
        Ok(Self {
            op: adapter.operation().to_owned(),
            manifest_sha256: adapter.manifest_digest().unwrap().into(),
            file: format!("{}.json", adapter.operation()),
            discovery_safe: discovery::disclosable(&adapter),
        })
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Index {
    pub pack_id: String,
    pub version: u32,
    pub publisher_did: Option<String>,
    pub operations: Vec<Entry>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signatures: Option<Vec<Value>>,
}

fn identifier(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 256
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
        && s != "."
        && s != ".."
}

impl Index {
    pub fn check(&self) -> Result<()> {
        ensure!(
            identifier(&self.pack_id) && self.version > 0,
            "invalid pack identity"
        );
        ensure!(
            (1..=MAX_OPERATIONS).contains(&self.operations.len()),
            "invalid operation count"
        );
        let mut seen = BTreeSet::new();
        for entry in &self.operations {
            ensure!(
                identifier(&entry.op)
                    && entry.file == format!("{}.json", entry.op)
                    && entry.file != "pack.json"
                    && seen.insert(&entry.op)
                    && identity::valid_sha256_hex(&entry.manifest_sha256),
                "invalid or duplicate pack entry"
            );
        }
        Ok(())
    }
}

/// Inline install requests use only the named manifests in this bundle.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Bundle {
    pub index: Value,
    pub manifests: BTreeMap<String, Value>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct Receipt {
    pub pack_id: String,
    pub version: u32,
    pub publisher_did: Option<String>,
    pub pack_sha256: String,
}

/// Identifiers in these owner-visible errors have already passed pack/manifest validation.
#[derive(Debug)]
pub(crate) struct InstallConflict(pub String);
impl std::fmt::Display for InstallConflict {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}
impl std::error::Error for InstallConflict {}

pub struct VerifiedPack {
    pub(crate) receipt: Receipt,
    pub(crate) manifests: Vec<Vec<u8>>,
}

pub fn read_limited(path: &Path, limit: usize) -> Result<Vec<u8>> {
    ensure!(
        fs::symlink_metadata(path)?.is_file(),
        "expected regular file"
    );
    let mut bytes = Vec::new();
    fs::File::open(path)?
        .take(limit as u64 + 1)
        .read_to_end(&mut bytes)?;
    ensure!(bytes.len() <= limit, "file too large");
    Ok(bytes)
}

pub fn strict_json(bytes: &[u8]) -> Result<Value> {
    Ok(serde_json::from_slice::<Document>(bytes)?.0)
}

impl Bundle {
    pub fn from_dir(dir: &Path) -> Result<Self> {
        let raw = read_limited(&dir.join("pack.json"), MAX_BUNDLE_BYTES)?;
        let index = strict_json(&raw)?;
        let parsed: Index = serde_json::from_value(index.clone())?;
        parsed.check()?;
        let mut manifests = BTreeMap::new();
        let mut total = raw.len();
        for e in parsed.operations {
            let bytes = read_limited(&dir.join(&e.file), 128 * 1024)?;
            total += bytes.len();
            ensure!(total <= MAX_BUNDLE_BYTES, "pack too large");
            manifests.insert(e.file, strict_json(&bytes)?);
        }
        Ok(Bundle { index, manifests })
    }

    pub async fn verify(
        self,
        expected_publisher: Option<&str>,
        allow_unsigned: bool,
        history_dir: Option<&Path>,
    ) -> Result<VerifiedPack> {
        ensure!(
            serde_json::to_vec(&self)?.len() <= MAX_BUNDLE_BYTES,
            "pack too large"
        );
        let index: Index = serde_json::from_value(self.index.clone())?;
        index.check()?;
        match (&index.publisher_did, &index.signatures) {
            (Some(did), Some(signatures)) => {
                ensure!(
                    signatures.len() == 1 && Some(did.as_str()) == expected_publisher,
                    "publisher mismatch"
                );
                ensure!(
                    did.starts_with("did:webvh:") && did.len() <= 512,
                    "invalid publisher DID"
                );
                let history = if let Some(dir) = history_dir {
                    String::from_utf8(read_limited(
                        &dir.join(identity_filename(did)),
                        MAX_BUNDLE_BYTES,
                    )?)?
                } else {
                    identity::fetch_history(did).await?
                };
                identity::verify_agent_card(
                    &self.index,
                    &identity::validate_history(did, &history)?,
                )?;
            }
            (None, None) if allow_unsigned && expected_publisher.is_none() => {}
            _ => anyhow::bail!("expected a signed pack from the selected publisher"),
        }
        let mut unsigned = self.index;
        unsigned
            .as_object_mut()
            .context("invalid pack index")?
            .remove("signatures");
        let pack_sha256 = identity::sha256_hex(&serde_json_canonicalizer::to_vec(&unsigned)?);
        let mut files = self.manifests;
        ensure!(
            files.len() == index.operations.len(),
            "manifest count mismatch"
        );
        let mut manifests = Vec::new();
        for e in index.operations {
            let raw = identity::canonical_json_bytes(
                &files.remove(&e.file).context("missing manifest")?,
            )?;
            let actual = Entry::from_manifest(&raw)?;
            ensure!(actual.discovery_safe, "pack disclosure review failed");
            ensure!(
                e.op == actual.op
                    && e.manifest_sha256 == actual.manifest_sha256
                    && e.discovery_safe == actual.discovery_safe,
                "manifest mismatch"
            );
            manifests.push(raw);
        }
        Ok(VerifiedPack {
            receipt: Receipt {
                pack_id: index.pack_id,
                version: index.version,
                publisher_did: index.publisher_did,
                pack_sha256,
            },
            manifests,
        })
    }
}

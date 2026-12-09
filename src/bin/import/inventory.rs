use super::*;
use clap::{Args, ValueEnum};
use serde::{Deserialize, Serialize};
use signet_core::{
    identity::{canonical_json_bytes, nonce, sha256_hex},
    packs::{Entry, Index, read_limited},
    providers::declarative::{open_session, rpc_result},
    transfer::private_write,
    vault::{Vault, read_pass},
};
use std::{collections::BTreeMap, path::Path};

const VERSION: &str = "2025-11-25";
const MAX_SOURCE: usize = 64 * 1024 * 1024;
const MAX_INVENTORY: usize = 128 * 1024 * 1024;
const MAX_PAGES: usize = 256;

#[derive(Clone, Copy, ValueEnum)]
pub enum Format {
    Mcp,
    Openapi,
}

#[derive(Args)]
pub struct Import {
    #[arg(value_enum)]
    format: Format,
    source: String,
    /// Non-secret identity and scope label used for comparable snapshots.
    #[arg(long, required_if_eq("format", "mcp"))]
    auth_context: Option<String>,
    /// Environment variable containing the source access token.
    #[arg(long, requires = "auth_context")]
    bearer_env: Option<String>,
    #[arg(long)]
    out: PathBuf,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
struct Review {
    contract_sha256: String,
    /// None records an explicit exclusion.
    operation: Option<EntryRef>,
}
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
struct EntryRef {
    op: String,
    manifest_sha256: String,
    discovery_safe: bool,
}
#[derive(Serialize, Deserialize)]
struct Operation {
    contract_sha256: String,
    source_contract: Value,
    draft: Option<Value>,
    discovery_safe_input: Option<bool>,
    unsupported_reason: Option<String>,
    review: Option<Review>,
}
#[derive(Default, Serialize, Deserialize)]
struct Changes {
    added: Vec<String>,
    changed: Vec<String>,
    removed: Vec<String>,
}
#[derive(Serialize, Deserialize)]
struct Inventory {
    format: String,
    source: String,
    auth_context: String,
    authenticated: bool,
    complete: bool,
    #[serde(skip)]
    inventory_bytes: usize,
    operations: BTreeMap<String, Operation>,
    #[serde(skip_serializing_if = "Option::is_none")]
    changes: Option<Changes>,
}
impl Inventory {
    fn new(format: &str, source: String, auth_context: String) -> Self {
        Self {
            format: format.into(),
            source,
            auth_context,
            authenticated: false,
            inventory_bytes: 0,
            complete: false,
            operations: BTreeMap::new(),
            changes: None,
        }
    }
    fn record(&mut self, id: &str, contract: Value, draft: Result<Value>) -> Result<()> {
        ensure!(
            !id.is_empty() && self.operations.len() < 16384 && !self.operations.contains_key(id),
            "duplicate, empty or excessive source operations"
        );
        let (draft, unsupported_reason) = match draft {
            Ok(v) => (Some(v), None),
            Err(e) => (None, Some(e.to_string())),
        };
        self.inventory_bytes +=
            serde_json::to_vec(&contract)?.len() + serde_json::to_vec(&draft)?.len();
        ensure!(self.inventory_bytes <= MAX_INVENTORY, "inventory too large");
        self.operations.insert(
            id.into(),
            Operation {
                contract_sha256: sha256_hex(&canonical_json_bytes(&contract)?),
                source_contract: contract,
                discovery_safe_input: draft
                    .as_ref()
                    .map(|d| signet_core::discovery::safe_schema(&d["input_schema"])),
                draft,
                unsupported_reason,
                review: None,
            },
        );
        Ok(())
    }
    fn load(path: &Path) -> Result<Self> {
        Ok(serde_json::from_slice(&read_limited(path, MAX_INVENTORY)?)?)
    }
    fn save(&self, path: &Path) -> Result<()> {
        let data = serde_json::to_vec_pretty(self)?;
        ensure!(data.len() <= MAX_INVENTORY, "inventory too large");
        private_write(path, &data, false)
    }
}

fn auth(builder: reqwest::RequestBuilder, token: Option<&str>) -> reqwest::RequestBuilder {
    if let Some(token) = token {
        builder.bearer_auth(token)
    } else {
        builder
    }
}

async fn mcp(
    inv: &mut Inventory,
    e: &EgressClient,
    url: &url::Url,
    token: Option<&str>,
) -> Result<()> {
    let session = open_session(e, url, VERSION, |b| {
        std::future::ready(auth(b, token).build().map_err(Into::into))
    })
    .await?;
    let request = |b: reqwest::RequestBuilder| {
        let b = auth(b, token).header("MCP-Protocol-Version", VERSION);
        if let Some(s) = &session {
            b.header("Mcp-Session-Id", s.clone())
        } else {
            b
        }
    };
    let result = async {
        let mut params = json!({});
        let mut cursors = BTreeSet::new();
        let mut total = 0;
        for _ in 0..MAX_PAGES {
            let id = nonce();
            let b = request(e.client().post(url.clone()))
                .header("Accept", "application/json, text/event-stream")
                .json(&json!({"jsonrpc":"2.0","id":id,"method":"tools/list","params":params}));
            let page = rpc_result(e.send(b.build()?).await?, &id).await?;
            for tool in page["result"]["tools"]
                .as_array()
                .context("missing tools")?
            {
                let name = tool["name"].as_str().context("missing tool name")?;
                total += serde_json::to_vec(tool)?.len();
                ensure!(total <= MAX_SOURCE, "catalog too large");
                let draft = snapshot(url, tool).and_then(|mut d| {
                    signet_core::providers::declarative::source_path_shape(url.path())?;
                    ensure!(tool.get("outputSchema").is_some(), "missing output schema");
                    d["initialize_session"] = json!(true);
                    Ok(d)
                });
                inv.record(name, tool.clone(), draft)?;
            }
            match page["result"].get("nextCursor") {
                None | Some(Value::Null) => {
                    inv.complete = true;
                    return Ok(());
                }
                Some(Value::String(s)) if !s.is_empty() && cursors.insert(s.clone()) => {
                    params = json!({"cursor":s})
                }
                _ => bail!("invalid or repeated pagination cursor"),
            }
        }
        bail!("catalog pagination limit reached")
    }
    .await;
    if session.is_some() {
        let _ = e
            .send(request(e.client().delete(url.clone())).build()?)
            .await;
    }
    result
}

// Include referenced component definitions in the per-operation fingerprint. A change
// to an unrelated component must not invalidate every reviewed operation.
fn dependencies(doc: &Value, root: &Value) -> Result<Value> {
    let mut refs = BTreeMap::new();
    let mut pending = vec![root];
    let mut visited = 0;
    while let Some(v) = pending.pop() {
        visited += 1;
        ensure!(visited <= 100_000, "operation contract too complex");
        match v {
            Value::Object(o) => {
                if let Some(r) = o
                    .get("$ref")
                    .and_then(Value::as_str)
                    .and_then(|r| r.strip_prefix('#'))
                    && !refs.contains_key(r)
                    && let Some(target) = doc.pointer(r)
                {
                    refs.insert(r, target);
                    pending.push(target);
                }
                pending.extend(o.values());
            }
            Value::Array(a) => pending.extend(a),
            _ => {}
        }
    }
    Ok(serde_json::to_value(refs)?)
}

fn openapi(inv: &mut Inventory, doc: &Value) -> Result<()> {
    let version = doc["openapi"].as_str().context("missing OpenAPI version")?;
    ensure!(
        ["3.0.", "3.1.", "3.2."]
            .iter()
            .any(|s| version.starts_with(s)),
        "unsupported OpenAPI version"
    );
    for (path, item) in doc["paths"].as_object().context("missing paths")? {
        let item = resolve(doc, item)?;
        let standard = [
            "get", "head", "post", "put", "patch", "delete", "options", "trace", "query",
        ]
        .into_iter()
        .filter_map(|method| item.get(method).map(|op| (method, op)));
        let extra = item
            .get("additionalOperations")
            .and_then(Value::as_object)
            .into_iter()
            .flatten()
            .map(|(method, op)| (method.as_str(), op));
        for (method, op) in standard.chain(extra) {
            let id = op["operationId"]
                .as_str()
                .map(str::to_owned)
                .unwrap_or_else(|| format!("{} {path}", method.to_uppercase()));
            let mut contract = json!({"path":path,"method":method,"operation":op,"parameters":item.get("parameters"),
                "servers":op.get("servers").or_else(||item.get("servers")).or_else(||doc.get("servers")),
                "security":op.get("security").or_else(||doc.get("security"))});
            if let Some(requirements) = contract["security"].as_array() {
                let mut schemes = BTreeMap::new();
                for key in requirements
                    .iter()
                    .filter_map(Value::as_object)
                    .flat_map(|o| o.keys())
                {
                    schemes.insert(key.clone(), &doc["components"]["securitySchemes"][key]);
                }
                contract["security_schemes"] = serde_json::to_value(schemes)?;
            }
            contract["components"] = dependencies(doc, &contract)?;
            let draft = (|| {
                ensure!(
                    matches!(method, "get" | "post" | "put" | "patch" | "delete"),
                    "unsupported HTTP method"
                );
                let mut draft = compile_operation(doc, path, item, method, op, None)?;
                signet_core::providers::declarative::source_path_shape(
                    draft["path_template"]
                        .as_str()
                        .context("missing source path")?,
                )?;
                let mut outputs = BTreeMap::new();
                for (status, response) in op["responses"]
                    .as_object()
                    .context("missing response schemas")?
                {
                    if !status.starts_with('2') {
                        continue;
                    }
                    let response = resolve(doc, response)?;
                    if let Some(raw) = response.pointer("/content/application~1json/schema") {
                        outputs.insert(status, schema(doc, raw, 0, &mut 4096)?);
                    }
                }
                ensure!(!outputs.is_empty(), "missing successful JSON output schema");
                draft["source_output_schemas"] = serde_json::to_value(outputs)?;
                Ok(draft)
            })();
            inv.record(&id, contract, draft)?;
        }
    }
    inv.complete = true;
    Ok(())
}

pub async fn import(args: Import) -> Result<()> {
    let token = args
        .bearer_env
        .as_ref()
        .map(|name| std::env::var(name).context("source credential unavailable"))
        .transpose()?;
    let context = args.auth_context.unwrap_or_else(|| "public".into());
    ensure!(
        !context.trim().is_empty() && context.len() <= 256,
        "invalid auth context"
    );
    let e = EgressClient::hardened()?;
    let (mut inv, result) = match args.format {
        Format::Mcp => {
            let url = https_url(&args.source)?;
            ensure!(url.query().is_none(), "static source URL required");
            let mut inv = Inventory::new("mcp", url.to_string(), context);
            inv.authenticated = token.is_some();
            let result = mcp(&mut inv, &e, &url, token.as_deref()).await;
            (inv, result)
        }
        Format::Openapi => {
            let (source, bytes) = if args.source.starts_with("https://") {
                let url = https_url(&args.source)?;
                ensure!(url.query().is_none(), "static source URL required");
                let mut r = e
                    .send(auth(e.client().get(url.clone()), token.as_deref()).build()?)
                    .await?
                    .error_for_status()?;
                let mut bytes = Vec::new();
                while let Some(chunk) = r.chunk().await? {
                    ensure!(bytes.len() + chunk.len() <= MAX_SOURCE, "spec too large");
                    bytes.extend_from_slice(&chunk);
                }
                (url.to_string(), bytes)
            } else {
                let p = fs::canonicalize(&args.source)?;
                (
                    p.to_string_lossy().into_owned(),
                    read_limited(&p, MAX_SOURCE)?,
                )
            };
            let mut inv = Inventory::new("openapi", source, context);
            let doc = serde_yaml_ng::from_slice(&bytes)?;
            inv.authenticated = token.is_some();
            let result = openapi(&mut inv, &doc);
            (inv, result)
        }
    };
    if result.is_err() {
        inv.complete = false
    }
    inv.save(&args.out)?;
    result
}

fn compare(prev: &Inventory, mut current: Inventory) -> Result<Inventory> {
    ensure!(
        prev.complete && current.complete,
        "incomplete inventory cannot establish changes"
    );
    ensure!(
        (
            &prev.format,
            &prev.source,
            &prev.auth_context,
            prev.authenticated
        ) == (
            &current.format,
            &current.source,
            &current.auth_context,
            current.authenticated
        ),
        "inventory source or authorization context differs"
    );
    let mut changes = Changes::default();
    for (name, op) in &mut current.operations {
        op.review = None;
        match prev.operations.get(name) {
            None => changes.added.push(name.clone()),
            Some(old) if old.contract_sha256 != op.contract_sha256 => {
                changes.changed.push(name.clone());
                op.review = old.review.clone();
            }
            Some(old) => op.review = old.review.clone(),
        }
    }
    changes.removed = prev
        .operations
        .keys()
        .filter(|k| !current.operations.contains_key(*k))
        .cloned()
        .collect();
    current.changes = Some(changes);
    Ok(current)
}
pub fn diff_files(prev: &Path, current: &Path, out: &Path) -> Result<()> {
    compare(&Inventory::load(prev)?, Inventory::load(current)?)?.save(out)
}

pub fn review(path: &Path, id: &str, manifest: Option<&Path>, out: &Path) -> Result<()> {
    let mut inv = Inventory::load(path)?;
    ensure!(inv.complete, "incomplete inventory");
    let op = inv
        .operations
        .get_mut(id)
        .context("unknown source operation")?;
    let operation = if let Some(file) = manifest {
        ensure!(
            op.unsupported_reason.is_none(),
            "unsupported draft requires source review"
        );
        let raw = read_limited(file, 128 * 1024)?;
        let entry = Entry::from_manifest(&raw)?;
        let manifest = signet_core::packs::strict_json(&raw)?;
        let draft = op.draft.as_ref().context("missing draft")?;
        for field in ["transport", "method", "origin", "tool"] {
            ensure!(
                manifest.get(field) == draft.get(field),
                "manifest disagrees with discovered {field}"
            );
        }
        let route_shape = |contract: &Value| {
            signet_core::providers::declarative::source_path_shape(
                contract["path_template"]
                    .as_str()
                    .context("missing provider path")?,
            )
        };
        ensure!(
            route_shape(&manifest)? == route_shape(draft)?,
            "provider route mismatch"
        );
        Some(EntryRef {
            op: entry.op,
            manifest_sha256: entry.manifest_sha256,
            discovery_safe: entry.discovery_safe,
        })
    } else {
        None
    };
    op.review = Some(Review {
        contract_sha256: op.contract_sha256.clone(),
        operation,
    });
    inv.save(out)
}

pub async fn publish(
    path: &Path,
    pack_id: String,
    version: u32,
    manifests: &Path,
    out: &Path,
    publisher: Option<&Path>,
    pass: Option<&Path>,
) -> Result<()> {
    let inv = Inventory::load(path)?;
    ensure!(
        inv.complete && !out.exists(),
        "expected complete inventory and new output directory"
    );
    let parent = out
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let temp = tempfile::tempdir_in(parent)?;
    let mut index = Index {
        pack_id,
        version,
        publisher_did: None,
        operations: vec![],
        signatures: None,
    };
    for op in inv.operations.values() {
        let Some(review) = &op.review else { continue };
        let Some(entry) = &review.operation else {
            continue;
        };
        ensure!(
            review.contract_sha256 == op.contract_sha256 && op.unsupported_reason.is_none(),
            "stale review"
        );
        ensure!(
            entry
                .op
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b)),
            "invalid operation"
        );
        let file = format!("{}.json", entry.op);
        let raw = read_limited(&manifests.join(&file), 128 * 1024)?;
        let verified = Entry::from_manifest(&raw)?;
        ensure!(
            verified.op == entry.op
                && verified.manifest_sha256 == entry.manifest_sha256
                && verified.discovery_safe == entry.discovery_safe,
            "reviewed manifest changed"
        );
        private_write(&temp.path().join(&file), &raw, false)?;
        index.operations.push(verified);
    }
    index.check()?;
    let value = if let Some(dir) = publisher {
        let signer = Vault::open(&dir.join("wallet.age"), &read_pass(pass)?)?
            .identity
            .context("missing publisher identity")?;
        index.publisher_did = Some(signer.did.clone());
        signer.sign_agent_card(serde_json::to_value(index)?).await?
    } else {
        serde_json::to_value(index)?
    };
    private_write(
        &temp.path().join("pack.json"),
        &serde_json::to_vec_pretty(&value)?,
        false,
    )?;
    signet_core::packs::Bundle::from_dir(temp.path())?;
    fs::rename(temp.path(), out)?;
    Ok(())
}

#[cfg(test)]
#[path = "tests.rs"]
mod tests;

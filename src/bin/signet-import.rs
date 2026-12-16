//! Inventory, review, and package declarative provider contracts.
#[path = "import/inventory.rs"]
mod inventory;
#[path = "import/pack_tools.rs"]
mod pack_tools;
use anyhow::{Context, Result, bail, ensure};
use clap::{Parser, Subcommand};
use serde_json::{Map, Value, json};
use signet_core::{
    http_auth::https_url,
    providers::{EgressClient, bounded_json},
};
use std::{collections::BTreeSet, fs, path::PathBuf};

#[derive(Parser)]
#[command(name = "signet-import", version)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}
#[derive(Subcommand)]
enum Command {
    Inventory(inventory::Import),
    Diff {
        previous: PathBuf,
        current: PathBuf,
        #[arg(long)]
        out: PathBuf,
    },
    Review {
        inventory: PathBuf,
        #[arg(long)]
        source_id: String,
        #[arg(long, conflicts_with = "exclude", required_unless_present = "exclude")]
        manifest: Option<PathBuf>,
        #[arg(long)]
        exclude: bool,
        #[arg(long)]
        out: PathBuf,
    },
    Publish {
        inventory: PathBuf,
        #[arg(long)]
        pack_id: String,
        #[arg(long)]
        version: u32,
        #[arg(long)]
        manifests: PathBuf,
        #[arg(long)]
        out: PathBuf,
        #[arg(long)]
        publisher_wallet: Option<PathBuf>,
        #[arg(long, requires = "publisher_wallet")]
        passphrase_file: Option<PathBuf>,
    },

    /// Draft one operation from an OpenAPI 3.x spec (local file or HTTPS URL).
    Openapi {
        spec: String,
        #[arg(long)]
        op_id: String,
        /// Explicit server base URL for specs without a servers block.
        #[arg(long)]
        server: Option<String>,
        #[arg(long)]
        out: PathBuf,
    },
    Mcp {
        url: String,
        #[arg(long)]
        tool: String,
        #[arg(long)]
        out: PathBuf,
    },
    /// Execute a pack's manifests against mock fixtures through a real wallet
    /// and print the per-operation-digest verification report.
    VerifyPack {
        #[arg(long)]
        pack: PathBuf,
        #[arg(long)]
        fixtures: PathBuf,
    },
    /// Write or refresh pack.json (canonical digests + discovery_safe) for a
    /// directory of manifests.
    PackBuild(pack_tools::BuildArgs),
    /// Generate a skeleton fixture document from a pack's own manifests.
    PackFixtures(pack_tools::FixturesArgs),
    /// Scaffold a new pack from an OpenAPI spec: hardened drafts, computed
    /// pack.json, and a skeleton fixture document.
    PackScaffold(pack_tools::ScaffoldArgs),
    /// Print the digest-bound inspection card for every manifest in a pack.
    PackInspect(pack_tools::InspectAllArgs),
}
fn resolve<'a>(doc: &'a Value, mut v: &'a Value) -> Result<&'a Value> {
    let mut refs = BTreeSet::new();
    while let Some(r) = v.get("$ref") {
        let r = r.as_str().context("invalid reference")?;
        ensure!(
            r.starts_with("#/components/") && refs.insert(r),
            "external or cyclic reference"
        );
        ensure!(
            v.as_object().is_some_and(|m| m
                .keys()
                .all(|k| matches!(k.as_str(), "$ref" | "description" | "summary"))),
            "unsupported reference siblings"
        );
        v = doc.pointer(&r[1..]).context("missing local reference")?;
    }
    Ok(v)
}
fn closed() -> Value {
    json!({"type":"object","additionalProperties":false,"required":[],"properties":{}})
}
fn schema(doc: &Value, v: &Value, depth: usize, budget: &mut usize) -> Result<Value> {
    ensure!(depth < 32 && *budget > 0, "schema too complex or cyclic");
    *budget -= 1;
    let v = resolve(doc, v)?;
    let obj = v.as_object().context("expected schema")?;
    for k in obj.keys() {
        ensure!(
            matches!(
                k.as_str(),
                "type"
                    | "properties"
                    | "additionalProperties"
                    | "required"
                    | "enum"
                    | "minimum"
                    | "maximum"
                    | "minLength"
                    | "maxLength"
                    | "items"
                    | "minItems"
                    | "maxItems"
                    | "allOf"
                    | "description"
                    | "summary"
                    | "title"
                    | "example"
                    | "examples"
                    | "default"
                    | "deprecated"
                    | "format"
            ) || k.starts_with("x-"),
            "unsupported schema keyword {k}"
        );
    }
    if let Some(parts) = v.get("allOf") {
        ensure!(
            obj.keys()
                .all(|k| matches!(k.as_str(), "allOf" | "description" | "title" | "type"))
                && v.get("type").is_none_or(|v| v == "object"),
            "complex allOf"
        );
        let mut result = closed();
        let mut required = BTreeSet::new();
        let parts = parts.as_array().context("invalid allOf")?;
        ensure!(!parts.is_empty(), "empty allOf");
        for part in parts {
            let part = schema(doc, part, depth + 1, budget)?;
            ensure!(
                part["type"] == "object" && part.get("enum").is_none(),
                "only simple object allOf supported"
            );
            for (k, s) in part["properties"].as_object().unwrap() {
                if let Some(old) = result["properties"]
                    .as_object_mut()
                    .unwrap()
                    .insert(k.clone(), s.clone())
                {
                    ensure!(old == *s, "incompatible allOf properties")
                }
            }
            for k in part["required"].as_array().unwrap() {
                required.insert(k.as_str().context("invalid required")?.to_owned());
            }
        }
        result["required"] = json!(required);
        return Ok(result);
    }
    let kind = v["type"].as_str().context("schema type required")?;
    ensure!(
        matches!(kind, "object" | "integer" | "boolean" | "array" | "string"),
        "unsupported schema type"
    );
    ensure!(
        v.get("format")
            .is_none_or(|v| matches!(v.as_str(), Some("int32" | "int64")) && kind == "integer"),
        "unsupported schema format"
    );
    let mut s = json!({"type":kind});
    for k in [
        "enum",
        "minimum",
        "maximum",
        "minLength",
        "maxLength",
        "minItems",
        "maxItems",
    ] {
        if let Some(x) = v.get(k) {
            s[k] = x.clone()
        }
    }
    if kind == "object" {
        ensure!(
            v.get("additionalProperties").is_none_or(|x| x == false),
            "unbounded additionalProperties"
        );
        s = closed();
        if let Some(choices) = v.get("enum") {
            s["enum"] = choices.clone();
        }
        ensure!(
            v.get("properties").is_none_or(Value::is_object),
            "invalid properties"
        );
        for (k, v) in v
            .get("properties")
            .and_then(Value::as_object)
            .into_iter()
            .flatten()
        {
            s["properties"][k] = schema(doc, v, depth + 1, budget)?;
        }
        if let Some(r) = v.get("required") {
            let required = r.as_array().context("invalid required properties")?;
            ensure!(
                required.iter().all(|k| k
                    .as_str()
                    .is_some_and(|name| s["properties"].get(name).is_some())),
                "invalid required property"
            );
            s["required"] = r.clone();
        }
    } else if kind == "array" {
        s["items"] = schema(doc, &v["items"], depth + 1, budget)?;
    }
    Ok(s)
}
fn draft() -> Value {
    json!({"version":1,"operation":"TODO","provider":"TODO","transport":"http","auth_scheme":"TODO","redirects":false,"supports_idempotency_key":false,"idempotency_header":null,"param_bindings":{},"input_schema":closed(),"required_scope_fields":"TODO","budget_field":"TODO","budget_unit":"TODO","target_ref_template":"TODO","output_schema":"TODO","output_projection":"TODO"})
}
/// Parameters the wallet injects from sealed custody; never caller inputs.
fn credential_parameter(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "token"
            | "access_token"
            | "api_key"
            | "apikey"
            | "api_token"
            | "authorization"
            | "auth"
            | "password"
            | "secret"
            | "client_secret"
            | "private_key"
            | "refresh_token"
            | "id_token"
            | "session"
    ) || lower.ends_with("_token")
        || lower.ends_with("-token")
}

fn compile(doc: &Value, id: &str, server: Option<&str>) -> Result<Value> {
    let ver = doc["openapi"].as_str().context("OpenAPI version missing")?;
    ensure!(
        ["3.0.", "3.1.", "3.2."].iter().any(|s| ver.starts_with(s)),
        "unsupported OpenAPI version"
    );
    let mut matched = None;
    for (path, item) in doc["paths"].as_object().context("missing paths")? {
        let item = resolve(doc, item)?;
        for method in ["get", "post", "put", "patch", "delete"] {
            let op = &item[method];
            if op["operationId"] == id {
                ensure!(
                    matched.replace((path, item, method, op)).is_none(),
                    "duplicate operationId"
                );
            }
        }
    }
    let (path, item, method, op) = matched.context("operationId not found")?;
    compile_operation(doc, path, item, method, op, server)
}
fn compile_operation(
    doc: &Value,
    path: &str,
    item: &Value,
    method: &str,
    op: &Value,
    server: Option<&str>,
) -> Result<Value> {
    let base = match server {
        Some(url) => url.to_owned(),
        None => {
            let servers = op
                .get("servers")
                .or_else(|| item.get("servers"))
                .unwrap_or(&doc["servers"])
                .as_array()
                .context("explicit HTTPS server required (pass --server)")?;
            ensure!(
                servers.len() == 1,
                "select one server before importing (--server)"
            );
            let server = &servers[0];
            let mut base = server["url"]
                .as_str()
                .context("missing server URL")?
                .to_owned();
            for (k, s) in server
                .get("variables")
                .and_then(Value::as_object)
                .into_iter()
                .flatten()
            {
                ensure!(
                    s["enum"]
                        .as_array()
                        .is_some_and(|values| values.contains(&s["default"])),
                    "unconstrained server variable"
                );
                base = base.replace(
                    &format!("{{{k}}}"),
                    s["default"].as_str().context("invalid server default")?,
                );
            }
            base
        }
    };
    ensure!(!base.contains(['{', '}']), "unresolved server variable");
    let base = https_url(&base)?;
    ensure!(base.query().is_none(), "invalid server URL");
    let mut m = draft();
    m["method"] = json!(method.to_uppercase());
    m["origin"] = json!(base.origin().ascii_serialization());
    m["path_template"] = json!(format!("{}{path}", base.path().trim_end_matches('/')));
    let mut params = Map::new();
    let mut budget = 4096;
    for source in [item, op] {
        for p in source
            .get("parameters")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let p = resolve(doc, p)?;
            let name = p["name"].as_str().context("missing parameter name")?;
            let loc = p["in"].as_str().context("missing location")?;
            ensure!(
                matches!(loc, "path" | "header" | "query"),
                "unsupported parameter location"
            );
            if let Some(old) = params.insert(name.to_owned(), p.clone()) {
                ensure!(old["in"] == loc, "ambiguous parameter name");
            }
        }
    }
    for (k, p) in params {
        // Path parameters cannot be skipped: the path template needs them.
        let in_path = p["in"] == "path";
        if credential_parameter(&k) {
            ensure!(!in_path, "credential parameter {k} is part of the path");
            eprintln!(
                "note: removed credential parameter \"{k}\" (the wallet injects it from sealed custody)"
            );
            continue;
        }
        let unsupported = |reason: String| {
            if in_path {
                bail!("path parameter {k} {reason}");
            }
            eprintln!("note: skipped parameter \"{k}\" ({reason})");
            Ok(())
        };
        if p.get("style").is_some()
            || p.get("explode").is_some()
            || p.get("allowReserved").is_some_and(|x| x != false)
        {
            unsupported("uses unsupported serialization".to_owned())?;
            continue;
        }
        if let Some(raw) = p["schema"]["type"].as_str()
            && !matches!(raw, "integer" | "string" | "boolean")
        {
            unsupported(format!("has unsupported type {raw}"))?;
            continue;
        }
        let s = match schema(doc, &p["schema"], 0, &mut budget) {
            Ok(s) => s,
            Err(e) => {
                unsupported(format!("schema unsupported: {e:#}"))?;
                continue;
            }
        };
        if !matches!(s["type"].as_str(), Some("integer" | "string" | "boolean")) {
            unsupported(format!("has unsupported type {}", s["type"]))?;
            continue;
        }
        m["input_schema"]["properties"][&k] = s;
        m["param_bindings"][&k] = json!({"in":p["in"]});
        if p["required"] == true || p["in"] == "path" {
            m["input_schema"]["required"]
                .as_array_mut()
                .unwrap()
                .push(json!(k));
        }
    }
    if let Some(body) = op.get("requestBody") {
        let body = resolve(doc, body)?;
        let content = body["content"]
            .as_object()
            .context("missing body content")?;
        let (media, def) = content
            .get_key_value("application/json")
            .or_else(|| content.get_key_value("application/x-www-form-urlencoded"))
            .context("unsupported request body")?;
        let s = schema(doc, &def["schema"], 0, &mut budget)?;
        for (k, v) in s["properties"]
            .as_object()
            .context("body must be an object")?
        {
            if credential_parameter(k) {
                eprintln!(
                    "note: removed credential parameter \"{k}\" (the wallet injects it from sealed custody)"
                );
                continue;
            }
            let supported = matches!(
                v["type"].as_str(),
                Some("integer" | "string" | "boolean" | "array" | "object")
            );
            if !supported {
                eprintln!(
                    "note: skipped body property \"{k}\" (unsupported type {})",
                    v["type"]
                );
                continue;
            }
            ensure!(
                m["param_bindings"].get(k).is_none(),
                "ambiguous body property"
            );
            m["input_schema"]["properties"][k] = v.clone();
            m["param_bindings"][k] = if media == "application/json" {
                json!({"in":"json_body","pointer":format!("/{k}")})
            } else {
                json!({"in":"form"})
            };
        }
        m["input_schema"]["required"]
            .as_array_mut()
            .unwrap()
            .extend(s["required"].as_array().unwrap().clone());
    }
    // Required entries may reference properties removed during hardening.
    let names: Vec<String> = m["input_schema"]["properties"]
        .as_object()
        .map(|properties| properties.keys().cloned().collect())
        .unwrap_or_default();
    if let Some(required) = m["input_schema"]["required"].as_array_mut() {
        let retained: Vec<String> = required
            .iter()
            .filter_map(|name| name.as_str())
            .filter(|name| names.contains(&name.to_string()))
            .map(str::to_owned)
            .collect();
        *required = retained
            .into_iter()
            .map(serde_json::Value::String)
            .collect();
    }
    Ok(m)
}
fn snapshot(url: &url::Url, tool: &Value) -> Result<Value> {
    let mut budget = 4096;
    let mut m = draft();
    m["transport"] = json!("mcp_http");
    m["origin"] = json!(url.origin().ascii_serialization());
    m["path_template"] = json!(url.path());
    m["method"] = json!("POST");
    m["tool"] = tool["name"].clone();
    m["protocol_version"] = json!("2025-11-25");
    m["input_schema"] = schema(&Value::Null, &tool["inputSchema"], 0, &mut budget)?;
    m["upstream_output_schema"] = match tool.get("outputSchema") {
        Some(s) => schema(&Value::Null, s, 0, &mut budget)?,
        None => json!("TODO"),
    };
    m["review_suggestions"] = json!({"step_up":tool["annotations"]["destructiveHint"].as_bool().unwrap_or(true),"supports_idempotency_key":tool["annotations"]["idempotentHint"].as_bool().unwrap_or(false)});
    Ok(m)
}
async fn snapshot_remote(e: &EgressClient, url: &url::Url, tool: &str) -> Result<Value> {
    let id = signet_core::identity::nonce();
    let req = e
        .client()
        .post(url.clone())
        .header("MCP-Protocol-Version", "2025-11-25")
        .header("Accept", "application/json, text/event-stream")
        .json(&json!({"jsonrpc":"2.0","id":id,"method":"tools/list","params":{}}))
        .build()?;
    let r = e.send(req).await?;
    ensure!(r.status().is_success(), "snapshot rejected");
    let r = bounded_json(r).await?;
    ensure!(
        r["jsonrpc"] == "2.0" && r["id"] == id && r.get("error").is_none(),
        "invalid snapshot response"
    );
    let mut matches = r["result"]["tools"]
        .as_array()
        .context("missing tools")?
        .iter()
        .filter(|v| v["name"] == tool);
    let found = matches.next().context("tool missing from snapshot page")?;
    if matches.next().is_some() {
        bail!("ambiguous tool")
    }
    snapshot(url, found)
}
#[tokio::main]
async fn main() -> Result<()> {
    let (m, out) = match Cli::parse().command {
        Command::Inventory(args) => return inventory::import(args).await,
        Command::VerifyPack { pack, fixtures } => {
            let report = signet_core::verify::verify_pack(&pack, &fixtures).await?;
            println!("{}", serde_json::to_string_pretty(&report)?);
            return signet_core::verify::bail_if_failed(&report);
        }
        Command::PackBuild(args) => return pack_tools::build(&args),
        Command::PackFixtures(args) => return pack_tools::fixtures(&args),
        Command::PackScaffold(args) => return pack_tools::scaffold(&args).await,
        Command::PackInspect(args) => return pack_tools::inspect_all(&args),
        Command::Diff {
            previous,
            current,
            out,
        } => return inventory::diff_files(&previous, &current, &out),
        Command::Review {
            inventory,
            source_id,
            manifest,
            out,
            ..
        } => return inventory::review(&inventory, &source_id, manifest.as_deref(), &out),
        Command::Publish {
            inventory,
            pack_id,
            version,
            manifests,
            out,
            publisher_wallet,
            passphrase_file,
        } => {
            return inventory::publish(
                &inventory,
                pack_id,
                version,
                &manifests,
                &out,
                publisher_wallet.as_deref(),
                passphrase_file.as_deref(),
            )
            .await;
        }
        Command::Openapi {
            spec,
            op_id,
            server,
            out,
        } => {
            let bytes = if spec.starts_with("https://") {
                let e = EgressClient::hardened()?;
                let mut response = e
                    .send(e.client().get(https_url(&spec)?.clone()).build()?)
                    .await?
                    .error_for_status()?;
                let mut bytes = Vec::new();
                while let Some(chunk) = response.chunk().await? {
                    ensure!(
                        bytes.len() + chunk.len() <= 64 * 1024 * 1024,
                        "spec too large"
                    );
                    bytes.extend_from_slice(&chunk);
                }
                bytes
            } else {
                ensure!(
                    fs::metadata(&spec)?.len() <= 64 * 1024 * 1024,
                    "spec too large"
                );
                fs::read(&spec)?
            };
            let doc: Value = if serde_json::from_slice::<Value>(&bytes).is_ok() {
                serde_json::from_slice(&bytes)?
            } else {
                serde_yaml_ng::from_slice(&bytes)?
            };
            (compile(&doc, &op_id, server.as_deref())?, out)
        }
        Command::Mcp { url, tool, out } => {
            let url = https_url(&url)?;
            ensure!(url.query().is_none(), "static endpoint required");
            let e = EgressClient::hardened()?;
            (snapshot_remote(&e, &url, &tool).await?, out)
        }
    };
    signet_core::transfer::private_write(&out, &serde_json::to_vec_pretty(&m)?, false)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use signet_core::providers::declarative::DeclarativeAdapter;
    #[tokio::test]
    async fn snapshots_only_the_requested_stateless_tool() -> Result<()> {
        use axum::{Json, Router, routing::post};
        let router=Router::new().route("/mcp",post(|Json(request):Json<Value>|async move{
            assert_eq!(request["method"],"tools/list");
            Json(json!({"jsonrpc":"2.0","id":request["id"],"result":{"tools":[{"name":"example","inputSchema":closed(),"outputSchema":closed(),"description":"discard this"}]}}))
        }));
        let socket = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let e = EgressClient::loopback_for_test(&format!("http://{}", socket.local_addr()?))?;
        tokio::spawn(async move { axum::serve(socket, router).await.unwrap() });
        let draft = snapshot_remote(
            &e,
            &url::Url::parse("https://provider.example/mcp")?,
            "example",
        )
        .await?;
        assert_eq!(draft["origin"], "https://provider.example");
        assert_eq!(draft["tool"], "example");
        assert!(!draft.to_string().contains("discard this"));
        Ok(())
    }
    #[test]
    fn github_snapshot_requires_policy_and_runs_with_reviewed_overlay() -> Result<()> {
        let doc: Value = serde_json::from_str(include_str!(
            "../../tests/fixtures/import/github-issue.json"
        ))?;
        for version in ["3.0.3", "3.1.1", "3.2.0"] {
            let mut doc = doc.clone();
            doc["openapi"] = json!(version);
            let mut m = compile(&doc, "issues/get", None)?;
            assert!(!m.to_string().contains("repository without"));
            assert!(DeclarativeAdapter::parse(&serde_json::to_vec(&m)?).is_err());
            let overlay: Value = serde_json::from_str(include_str!(
                "../../tests/fixtures/packs/github/github.issue.read.v1.json"
            ))?;
            for k in [
                "operation",
                "provider",
                "auth_scheme",
                "budget_field",
                "required_scope_fields",
                "budget_unit",
                "target_ref_template",
                "output_projection",
                "output_schema",
            ] {
                m[k] = overlay[k].clone();
            }
            m["required_scope_fields"][2] = json!("issue_number");
            m["target_ref_template"] = json!("github:issue:{owner}/{repo}#{issue_number}");
            DeclarativeAdapter::parse(&serde_json::to_vec(&m)?)?;
        }
        Ok(())
    }
    #[test]
    fn rejects_unsupported_operations_and_resolves_local_composition() -> Result<()> {
        let mut doc: Value = serde_json::from_str(include_str!(
            "../../tests/fixtures/import/github-issue.json"
        ))?;
        let node = "/components/parameters/owner";
        for bad in [
            json!({"$ref":"https://untrusted.example/spec"}),
            json!({"$ref":"#/components/parameters/owner"}),
            json!({"in":"cookie","name":"c","schema":{"type":"string"}}),
            json!({"in":"path","name":"owner","schema":{"anyOf":[]}}),
            json!({"in":"path","name":"owner","schema":{"oneOf":[]}}),
        ] {
            *doc.pointer_mut(node).unwrap() = bad;
            assert!(compile(&doc, "issues/get", None).is_err())
        }
        let value = json!({"allOf":[{"type":"object","properties":{"a":{"type":"string"}},"required":["a"]},{"type":"object","properties":{"b":{"type":"integer"}}}]});
        assert_eq!(
            schema(&Value::Null, &value, 0, &mut 100)?["properties"]
                .as_object()
                .unwrap()
                .len(),
            2
        );
        let tool = json!({"name":"read","description":"untrusted prose","annotations":{"destructiveHint":false,"idempotentHint":true},"inputSchema":closed(),"outputSchema":closed()});
        let m = snapshot(&url::Url::parse("https://service.example/mcp")?, &tool)?;
        assert_eq!(m["supports_idempotency_key"], false);
        assert_eq!(m["review_suggestions"]["supports_idempotency_key"], true);
        assert!(!m.to_string().contains("untrusted prose"));
        Ok(())
    }
}

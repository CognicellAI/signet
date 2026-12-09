//! Pack authoring automation: build `pack.json` from a manifest directory,
//! generate conformance fixture skeletons from the manifests themselves, and
//! scaffold new packs from an OpenAPI spec with optional apis.io provider
//! metadata. Automation drafts; a human curates bounds and projections; the
//! digest pins the result.

use super::compile;
use anyhow::{Context, Result, bail};
use clap::Args;
use serde_json::{Value, json};
use signet_core::{
    packs,
    providers::{
        CapabilityAdapter,
        declarative::{DeclarativeAdapter, InspectOutput},
    },
    verify::{
        self, AccountFixture, CaseFixture, GrantFixture, MockExchange, MockExpect, MockReply,
        OperationFixtures,
    },
};
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
};

/// Write or refresh `pack.json` for a directory of manifests: canonical
/// digests and `discovery_safe` are always computed from the files.
#[derive(Args)]
pub struct BuildArgs {
    #[arg(long)]
    pub dir: PathBuf,
    #[arg(long)]
    pub pack_id: String,
    #[arg(long, default_value_t = 1)]
    pub version: u32,
}

pub fn build(args: &BuildArgs) -> Result<()> {
    let index = build_index(&args.dir, &args.pack_id, args.version)?;
    for entry in &index.operations {
        println!("{} {}", entry.op, entry.manifest_sha256);
    }
    Ok(())
}

/// Generate a skeleton fixture document for a pack: one synthesized happy-path
/// case per operation (response inverted from the output projection, with a
/// decoy field to prove stripping), plus an out-of-bounds denial case.
/// The author then replaces placeholders with provider-realistic values.
#[derive(Args)]
pub struct FixturesArgs {
    #[arg(long)]
    pub pack: PathBuf,
    #[arg(long)]
    pub out: PathBuf,
}

pub fn fixtures(args: &FixturesArgs) -> Result<()> {
    let (document, notes) = fixtures_document(&args.pack)?;
    std::fs::write(&args.out, serde_json::to_string_pretty(&document)? + "\n")?;
    for note in &notes {
        eprintln!("note: {note}");
    }
    println!(
        "wrote {} ({} operations); replace placeholder values, then run verify-pack",
        args.out.display(),
        document.operations.len()
    );
    Ok(())
}

/// Scaffold a new pack directory from an OpenAPI spec: hardened drafts,
/// computed pack.json, and a skeleton fixture document. Optional provider-profile
/// metadata from a local file seeds descriptions and cross-checks the base
/// URL — authoring-time convenience only, fetched by the author.
#[derive(Args)]
pub struct ScaffoldArgs {
    #[arg(long)]
    pub provider: String,
    #[arg(long)]
    pub spec: PathBuf,
    /// Comma-separated OpenAPI operationIds to draft.
    #[arg(long, value_delimiter = ',')]
    pub ops: Vec<String>,
    #[arg(long)]
    pub out: PathBuf,
    /// Explicit server base URL for specs without a servers block.
    #[arg(long)]
    pub server: Option<String>,
    /// Optional local JSON metadata file (e.g. a provider profile saved from
    /// any catalog, e.g. an apis.io provider profile) used to seed descriptions and cross-check the base URL.
    /// The tool never fetches; sources stay human-chosen and offline.
    #[arg(long)]
    pub profile_file: Option<PathBuf>,
    #[arg(long, default_value_t = 1)]
    pub version: u32,
}

pub async fn scaffold(args: &ScaffoldArgs) -> Result<()> {
    let profile = load_profile(args)?;
    std::fs::create_dir_all(&args.out)?;
    let spec_bytes = std::fs::read(&args.spec)?;
    let spec: Value = if args.spec.extension().is_some_and(|s| s == "json") {
        serde_json::from_slice(&spec_bytes)?
    } else {
        serde_yaml_ng::from_slice(&spec_bytes)?
    };
    let mut skipped = Vec::new();
    for op_id in &args.ops {
        let draft = match compile_draft(&spec, op_id, args.server.as_deref()) {
            Ok(d) => d,
            Err(e) => {
                skipped.push(format!("{op_id}: {e:#}"));
                continue;
            }
        };
        let name = mechanical_name(&args.provider, op_id);
        let mut manifest = draft;
        manifest["operation"] = json!(name);
        if (manifest["description"].is_null() || manifest["description"] == json!("TODO"))
            && let Some(seed) = profile_description(&profile, op_id)
        {
            manifest["description"] = json!(seed);
        }
        cross_check_origin(&profile, &manifest, op_id)?;
        std::fs::write(
            args.out.join(format!("{name}.json")),
            serde_json::to_vec_pretty(&manifest)?,
        )?;
        println!("drafted {name}");
    }
    for note in &skipped {
        eprintln!("skipped {note}");
    }
    // Scaffolded drafts still carry TODOs: pack.json and fixtures become
    // generatable only after curation, so the pipeline is
    // scaffold -> curate -> pack-build -> pack-fixtures -> verify-pack.
    println!(
        "scaffolded {} draft(s) in {} — next: curate the TODOs (operation names, grant bounds, output projections), then run pack-build --pack-id {} --dir {}",
        args.ops.len() - skipped.len(),
        args.out.display(),
        args.provider,
        args.out.display()
    );
    Ok(())
}

fn compile_draft(spec: &Value, op_id: &str, server: Option<&str>) -> Result<Value> {
    // The importer's compile path, with draft hardening applied inside.
    compile(spec, op_id, server)
}

fn mechanical_name(provider: &str, op_id: &str) -> String {
    let mut dotted = String::new();
    for ch in op_id.chars() {
        if ch.is_uppercase() {
            dotted.push('.');
        }
        dotted.extend(ch.to_lowercase());
    }
    let slug: String = dotted
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '.' })
        .collect();
    let cleaned: Vec<&str> = slug.split('.').filter(|s| !s.is_empty()).collect();
    format!("{provider}.{}.v1", cleaned.join("."))
}

/// Profile metadata is read from a local file only — the tool performs no
/// network fetches and no catalog is built in. Documented sources (such as
/// apis.io provider profiles) are fetched by the author out-of-band.
fn load_profile(args: &ScaffoldArgs) -> Result<Option<Value>> {
    match &args.profile_file {
        Some(file) => Ok(Some(serde_json::from_slice(&std::fs::read(file)?)?)),
        None => Ok(None),
    }
}

fn profile_description(profile: &Option<Value>, op_id: &str) -> Option<String> {
    let profile = profile.as_ref()?;
    let camel = op_id
        .split(['_', '/'])
        .map(|part| {
            let mut c = part.chars();
            match c.next() {
                Some(f) => f.to_uppercase().collect::<String>() + c.as_str(),
                None => String::new(),
            }
        })
        .collect::<String>();
    let api = profile["apis"].as_array()?.iter().find(|a| {
        a["phrasing_ops"].as_array().is_some_and(|ops| {
            ops.iter()
                .any(|o| o.as_str().is_some_and(|s| s.eq_ignore_ascii_case(&camel)))
        })
    });
    let description = api?["description"].as_str()?;
    let mut cleaned: String = description.chars().filter(|c| !c.is_control()).collect();
    if cleaned.len() > 200 {
        cleaned = cleaned.chars().take(200).collect();
    }
    Some(cleaned)
}

fn cross_check_origin(profile: &Option<Value>, manifest: &Value, op_id: &str) -> Result<()> {
    let Some(profile) = profile else {
        return Ok(());
    };
    let origin = manifest["origin"].as_str().unwrap_or_default();
    let declared: Vec<&str> = profile["apis"]
        .as_array()
        .map(|apis| apis.iter().filter_map(|a| a["baseURL"].as_str()).collect())
        .unwrap_or_default();
    if !declared.is_empty() && !declared.iter().any(|b| origin.starts_with(*b)) {
        bail!(
            "spec origin {origin} for {op_id} does not match any profile-declared base URL {declared:?} — verify against the provider's official docs before shipping"
        );
    }
    Ok(())
}

/// Scan a directory of manifests and produce a checked pack index.
fn build_index(dir: &Path, pack_id: &str, version: u32) -> Result<packs::Index> {
    let mut entries = Vec::new();
    for file in std::fs::read_dir(dir)? {
        let path = file?.path();
        if path.extension().is_none_or(|e| e != "json")
            || path.file_name().is_some_and(|n| n == "pack.json")
        {
            continue;
        }
        let raw = std::fs::read(&path)?;
        entries.push(
            packs::Entry::from_manifest(&raw)
                .with_context(|| format!("{} is not a declarative manifest", path.display()))?,
        );
    }
    entries.sort_by(|a, b| a.op.cmp(&b.op));
    let index = packs::Index {
        pack_id: pack_id.to_owned(),
        version,
        publisher_did: None,
        operations: entries,
        signatures: None,
    };
    index.check()?;
    std::fs::write(
        dir.join("pack.json"),
        serde_json::to_string_pretty(&index)? + "\n",
    )?;
    Ok(index)
}

/// Build the fixture document from the pack's own manifests.
fn fixtures_document(pack_dir: &Path) -> Result<(verify::Fixtures, Vec<String>)> {
    let index: packs::Index = serde_json::from_slice(&std::fs::read(pack_dir.join("pack.json"))?)?;
    index.check()?;
    let mut notes = Vec::new();
    let mut operations = Vec::new();
    for entry in &index.operations {
        let raw = std::fs::read(pack_dir.join(&entry.file))?;
        let adapter = DeclarativeAdapter::parse(&raw)?;
        let inspection = adapter.inspection();
        let origin = inspection.upstream.origin.clone();
        let auth = match inspection.upstream.auth_scheme.as_str() {
            "bearer" => json!({"scheme":"bearer","token":"<TOKEN>"}),
            "basic" => json!({"scheme":"basic","username":"verify","password":"<PASSWORD>"}),
            "header_key" => json!({"scheme":"header_key","header_name":"X-Api-Key","key":"<KEY>"}),
            "oauth2" => json!({
                "scheme":"oauth2",
                "token_url": format!("{}/token", origin.trim_end_matches('/')),
                "client_id": "<CLIENT_ID>",
                "client_auth_method": "none",
                "refresh_token": "<REFRESH_TOKEN>",
                "access_token": "<ACCESS_TOKEN>",
                "access_token_expires_at": 4_102_444_800i64
            }),
            other => bail!("unsupported auth scheme {other}"),
        };
        let credential = json!({
            "type": "http_auth",
            "provider": inspection.provider,
            "origin": origin,
            "auth": auth
        });
        // Args: bound inputs take their target placeholder; caller inputs take
        // type-plausible values.
        let mut args = serde_json::Map::new();
        let mut target = serde_json::Map::new();
        let grant_schema = adapter.grant_target_schema();
        for input in inspection
            .bound_inputs
            .iter()
            .chain(&inspection.caller_chosen_inputs)
        {
            let bound = inspection.bound_inputs.iter().any(|b| b.name == input.name)
                && grant_schema["properties"].get(&input.name).is_some();
            let value = placeholder(&input.name, input);
            args.insert(input.name.clone(), value.clone());
            if bound {
                target.insert(input.name.clone(), value);
            }
        }
        // Grant-required bounds with no matching argument (e.g. max_amount_cents)
        // still need values for the grant to validate.
        for name in grant_schema["required"].as_array().into_iter().flatten() {
            let Some(name) = name.as_str() else { continue };
            if !target.contains_key(name) {
                let value = placeholder_typed(name, &grant_schema["properties"][name]);
                target.insert(name.to_owned(), value);
            }
        }
        // Synthesized upstream response: invert the output projection.
        let mut respond = serde_json::Map::new();
        let mut expected = serde_json::Map::new();
        for output in &inspection.disclosed_outputs {
            match output {
                InspectOutput::Field {
                    label,
                    upstream_pointer,
                } => {
                    let schema = adapter.output_schema();
                    let value = placeholder_typed(label, &schema["properties"][label]);
                    set_pointer(&mut respond, upstream_pointer, value.clone());
                    expected.insert(label.clone(), value);
                }
                InspectOutput::List {
                    label,
                    array_pointer,
                    max_items,
                    item_fields,
                } => {
                    let mut item = serde_json::Map::new();
                    let mut expected_item = serde_json::Map::new();
                    for (field, pointer) in item_fields {
                        let schema = adapter.output_schema();
                        let value = placeholder_typed(
                            field,
                            &schema["properties"][label]["items"]["properties"][field],
                        );
                        set_pointer(&mut item, pointer, value.clone());
                        expected_item.insert(field.clone(), value);
                    }
                    set_pointer(
                        &mut respond,
                        array_pointer,
                        Value::Array(vec![Value::Object(item)]),
                    );
                    expected.insert(
                        label.clone(),
                        Value::Array(vec![Value::Object(expected_item)]),
                    );
                    let _ = max_items;
                }
            }
        }
        respond.insert("decoy_unlisted_field".into(), json!("must be stripped"));
        let respond = Value::Object(respond);
        let success_status = inspection.upstream.success_status.unwrap_or(200);
        let expected_output = Value::Object(expected);
        let transport = inspection.upstream.transport.clone();
        let method = inspection.upstream.method.clone().unwrap_or_default();
        let path = fill_template(
            inspection.upstream.path_template.as_deref().unwrap_or(""),
            &args,
        )?;
        let call = if transport == "mcp_http" {
            mcp_exchanges(&inspection, &Value::Object(args.clone()), &respond)
        } else {
            http_exchanges(
                &method,
                &path,
                &inspection,
                &Value::Object(args.clone()),
                &respond,
                success_status,
            )
        };
        // A declared preflight GET must be answered before the call exchange.
        let requests = match &inspection.grant_bounds.preflight {
            Some(preflight) => {
                let mut pre = vec![MockExchange {
                    expect: MockExpect {
                        method: preflight.method.clone(),
                        path: fill_template(&preflight.path, &args)?,
                        json_contains: None,
                        headers: None,
                        form_contains: None,
                    },
                    respond: MockReply {
                        status: success_status,
                        json: preflight_response(preflight, &Value::Object(args.clone()), &target),
                        echo_id: false,
                    },
                }];
                pre.extend(call);
                pre
            }
            None => call,
        };
        let happy = CaseFixture {
            name: "happy path (synthesized; replace placeholder responses with provider-realistic ones)".to_owned(),
            args: Value::Object(args.clone()),
            requests,
            output: Some(expected_output),
            task_state: None,
            approval_required: false,
            step_up: None,
        };
        // Out-of-bounds: mutate the first bound argument.
        let mut oob_args = args.clone();
        if let Some(first) = inspection.bound_inputs.first()
            && let Some(value) = oob_args.get_mut(&first.name)
        {
            match value {
                Value::String(s) => s.push_str("-other"),
                Value::Number(n) => {
                    let bumped = n.as_i64().unwrap_or(0) + 1_000_000;
                    *value = json!(bumped);
                }
                _ => {}
            }
        }
        let oob = CaseFixture {
            name: "outside the grant bound is rejected before dispatch".to_owned(),
            args: Value::Object(oob_args),
            requests: vec![],
            output: None,
            task_state: Some("TASK_STATE_REJECTED".to_owned()),
            approval_required: false,
            step_up: None,
        };
        notes.push(format!(
            "{}: review synthesized args '{}' and response before shipping",
            entry.op,
            serde_json::to_string(&args)?
        ));
        operations.push(OperationFixtures {
            manifest: entry.file.clone(),
            account: serde_json::from_value::<AccountFixture>(json!({
                "handle": "verify",
                "credential": credential
            }))?,
            grant: serde_json::from_value::<GrantFixture>(json!({
                "target": Value::Object(target),
                "limit_calls": 5,
                "budget_max": null
            }))?,
            cases: vec![happy, oob],
        });
    }
    Ok((
        verify::Fixtures {
            pack_id: index.pack_id,
            operations,
        },
        notes,
    ))
}

#[allow(clippy::too_many_arguments)]
fn http_exchanges(
    method: &str,
    path: &str,
    inspection: &signet_core::providers::declarative::Inspection,
    args: &Value,
    respond: &Value,
    success_status: u16,
) -> Vec<MockExchange> {
    let mut expect = MockExpect {
        method: method.to_owned(),
        path: path.to_owned(),
        json_contains: None,
        headers: None,
        form_contains: None,
    };
    if inspection.upstream.auth_scheme == "bearer" {
        expect.headers = Some(BTreeMap::from([(
            "authorization".to_owned(),
            "Bearer <TOKEN>".to_owned(),
        )]));
    }
    let mut json_body = serde_json::Map::new();
    let mut form = BTreeMap::new();
    for input in inspection
        .bound_inputs
        .iter()
        .chain(&inspection.caller_chosen_inputs)
    {
        let Some(value) = args.get(&input.name) else {
            continue;
        };
        let destination = input.destination.as_str();
        if let Some(pointer) = destination.strip_prefix("json_body:") {
            let key = pointer.trim_start_matches('/');
            if !key.is_empty() && !key.contains('/') {
                json_body.insert(key.to_owned(), value.clone());
            }
        } else if let Some(name) = destination.strip_prefix("form:") {
            let rendered = value
                .as_str()
                .map(str::to_owned)
                .unwrap_or_else(|| value.to_string());
            form.insert(name.to_owned(), rendered);
        }
    }
    if !json_body.is_empty() {
        expect.json_contains = Some(Value::Object(json_body));
    }
    if !form.is_empty() {
        expect.form_contains = Some(form);
    }
    vec![MockExchange {
        expect,
        respond: MockReply {
            status: success_status,
            json: respond.clone(),
            echo_id: false,
        },
    }]
}

fn mcp_exchanges(
    inspection: &signet_core::providers::declarative::Inspection,
    args: &Value,
    respond: &Value,
) -> Vec<MockExchange> {
    let tool = inspection.upstream.tool.clone().unwrap_or_default();
    let initialize = MockExchange {
        expect: MockExpect {
            method: "POST".into(),
            path: inspection
                .upstream
                .path_template
                .clone()
                .unwrap_or_default(),
            json_contains: Some(json!({"method": "initialize"})),
            headers: None,
            form_contains: None,
        },
        respond: MockReply {
            status: 200,
            json: json!({"jsonrpc":"2.0","result":{"protocolVersion": inspection.upstream.protocol_version.clone().unwrap_or_default(), "capabilities":{"tools":{}}}}),
            echo_id: true,
        },
    };
    let initialized = MockExchange {
        expect: MockExpect {
            method: "POST".into(),
            path: inspection
                .upstream
                .path_template
                .clone()
                .unwrap_or_default(),
            json_contains: Some(json!({"method": "notifications/initialized"})),
            headers: None,
            form_contains: None,
        },
        respond: MockReply {
            status: 202,
            json: json!({}),
            echo_id: false,
        },
    };
    let text = serde_json::to_string(respond).unwrap_or_default();
    let call = MockExchange {
        expect: MockExpect {
            method: "POST".into(),
            path: inspection
                .upstream
                .path_template
                .clone()
                .unwrap_or_default(),
            json_contains: Some(json!({
                "method": "tools/call",
                "params": {"name": tool, "arguments": args}
            })),
            headers: Some(BTreeMap::from([(
                "mcp-protocol-version".into(),
                inspection
                    .upstream
                    .protocol_version
                    .clone()
                    .unwrap_or_default(),
            )])),
            form_contains: None,
        },
        respond: MockReply {
            status: 200,
            json: json!({"jsonrpc":"2.0","result":{"content":[{"type":"text","text": text}]}}),
            echo_id: true,
        },
    };
    vec![initialize, initialized, call]
}

/// Build the minimal preflight response that satisfies every declared
/// assertion: exact assertions mirror the compared value, inequalities pass.
fn preflight_response(
    preflight: &signet_core::providers::declarative::InspectPreflight,
    args: &Value,
    target: &serde_json::Map<String, Value>,
) -> Value {
    let mut doc = serde_json::Map::new();
    for assertion in &preflight.assertions {
        let value = if let Some(arg) = &assertion.arg {
            args.get(arg).cloned().unwrap_or_else(|| json!(0))
        } else if let Some(name) = &assertion.target {
            target.get(name).cloned().unwrap_or_else(|| json!(0))
        } else {
            json!(0)
        };
        let satisfied = match assertion.op.as_str() {
            "exact" => value.clone(),
            "lte" => json!(0),
            _ => value.clone(),
        };
        set_pointer(&mut doc, &assertion.pointer, satisfied);
    }
    Value::Object(doc)
}

fn placeholder(name: &str, input: &signet_core::providers::declarative::InspectInput) -> Value {
    match input.kind.as_str() {
        "integer" => {
            let min = input.minimum.unwrap_or(1).max(1);
            json!(min)
        }
        "boolean" => json!(true),
        _ => {
            if !input.choices.is_empty() {
                input.choices[0].clone()
            } else {
                let mut value = String::new();
                for ch in name.chars() {
                    let c = if ch.is_ascii_alphanumeric() { ch } else { '-' };
                    value.push(c);
                }
                value.push_str("-value");
                if let Some(max) = input.max_length {
                    value = value.chars().take(max).collect();
                }
                while value.chars().count() < input.min_length.unwrap_or(0) {
                    value.push('x');
                }
                json!(value)
            }
        }
    }
}

fn placeholder_typed(label: &str, schema: &Value) -> Value {
    match schema["type"].as_str() {
        Some("integer") => json!(schema["minimum"].as_i64().unwrap_or(1).max(1)),
        Some("boolean") => json!(true),
        _ => {
            if let Some(choice) = schema["enum"].as_array().and_then(|a| a.first()) {
                return choice.clone();
            }
            let mut value = format!("{label}-value");
            if let Some(max) = schema["maxLength"].as_u64() {
                value = value.chars().take(max as usize).collect();
            }
            while value.chars().count() < schema["minLength"].as_u64().unwrap_or(0) as usize {
                value.push('x');
            }
            json!(value)
        }
    }
}

fn set_pointer(target: &mut serde_json::Map<String, Value>, pointer: &str, value: Value) {
    let mut keys = pointer.trim_start_matches('/').split('/').peekable();
    let mut cursor = target;
    while let Some(key) = keys.next() {
        if keys.peek().is_none() {
            cursor.insert(key.to_owned(), value);
            return;
        }
        cursor = cursor
            .entry(key.to_owned())
            .or_insert_with(|| json!({}))
            .as_object_mut()
            .expect("pointer conflict");
    }
}

fn fill_template(template: &str, args: &serde_json::Map<String, Value>) -> Result<String> {
    let mut out = String::new();
    let mut rest = template;
    while let Some((literal, after)) = rest.split_once('{') {
        out.push_str(literal);
        let (key, tail) = after.split_once('}').context("unclosed template")?;
        let value = args
            .get(key)
            .context(format!("no placeholder value for {key}"))?;
        out.push_str(&match value {
            Value::String(s) => s.clone(),
            other => other.to_string(),
        });
        rest = tail;
    }
    out.push_str(rest);
    Ok(out)
}

/// Print, for a built pack, the digest-bound inspection cards a reviewer reads.
#[derive(Args)]
pub struct InspectAllArgs {
    #[arg(long)]
    pub pack: PathBuf,
}

pub fn inspect_all(args: &InspectAllArgs) -> Result<()> {
    let index: packs::Index = serde_json::from_slice(&std::fs::read(args.pack.join("pack.json"))?)?;
    for entry in &index.operations {
        let adapter = DeclarativeAdapter::parse(&std::fs::read(args.pack.join(&entry.file))?)?;
        println!("{}", serde_json::to_string_pretty(&adapter.inspection())?);
    }
    Ok(())
}

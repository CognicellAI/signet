//! Milestone 1 conformance: every catalog pack and fixture pack executes its
//! declared mock-fixture cases through a real wallet (grant checks, custody,
//! dispatch, projection), and every declarative manifest renders a
//! deterministic digest-bound inspection summary.

#![cfg(feature = "import")]
use anyhow::Result;
use serde_json::{Value, json};
use signet_core::{
    identity::LocalIdentity, owner, policy::SqlitePolicyStore, runtime, vault::Vault, verify,
};
use std::path::Path;
use tempfile::tempdir;

const CATALOG_PACKS: &[(&str, &str)] = &[("linear", "packs/linear"), ("slack", "packs/slack")];
const FIXTURE_PACKS: &[(&str, &str)] = &[
    ("github", "tests/fixtures/packs/github"),
    ("stripe", "tests/fixtures/packs/stripe"),
];

async fn run_pack(pack_id: &str, dir: &str) -> verify::PackReport {
    let pack_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join(dir);
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/packs")
        .join(format!("{pack_id}.json"));
    verify::verify_pack(&pack_dir, &fixtures)
        .await
        .unwrap_or_else(|e| panic!("{pack_id} structural failure: {e:#}"))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn catalog_and_fixture_packs_pass_conformance() -> Result<()> {
    for (pack_id, dir) in CATALOG_PACKS.iter().chain(FIXTURE_PACKS.iter()) {
        let report = run_pack(pack_id, dir).await;
        assert_eq!(
            report.status,
            "pass",
            "{pack_id} conformance failures: {}",
            serde_json::to_string_pretty(&report)?
        );
        for op in &report.operations {
            assert_eq!(op.status, "pass", "{pack_id}/{} case failures", op.op);
            assert!(!op.cases.is_empty(), "{pack_id}/{} has no cases", op.op);
        }
    }
    Ok(())
}

#[test]
fn inspection_exposes_caller_chosen_inputs_and_raw_pointers() -> Result<()> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    // The GitHub comment manifest lets the caller choose up to 3000 characters
    // of body text; the card must show that, not just the boundable targets.
    let comment = root.join("tests/fixtures/packs/github/github.issue.comment.v1.json");
    let adapter =
        signet_core::providers::declarative::DeclarativeAdapter::parse(&std::fs::read(comment)?)?;
    let inspection = adapter.inspection();
    assert_eq!(inspection.upstream.method.as_deref(), Some("POST"));
    assert_eq!(
        inspection.upstream.path_template.as_deref(),
        Some("/repos/{owner}/{repo}/issues/{issue}/comments")
    );
    let body = inspection
        .caller_chosen_inputs
        .iter()
        .find(|i| i.name == "body")
        .expect("caller-chosen body must be disclosed");
    assert_eq!(body.destination, "json_body:/body");
    assert_eq!(body.max_length, Some(3000));
    let mapped = match inspection.disclosed_outputs.first() {
        Some(signet_core::providers::declarative::InspectOutput::Field {
            label,
            upstream_pointer,
        }) => (label.as_str(), upstream_pointer.as_str()),
        other => panic!("unexpected outputs: {other:?}"),
    };
    assert_eq!(mapped, ("comment_id", "/id"));

    // The Stripe manifest discloses a preflight and renames amount -> amount_cents.
    let stripe = root.join("tests/fixtures/packs/stripe/stripe.refund.create.v1.json");
    let adapter =
        signet_core::providers::declarative::DeclarativeAdapter::parse(&std::fs::read(stripe)?)?;
    let inspection = adapter.inspection();
    let preflight = inspection
        .grant_bounds
        .preflight
        .as_ref()
        .expect("preflight must be disclosed");
    assert_eq!(preflight.path, "/v1/charges/{charge}");
    let amount = inspection
        .disclosed_outputs
        .iter()
        .find_map(|o| match o {
            signet_core::providers::declarative::InspectOutput::Field {
                label,
                upstream_pointer,
            } if label == "amount_cents" => Some(upstream_pointer.as_str()),
            _ => None,
        })
        .expect("amount_cents mapping must be disclosed");
    assert_eq!(amount, "/amount");
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn owner_api_serves_inspection_for_installed_operations() -> Result<()> {
    let dir = tempdir()?;
    let wd = dir.path().join("wallet");
    let id = {
        let mut builder = std::fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder.create(&wd)?;
        let id = LocalIdentity::create_with_service(
            "https://inspect-wallet.example",
            false,
            Some("http://127.0.0.1:8090/a2a"),
            None,
        )
        .await?;
        Vault {
            unprotected: true,
            identity: Some(id.clone()),
            ..Default::default()
        }
        .save(
            &wd.join("wallet.age"),
            &age::secrecy::SecretString::from("test-passphrase-15chars".to_owned()),
            true,
        )?;
        signet_core::transfer::private_write(&wd.join("did.jsonl"), id.history.as_bytes(), false)?;
        id
    };
    let read = include_str!("fixtures/packs/github/github.issue.comment.v1.json");
    let db = SqlitePolicyStore::open(&wd.join("policy.sqlite"), id.did.clone(), id.scid()?, None)
        .await?;
    db.install_manifest(read.as_bytes()).await?;
    db.pool.close().await;

    let service = runtime::open_with_config(
        &wd,
        age::secrecy::SecretString::from("test-passphrase-15chars".to_owned()),
        runtime::RuntimeConfig::default(),
    )
    .await?;

    // Service-level summary is computed from the installed digest.
    let inspection = service.operation_inspection("github.issue.comment.v1")?;
    assert_eq!(inspection.manifest_sha256.len(), 64);
    assert!(
        inspection
            .caller_chosen_inputs
            .iter()
            .any(|i| i.name == "body")
    );

    // Owner API serves the same summary over the authenticated loopback.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let router = owner::router(service.clone(), addr);
    tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    let client = reqwest::Client::new();
    let url = format!("http://{addr}/api/v1/operations/github.issue.comment.v1/inspection");
    let summary: Value = client
        .get(&url)
        .header("Authorization", format!("Bearer {}", service.owner_token))
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    assert_eq!(summary["caller_chosen_inputs"][0]["name"], "body");
    assert_eq!(summary["disclosed_outputs"][0]["upstream_pointer"], "/id");
    let missing = client
        .get(format!(
            "http://{addr}/api/v1/operations/does.not.exist.v1/inspection"
        ))
        .header("Authorization", format!("Bearer {}", service.owner_token))
        .send()
        .await?
        .status();
    assert_eq!(missing, 404);
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mcp_protocol_revisions_negotiate_end_to_end() -> Result<()> {
    // Every live protocol revision must pass the full harness: negotiation
    // echo, session handshake, and structured projection. The generated
    // fixtures carry the revision-specific exchanges automatically.
    let base: Value =
        serde_json::from_str(include_str!("../packs/linear/linear.issue.read.v3.json"))?;
    for revision in ["2025-03-26", "2025-06-18"] {
        let dir = tempdir()?;
        let mut manifest = base.clone();
        manifest["operation"] = json!(format!("test.mcp.{revision}.v1"));
        manifest["protocol_version"] = json!(revision);
        std::fs::write(
            dir.path().join(format!("test.mcp.{revision}.v1.json")),
            serde_json::to_vec_pretty(&manifest)?,
        )?;
        verify::build_index(dir.path(), "mcp-revisions", 1)?;
        let fixtures = dir.path().join("fixtures.json");
        let (document, _notes) = verify::fixtures_document(dir.path())?;
        std::fs::write(&fixtures, serde_json::to_string_pretty(&document)?)?;
        let report = verify::verify_pack(dir.path(), &fixtures).await?;
        assert_eq!(
            report.status,
            "pass",
            "revision {revision} failed: {}",
            serde_json::to_string_pretty(&report)?
        );
    }
    Ok(())
}

#[test]
fn unsupported_mcp_revisions_fail_closed() -> Result<()> {
    let mut manifest: Value =
        serde_json::from_str(include_str!("../packs/linear/linear.issue.read.v3.json"))?;
    for revision in ["2024-11-05", "1999-01-01"] {
        manifest["protocol_version"] = json!(revision);
        let parsed = signet_core::providers::declarative::DeclarativeAdapter::parse(
            &serde_json::to_vec(&manifest)?,
        );
        assert!(parsed.is_err(), "revision {revision} must fail closed");
    }
    Ok(())
}

fn response_manifest() -> Value {
    let mut manifest: Value = serde_json::from_str(include_str!(
        "fixtures/packs/github/github.issue.comment.v1.json"
    ))
    .unwrap();
    let fields = manifest.as_object_mut().unwrap();
    for key in ["output_schema", "output_projection", "success_status"] {
        fields.remove(key);
    }
    manifest["operation"] = json!("sample.ticket.close.v1");
    manifest["provider"] = json!("sample");
    manifest["origin"] = json!("https://api.example.com");
    manifest["response"] = json!({"body":"empty","success_status":[200,204]});
    manifest
}

#[tokio::test]
async fn private_pack_checks_credential_and_scope_offline() -> Result<()> {
    let dir = tempdir()?;
    let mut manifest = response_manifest();
    manifest["origin"] = json!("https://tickets.svc.cluster.local");
    std::fs::write(
        dir.path().join("sample.ticket.close.v1.json"),
        serde_json::to_vec(&manifest)?,
    )?;
    verify::build_index(dir.path(), "sample", 1)?;
    let mut doc = json!(verify::fixtures_document(dir.path())?.0);
    let op = &mut doc["operations"][0];
    op["account"]["credential"]["network"] = json!({
        "access": "private", "allowed_addresses": ["10.43.0.99/32"]
    });
    let cases = op["cases"].as_array().unwrap();
    assert_eq!(
        cases[0]["requests"][0]["expect"]["headers"]["authorization"],
        "Bearer <TOKEN>"
    );
    assert!(
        cases
            .iter()
            .any(|case| case["task_state"] == "TASK_STATE_REJECTED")
    );
    let fixtures = dir.path().join("fixtures.json");
    std::fs::write(&fixtures, serde_json::to_vec(&doc)?)?;
    let report = verify::verify_pack(dir.path(), &fixtures).await?;
    assert_eq!(
        report.status,
        "pass",
        "{}",
        serde_json::to_string_pretty(&report)?
    );
    Ok(())
}

#[test]
fn response_contract_is_pinned_and_unambiguous() -> Result<()> {
    use signet_core::providers::declarative::DeclarativeAdapter;
    let parse = |m: &Value| DeclarativeAdapter::parse(&serde_json::to_vec(m).unwrap());
    let base = response_manifest();
    let card = parse(&base)?.inspection();
    assert!(card.summary.contains("empty body"));
    assert!(card.summary.contains("200") && card.summary.contains("204"));
    assert_eq!(json!(card)["upstream"]["response"], base["response"]);
    let mut changed = base.clone();
    changed["response"]["success_status"] = json!([200]);
    assert_ne!(
        card.manifest_sha256,
        parse(&changed)?.inspection().manifest_sha256
    );
    for invalid in [
        json!(null),
        json!({"body":"empty"}),
        json!({"body":{"empty":null},"success_status":[200]}),
        json!({"body":"skip","success_status":[200]}),
        json!({"body":"empty","success_status":[]}),
        json!({"body":"empty","success_status":[200,200]}),
        json!({"body":"empty","success_status":[302]}),
        json!({"body":"empty","success_status":[200],"projection":{}}),
        json!({"body":"empty","success_status":[204],"other":true}),
    ] {
        let mut m = base.clone();
        m["response"] = invalid;
        assert!(parse(&m).is_err(), "{m}");
    }
    for (key, value) in [
        ("success_status", json!(200)),
        ("output_schema", json!(null)),
        ("output_projection", json!({})),
        ("transport", json!("mcp_http")),
    ] {
        let mut m = base.clone();
        m[key] = value;
        assert!(parse(&m).is_err());
    }
    Ok(())
}

#[tokio::test]
async fn response_contract_runs_through_wallet_and_fixture_generator() -> Result<()> {
    let dir = tempdir()?;
    let pack = dir.path().join("pack");
    std::fs::create_dir(&pack)?;
    let empty = response_manifest();
    let mut projected = empty.clone();
    projected["operation"] = json!("sample.ticket.create.v1");
    projected["response"] =
        json!({"body":"json","success_status":[201,200],"projection":{"id":"/id"}});
    projected["output_schema"] = json!({"type":"object","additionalProperties":false,"required":["id"],"properties":{"id":{"type":"integer"}}});
    for status in [204, 205] {
        let mut invalid = projected.clone();
        invalid["response"]["success_status"] = json!([status]);
        assert!(
            signet_core::providers::declarative::DeclarativeAdapter::parse(&serde_json::to_vec(
                &invalid
            )?)
            .is_err()
        );
    }
    for m in [&empty, &projected] {
        std::fs::write(
            pack.join(format!("{}.json", m["operation"].as_str().unwrap())),
            serde_json::to_vec(m)?,
        )?;
    }
    verify::build_index(&pack, "sample", 1)?;
    let mut doc = json!(verify::fixtures_document(&pack)?.0);
    let cases = doc["operations"][0]["cases"].as_array_mut().unwrap();
    let happy = cases[0].clone();
    assert_eq!(happy["output"], json!({"acknowledged":true,"status":200}));
    assert_eq!(happy["requests"][0]["respond"]["empty"], true);
    for (name, reply) in [
        ("no content", json!({"status":204,"empty":true})),
        ("unexpected status", json!({"status":201,"empty":true})),
        (
            "unexpected JSON",
            json!({"status":200,"json":{"private":"never disclose"}}),
        ),
        ("JSON null is a body", json!({"status":200,"json":null})),
        ("provider failure", json!({"status":500,"empty":true})),
    ] {
        let mut case = happy.clone();
        case["name"] = json!(name);
        case["requests"][0]["respond"] = reply;
        if name == "no content" {
            case["output"]["status"] = json!(204);
        } else {
            case["task_state"] = json!("TASK_STATE_FAILED");
            case["output"] = Value::Null;
        }
        cases.push(case);
    }
    let cases = doc["operations"][1]["cases"].as_array_mut().unwrap();
    let mut second = cases[0].clone();
    second["name"] = json!("alternate declared JSON status");
    second["requests"][0]["respond"]["status"] = json!(200);
    cases.push(second.clone());
    second["name"] = json!("missing JSON body");
    second["requests"][0]["respond"] = json!({"status":200,"empty":true});
    second["task_state"] = json!("TASK_STATE_FAILED");
    second["output"] = Value::Null;
    cases.push(second);
    let fixtures = dir.path().join("fixtures.json");
    std::fs::write(&fixtures, serde_json::to_vec(&doc)?)?;
    let report = verify::verify_pack(&pack, &fixtures).await?;
    assert_eq!(report.status, "pass", "{}", json!(report));
    Ok(())
}

fn nested_resource_manifest() -> Value {
    let mut m = response_manifest();
    m["operation"] = json!("sample.resources.patch.v1");
    m["path_template"] = json!("/collections/{collection}/{path}");
    m["required_scope_fields"] = json!(["collection"]);
    m["target_ref_template"] = json!("sample:{collection}");
    m["param_bindings"] = json!({"collection":{"in":"path"},"path":{"in":"path"},"entries":{"in":"json_body","pointer":"/data/entries"}});
    m["input_schema"] = json!({"type":"object","additionalProperties":false,"required":["collection","path","entries"],"properties":{
        "collection":{"type":"string","asciiClass":"slug"},
        "path":{"type":"string","asciiClass":"relativePath"},
        "entries":{"type":"array","minItems":1,"maxItems":3,"items":{
            "type":"object","additionalProperties":false,"required":["key","enabled"],
            "properties":{"key":{"type":"string","asciiClass":"relativePath"},"enabled":{"type":"boolean"}}
        }}
    }});
    m
}

#[test]
fn relative_paths_have_only_one_spelling_and_own_the_route_suffix() -> Result<()> {
    use signet_core::providers::{CapabilityAdapter, declarative::DeclarativeAdapter};
    let parse = |m: &Value| DeclarativeAdapter::parse(&serde_json::to_vec(m).unwrap());
    let mut m = nested_resource_manifest();
    let a = parse(&m)?;
    let card = a.inspection();
    assert!(card.summary.contains("relative path") && card.summary.contains("entries_item"));
    let mut args = json!({"collection":"space","path":".config/local/a_b-1.txt","entries":[{"key":"a/b","enabled":true}]});
    assert_eq!(a.extract_facts(&args)?.normalized_arguments, args);
    for bad in [
        "",
        "/x",
        "x/",
        "a//b",
        ".",
        "..",
        "./x",
        "a/../b",
        "a/./b",
        "a\\b",
        "%2e%2e",
        "a%252fb",
        "a?b",
        "a#b",
        "x:y",
        "x y",
        "x\0y",
        "a／b",
        "café",
        &"x".repeat(257),
        &"a/".repeat(2049),
    ] {
        for ptr in ["/path", "/entries/0/key"] {
            let mut v = args.clone();
            *v.pointer_mut(ptr).unwrap() = json!(bad);
            assert!(a.extract_facts(&v).is_err(), "{ptr} {bad:?}");
        }
    }
    for bad in [
        json!([]),
        json!([{"enabled":true}]),
        json!([{"enabled":true,"key":"a","extra":1}]),
        Value::Array(vec![args["entries"][0].clone(); 4]),
    ] {
        let mut v = args.clone();
        v["entries"] = bad;
        assert!(a.extract_facts(&v).is_err());
    }
    args["collection"] = json!("space/a");
    assert!(a.extract_facts(&args).is_err());
    for invalid in [
        "/{path}/{collection}",
        "/{collection}/prefix{path}",
        "/{collection}/{path}/{path}",
    ] {
        m["path_template"] = json!(invalid);
        assert!(parse(&m).is_err());
    }
    let mut flat = nested_resource_manifest();
    flat["input_schema"]["properties"]["path"]["asciiClass"] = json!("slug");
    assert_ne!(
        parse(&flat)?.inspection().manifest_sha256,
        card.manifest_sha256
    );
    Ok(())
}

#[tokio::test]
async fn signed_batch_preserves_nested_path_and_exact_rows() -> Result<()> {
    let dir = tempdir()?;
    let pack = dir.path().join("pack");
    std::fs::create_dir(&pack)?;
    std::fs::write(
        pack.join("sample.resources.patch.v1.json"),
        serde_json::to_vec(&nested_resource_manifest())?,
    )?;
    verify::build_index(&pack, "sample", 1)?;
    let mut doc = json!(verify::fixtures_document(&pack)?.0);
    let cases = doc["operations"][0]["cases"].as_array_mut().unwrap();
    assert!(cases[0]["args"]["entries"][0]["enabled"].is_boolean());
    let mut nested = cases[0].clone();
    nested["name"] = json!("preserve duplicates and order");
    nested["args"]["path"] = json!("v1/active/.settings.json");
    let rows = json!([{"key":"a/b","enabled":true},{"key":"c/d","enabled":false},{"key":"a/b","enabled":true}]);
    nested["args"]["entries"] = rows.clone();
    let space = nested["args"]["collection"].as_str().unwrap().to_string();
    let expect = &mut nested["requests"][0]["expect"];
    expect["path"] = json!(format!("/collections/{space}/v1/active/.settings.json"));
    expect["json_contains"] = json!({"data":{"entries":rows}});
    cases.push(nested.clone());
    nested["name"] = json!("invalid last row blocks dispatch");
    nested["args"]["entries"][2]["key"] = json!("a/../b");
    nested["requests"] = json!([]);
    nested["task_state"] = json!("TASK_STATE_REJECTED");
    nested["output"] = Value::Null;
    cases.push(nested);
    let fixtures = dir.path().join("fixtures.json");
    std::fs::write(&fixtures, serde_json::to_vec(&doc)?)?;
    let report = verify::verify_pack(&pack, &fixtures).await?;
    assert_eq!(report.status, "pass", "{}", json!(report));
    Ok(())
}

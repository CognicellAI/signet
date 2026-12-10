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

const CATALOG_PACKS: &[(&str, &str)] = &[
    ("linear", "packs/linear"),
    ("slack", "packs/slack"),
    ("stripe-customers", "packs/stripe-customers"),
];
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

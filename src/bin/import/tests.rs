use super::*;
use axum::{
    Json, Router,
    http::{HeaderMap, StatusCode},
    response::IntoResponse,
    routing::post,
};
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};

#[tokio::test]
async fn authenticated_pages_review_publish_diff_and_interruption() -> Result<()> {
    let revision = Arc::new(AtomicUsize::new(0));
    let mode = revision.clone();
    let app=Router::new().route("/mcp",post(move |headers:HeaderMap,Json(msg):Json<Value>|{
        let mode=mode.load(Ordering::SeqCst);
        async move {
            if headers.get("authorization").unwrap()!="Bearer fixture" {return StatusCode::UNAUTHORIZED.into_response()}
            if msg["method"]=="initialize" {
                return ([("mcp-session-id","session")],Json(json!({"jsonrpc":"2.0","id":msg["id"],"result":{"protocolVersion":VERSION,"capabilities":{"tools":{}}}}))).into_response()
            }
            assert_eq!(headers["mcp-session-id"],"session");
            if msg["method"]=="notifications/initialized"{return StatusCode::ACCEPTED.into_response()}
            assert_eq!(msg["method"],"tools/list");
            let tool=|name:&str|json!({"name":name,"inputSchema":closed(),"outputSchema":closed()});
            let page=if msg["params"]["cursor"].is_null(){
                let mut issue=tool("get_issue");
                issue["inputSchema"]["properties"]["id"]=json!({"type":"string"});
                let mut edit=tool("edited");
                edit["inputSchema"]["properties"]["id"]=json!({"type":"integer","maximum":if mode==0 {10}else{20}});
                json!({"tools":[issue,edit],"nextCursor":"two"})
            }else{
                assert_eq!(msg["params"]["cursor"],"two");
                if mode==2 { return StatusCode::SERVICE_UNAVAILABLE.into_response() }
                json!({"tools":[{"name":"unsupported","inputSchema":closed()},tool(if mode==0{"removed"}else{"added"})]})
            };
            Json(json!({"jsonrpc":"2.0","id":msg["id"],"result":page})).into_response()
        }
    }));
    let socket = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let e = EgressClient::loopback_for_test(&format!("http://{}", socket.local_addr()?))?;
    tokio::spawn(async move { axum::serve(socket, app).await.unwrap() });
    let url = url::Url::parse("https://mcp.linear.app/mcp")?;
    let blank = || Inventory::new("mcp", url.to_string(), "team/read".into());
    let mut first = blank();
    mcp(&mut first, &e, &url, Some("fixture")).await?;
    assert!(first.complete);
    assert_eq!(first.operations.len(), 4);
    assert!(
        first.operations["unsupported"]
            .unsupported_reason
            .as_ref()
            .unwrap()
            .contains("missing output schema")
    );
    let dir = tempfile::tempdir()?;
    let inventory = dir.path().join("first");
    let reviewed = dir.path().join("reviewed");
    let curated = Path::new(env!("CARGO_MANIFEST_DIR")).join("packs/linear");
    first.save(&inventory)?;
    review(
        &inventory,
        "get_issue",
        Some(&curated.join("linear.issue.read.v3.json")),
        &reviewed,
    )?;
    let selected = Inventory::load(&reviewed)?;
    let output = dir.path().join("linear");
    publish(&reviewed, "linear".into(), 1, &curated, &output, None, None).await?;
    let bundle = signet_core::packs::Bundle::from_dir(&output)?;
    assert_eq!(bundle.manifests.len(), 1);
    bundle.verify(None, true, None).await?;
    revision.store(1, Ordering::SeqCst);
    let mut second = blank();
    mcp(&mut second, &e, &url, Some("fixture")).await?;
    let compared = compare(&selected, second)?;
    let changes = compared.changes.as_ref().unwrap();
    assert_eq!(changes.added, ["added"]);
    assert_eq!(changes.changed, ["edited"]);
    assert_eq!(changes.removed, ["removed"]);
    assert_eq!(
        compared.operations["get_issue"].review,
        selected.operations["get_issue"].review
    );
    let mut changed = blank();
    mcp(&mut changed, &e, &url, Some("fixture")).await?;
    changed
        .operations
        .get_mut("get_issue")
        .unwrap()
        .contract_sha256 = sha256_hex(b"changed provider contract");
    let changed = compare(&selected, changed)?;
    let stale = dir.path().join("stale");
    changed.save(&stale)?;
    assert!(
        publish(
            &stale,
            "linear".into(),
            2,
            &curated,
            &dir.path().join("stale-pack"),
            None,
            None
        )
        .await
        .is_err()
    );
    revision.store(2, Ordering::SeqCst);
    let mut partial = blank();
    assert!(mcp(&mut partial, &e, &url, Some("fixture")).await.is_err());
    assert!(!partial.complete && partial.operations.len() == 2);
    assert!(compare(&selected, partial).is_err());
    Ok(())
}

#[test]
fn openapi_referenced_contracts_change_only_affected_reviews() -> Result<()> {
    let mut spec: Value = serde_json::from_str(include_str!(
        "../../../tests/fixtures/import/github-issue.json"
    ))?;
    let path = "/repos/{owner}/{repo}/issues/{issue_number}";
    spec["paths"][path]["get"]["responses"] = json!({"200":{"content":{"application/json":{"schema":{"type":"object","properties":{"id":{"type":"integer"}}}}}}});
    spec["paths"]["/status"] = json!({"head":{}});
    let inventory = |spec: &Value| -> Result<Inventory> {
        let mut inv = Inventory::new("openapi", "fixture.json".into(), "public".into());
        openapi(&mut inv, spec)?;
        Ok(inv)
    };
    let first = inventory(&spec)?;
    assert!(
        first.operations["HEAD /status"]
            .unsupported_reason
            .is_some()
    );
    let draft = first.operations["issues/get"].draft.as_ref().unwrap();
    assert_eq!(
        draft["source_output_schemas"]["200"]["properties"]["id"]["type"],
        "integer"
    );
    assert_eq!(
        draft["input_schema"]["properties"]["issue_number"]["type"],
        "integer"
    );
    spec["components"]["parameters"]["issue-number"]["schema"]["maximum"] = json!(99);
    let mut next = inventory(&spec)?;
    next.auth_context = "different".into();
    assert!(compare(&first, next).is_err());
    assert_eq!(
        compare(&first, inventory(&spec)?)?.changes.unwrap().changed,
        ["issues/get"]
    );
    Ok(())
}

#[test]
fn pack_build_reproduces_the_catalog_index() -> Result<()> {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("packs/slack");
    let before = std::fs::read(dir.join("pack.json"))?;
    pack_tools::build(&pack_tools::BuildArgs {
        dir: dir.clone(),
        pack_id: "slack".to_owned(),
        version: 1,
    })?;
    let after = std::fs::read(dir.join("pack.json"))?;
    assert_eq!(
        before, after,
        "pack build must be deterministic for a curated pack"
    );
    Ok(())
}

#[tokio::test]
async fn generated_fixture_skeletons_pass_their_own_conformance() -> Result<()> {
    let packs: &[(&str, &str)] = &[
        ("linear", "packs/linear"),
        ("github", "tests/fixtures/packs/github"),
        ("stripe", "tests/fixtures/packs/stripe"),
        ("slack", "packs/slack"),
    ];
    for (pack_id, dir) in packs {
        let pack_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(dir);
        let out = std::env::temp_dir().join(format!(
            "signet-generated-{}-{}.json",
            pack_id,
            signet_core::identity::nonce()
        ));
        pack_tools::fixtures(&pack_tools::FixturesArgs {
            pack: pack_dir.clone(),
            out: out.clone(),
        })?;
        let report = signet_core::verify::verify_pack(&pack_dir, &out).await?;
        let _ = std::fs::remove_file(&out);
        assert_eq!(
            report.status,
            "pass",
            "{pack_id} generated fixtures failed: {}",
            serde_json::to_string_pretty(&report)?
        );
    }
    Ok(())
}

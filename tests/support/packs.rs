use super::*;
use signet_core::packs::Entry;
use std::collections::BTreeMap;

fn manifest(op: &str) -> Value {
    let mut m: Value = serde_json::from_str(include_str!(
        "../../tests/fixtures/packs/github/github.issue.read.v1.json"
    ))
    .unwrap();
    m["operation"] = json!(op);
    m
}
async fn bundle(signer: &LocalIdentity, version: u32, docs: Vec<Value>) -> Result<Value> {
    let mut entries = Vec::new();
    let mut manifests = BTreeMap::new();
    for m in docs {
        let entry = Entry::from_manifest(&serde_json::to_vec(&m)?)?;
        manifests.insert(entry.file.clone(), m);
        entries.push(entry);
    }
    let index=signer.sign_agent_card(json!({"pack_id":"reviewed","version":version,"operations":entries,"publisher_did":signer.did})).await?;
    Ok(json!({"index":index,"manifests":manifests}))
}

async fn catalog(
    http: &reqwest::Client,
    base: &str,
    bob: &LocalIdentity,
    alice: &LocalIdentity,
) -> Result<Vec<String>> {
    let rpc = json!({"jsonrpc":"2.0","id":identity::nonce(),"method":"GetExtendedAgentCard"});
    let raw = serde_json::to_vec(&rpc)?;
    let (status, res) = send_a2a_rpc(http, base, bob, &alice.did, &rpc, REQUEST_PROOF_TYP).await?;
    assert_eq!(status, StatusCode::OK, "{res}");
    Ok(signet_core::discovery::verify_card(
        &res["result"],
        &identity::validate_history(&alice.did, &alice.history)?,
        &bob.did,
        &identity::sha256_hex(&raw),
    )?
    .iter()
    .map(|e| e["op"].as_str().unwrap().to_owned())
    .collect())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn signed_offline_and_live_pack_install_during_authorized_dispatch() -> Result<()> {
    let root = tempdir()?;
    let wd = root.path().join("wallet");
    let w = init_empty_wallet_dir(&wd, "https://alice.example", false).await?;
    let publisher = LocalIdentity::create("https://publisher.example", false).await?;
    let bob = LocalIdentity::create("https://bob.example", false).await?;
    let mirror = root.path().join("mirror");
    std::fs::create_dir(&mirror)?;
    write_mirror(&mirror, &publisher.did, &publisher.history)?;
    write_mirror(&mirror, &bob.did, &bob.history)?;
    let primary = "github.issue.read.v1";
    let first = bundle(
        &publisher,
        1,
        vec![manifest(primary), manifest("github.extra.read.v1")],
    )
    .await?;
    let dir = root.path().join("pack");
    std::fs::create_dir(&dir)?;
    for (file, doc) in first["manifests"].as_object().unwrap() {
        std::fs::write(dir.join(file), serde_json::to_vec(doc)?)?;
    }
    std::fs::write(dir.join("pack.json"), serde_json::to_vec(&first["index"])?)?;
    let passfile = root.path().join("pass");
    transfer::private_write(&passfile, b"test-passphrase-15chars", false)?;
    let install = || {
        Command::new(env!("CARGO_BIN_EXE_signet"))
            .arg("--dir")
            .arg(&wd)
            .arg("--passphrase-file")
            .arg(&passfile)
            .args(["pack", "add"])
            .arg(&dir)
            .arg("--publisher")
            .arg(&publisher.did)
            .arg("--history-dir")
            .arg(&mirror)
            .output()
    };
    for _ in 0..2 {
        let result = install()?;
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
    }
    let started = Arc::new(tokio::sync::Notify::new());
    let proceed = Arc::new(tokio::sync::Notify::new());
    let (in_call, release) = (started.clone(), proceed.clone());
    let upstream = Router::new().route(
        "/repos/acme/project/issues/7",
        get(move || {
            let (started, proceed) = (in_call.clone(), release.clone());
            async move {
                started.notify_one();
                proceed.notified().await;
                Json(json!({"state":"open"}))
            }
        }),
    );
    let socket = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let egress = EgressClient::loopback_for_test(&format!("http://{}", socket.local_addr()?))?;
    tokio::spawn(async move { axum::serve(socket, upstream).await.unwrap() });
    let collector = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let endpoint = format!("http://{}/v1/logs", collector.local_addr()?);
    let (record_tx, mut record_rx) = tokio::sync::mpsc::unbounded_channel();
    let receiver = Router::new().route(
        "/v1/logs",
        post(move |Json(body): Json<Value>| {
            let record_tx = record_tx.clone();
            async move {
                for log in body["resourceLogs"][0]["scopeLogs"][0]["logRecords"]
                    .as_array()
                    .unwrap()
                {
                    if log["eventName"] == "pack.installed" {
                        record_tx.send(log.clone()).unwrap();
                    }
                }
                StatusCode::OK
            }
        }),
    );
    tokio::spawn(async move { axum::serve(collector, receiver).await.unwrap() });
    let service = runtime::open_with_config(
        &wd,
        pass(),
        RuntimeConfig {
            history_dir: Some(mirror.clone()),
            otel: Some(signet_core::telemetry::OtelConfig {
                logs_endpoint: Some(endpoint),
                ..Default::default()
            }),
            egress,
            ..Default::default()
        },
    )
    .await?;
    browser_connect(&service, &bob, "https://app.example", "test").await?;
    let base = format!("http://{}", spawn_public_a2a(service.clone()).await?);
    let owner = format!("http://{}/api/v1", spawn_owner_api(service.clone()).await?);
    let http = reqwest::Client::new();
    assert!(service.list_grants().await?.is_empty());
    assert!(catalog(&http, &base, &bob, &w).await?.is_empty());
    service.connect_account("github".into(),serde_json::from_value(json!({"type":"http_auth","provider":"github","origin":"https://api.github.com","auth":{"scheme":"bearer","token":"fixture"}}))?).await?;
    let args = json!({"owner":"acme","repo":"project","issue":7});
    let grant = service
        .create_grant(&serde_json::from_value(json!({
        "agent_did":bob.did,"credential_handle":"github","op":primary,"target":args,"limit_calls":2,"budget_max":null,
        "expires_at":identity::now()+300,"step_up":false}))?)
        .await?;
    let pin = grant.manifest_sha256.clone();
    let upgraded = "github.issue.read.v2";
    let v2 = bundle(
        &publisher,
        2,
        vec![manifest(upgraded), manifest("github.extra.read.v2")],
    )
    .await?;
    let request = |v: &Value| json!({"bundle":v,"expected_publisher":publisher.did});
    let post = |v: &Value| {
        http.post(format!("{owner}/packs"))
            .bearer_auth(&service.owner_token)
            .json(&request(v))
    };
    assert_eq!(
        http.post(format!("{owner}/packs"))
            .json(&request(&v2))
            .send()
            .await?
            .status(),
        StatusCode::UNAUTHORIZED
    );
    let old = service.registry();
    let call = json!({"jsonrpc":"2.0","id":"read","method":"SendMessage","params":{"message":{"role":"ROLE_USER","messageId":"read","parts":[{"data":{
        "wallet_did":w.did,"action":"invoke","op":primary,"grant_id":grant.id,"request_id":"read","args":args}}]}}});
    let read = send_a2a_rpc(&http, &base, &bob, &w.did, &call, REQUEST_PROOF_TYP);
    let install_during_dispatch = async {
        tokio::time::timeout(std::time::Duration::from_secs(10), started.notified()).await?;
        // Only the pack route accepts a body larger than 64 KiB.
        let mut padded = serde_json::to_vec(&request(&v2))?;
        padded.resize(70 * 1024, b' ');
        let res = http
            .post(format!("{owner}/packs"))
            .bearer_auth(&service.owner_token)
            .header("content-type", "application/json")
            .body(padded.clone())
            .send()
            .await?;
        assert_eq!(res.status(), StatusCode::OK, "{}", res.text().await?);
        proceed.notify_one();
        let other = http
            .post(format!("{owner}/authorization/prepare"))
            .bearer_auth(&service.owner_token)
            .header("content-type", "application/json")
            .body(padded)
            .send()
            .await?;
        assert_eq!(other.status(), StatusCode::PAYLOAD_TOO_LARGE);
        Ok::<_, anyhow::Error>(())
    };
    let ((status, reply), ()) = tokio::try_join!(read, install_during_dispatch)?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        reply["result"]["task"]["status"]["state"], STATE_COMPLETED,
        "{reply}"
    );
    assert!(old.get(upgraded).is_err());
    assert!(service.registry().get(upgraded).is_ok());
    assert_eq!(service.list_grants().await?[0].manifest_sha256, pin);
    assert_eq!(catalog(&http, &base, &bob, &w).await?, [primary]);
    http.put(format!("{owner}/agents/{}/operation-listings", bob.did))
        .bearer_auth(&service.owner_token)
        .json(&json!({"operations":[upgraded]}))
        .send()
        .await?
        .error_for_status()?;
    assert!(
        catalog(&http, &base, &bob, &w)
            .await?
            .contains(&upgraded.to_owned())
    );
    let ops = http
        .get(format!("{owner}/packs"))
        .bearer_auth(&service.owner_token)
        .send()
        .await?
        .json::<Value>()
        .await?;
    assert_eq!(ops["packs"][0]["version"], 2);
    assert_eq!(ops["packs"][0]["operations"][0], upgraded);
    let events = http
        .get(format!("{owner}/events/recent"))
        .bearer_auth(&service.owner_token)
        .send()
        .await?
        .json::<Value>()
        .await?;
    let event = events["events"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["event_type"] == "pack.installed")
        .unwrap();
    assert_eq!(event["publisher_did"], publisher.did);
    assert_eq!(event["pack_sha256"], ops["packs"][0]["pack_sha256"]);
    assert_eq!(event["pack_id"], "reviewed");
    service.telemetry.flush().await;
    let record = tokio::time::timeout(std::time::Duration::from_secs(2), record_rx.recv())
        .await?
        .unwrap();
    assert_eq!(record["traceId"], event["trace_id"]);
    for key in ["pack_id", "pack_sha256", "publisher_did"] {
        let name = format!("signet.{key}");
        assert!(
            record["attributes"]
                .as_array()
                .unwrap()
                .iter()
                .any(|attr| attr["key"] == name && attr["value"]["stringValue"] == event[key])
        );
    }
    let wrong = serde_json::from_value::<signet_core::packs::Bundle>(v2.clone())?;
    assert!(
        wrong
            .verify(Some(&bob.did), true, Some(&mirror))
            .await
            .is_err()
    );
    let mut unsigned = v2.clone();
    unsigned["index"]
        .as_object_mut()
        .unwrap()
        .remove("signatures");
    unsigned["index"]["publisher_did"] = Value::Null;
    let parse_unsigned = || serde_json::from_value::<signet_core::packs::Bundle>(unsigned.clone());
    assert!(parse_unsigned()?.verify(None, false, None).await.is_err());
    let downgrade = parse_unsigned()?.verify(None, true, None).await?;
    assert!(
        service
            .clone()
            .install_pack(
                downgrade,
                signet_core::telemetry::TraceContext::from_traceparent(None)
            )
            .await
            .is_err()
    );
    let mut tampered = v2.clone();
    tampered["index"]["version"] = json!(3);
    assert_eq!(
        post(&tampered).send().await?.status(),
        StatusCode::BAD_REQUEST
    );
    let mut tampered = v2.clone();
    tampered["manifests"][format!("{upgraded}.json")]["description"] = json!("other");
    assert_eq!(
        post(&tampered).send().await?.status(),
        StatusCode::BAD_REQUEST
    );
    let oversized = http
        .post(format!("{owner}/packs"))
        .bearer_auth(&service.owner_token)
        .header("content-type", "application/json")
        .body(vec![32; 1024 * 1024 + 1])
        .send()
        .await?;
    assert_eq!(oversized.status(), StatusCode::PAYLOAD_TOO_LARGE);
    let mut conflict = manifest(upgraded);
    conflict["description"] = json!("changed");
    let new = "github.never.installed.v1";
    let rejected = bundle(&publisher, 3, vec![manifest(new), conflict]).await?;
    assert_eq!(post(&rejected).send().await?.status(), StatusCode::CONFLICT);
    assert!(service.registry().get(new).is_err());
    service.release_instance_lock();
    let reopened = runtime::open(&wd, pass(), Some(mirror)).await?;
    assert!(reopened.registry().get(new).is_err());
    assert_eq!(reopened.list_packs().await?[0]["version"], 2);
    assert_eq!(reopened.list_grants().await?[0].manifest_sha256, pin);
    reopened.release_instance_lock();
    let backup = root.path().join("backup");
    transfer::export(&wd, &backup, &pass(), false).await?;
    let destination = root.path().join("restored");
    transfer::restore(&destination, &backup, &pass(), false).await?;
    let restored = runtime::open(&destination, pass(), None).await?;
    assert_eq!(restored.list_packs().await?, reopened.list_packs().await?);
    assert!(restored.registry().get(upgraded).is_ok());
    assert!(restored.list_grants().await?.iter().all(|g| g.revoked));
    Ok(())
}

#[tokio::test]
async fn pack_and_wallet_capacity_is_atomic_and_idempotent() -> Result<()> {
    use signet_core::{packs::Bundle, policy::SqlitePolicyStore};
    let root = tempdir()?;
    let store = SqlitePolicyStore::open(
        &root.path().join("policy.sqlite"),
        "wallet".into(),
        "scid".into(),
        None,
    )
    .await?;
    let make = |start: usize, len: usize| -> Result<Bundle> {
        let mut operations = Vec::new();
        let mut manifests = BTreeMap::new();
        for n in start..start + len {
            let m = manifest(&format!("example.read{n}.v1"));
            let entry = Entry::from_manifest(&serde_json::to_vec(&m)?)?;
            manifests.insert(entry.file.clone(), m);
            operations.push(entry);
        }
        Ok(Bundle {
            index: json!({"pack_id":format!("set-{start}"),"version":1,"operations":operations}),
            manifests,
        })
    };
    assert!(make(0, 33)?.verify(None, true, None).await.is_err());
    for start in [0, 32, 64, 96] {
        store
            .install_pack(make(start, 32)?.verify(None, true, None).await?, None)
            .await?;
    }
    store
        .install_pack(make(96, 32)?.verify(None, true, None).await?, None)
        .await?;
    assert!(
        store
            .install_pack(make(128, 1)?.verify(None, true, None).await?, None)
            .await
            .is_err()
    );
    assert!(
        store
            .install_manifest(&serde_json::to_vec(&manifest("extra.read.v1"))?)
            .await
            .is_err()
    );
    assert_eq!(store.list_packs().await?.len(), 4);
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM manifests")
            .fetch_one(&store.pool)
            .await?,
        128
    );
    Ok(())
}

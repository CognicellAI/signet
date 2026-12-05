use super::*;
use signet_core::policy::SqlitePolicyStore;
use signet_core::providers::declarative::ReadManifest;
use zeroize::Zeroizing;

const MANIFEST: &str = include_str!("../../examples/github-issue-state/manifest.json");
const OP: &str = "github.issue.state.v1";

struct ReadCase {
    owner: String,
    repo: String,
    issue: u64,
    token: Zeroizing<String>,
    egress: EgressClient,
}

/// The same connected DID, owner approval and signed JSON-RPC path run against both upstreams.
async fn exercise(case: ReadCase) -> Result<String> {
    let dir = tempdir()?;
    let mirror = dir.path().join("mirror");
    std::fs::create_dir(&mirror)?;
    let wdir = dir.path().join("wallet");
    let phrase = SecretString::from(identity::nonce());
    let alice = init_wallet_dir_with_pass(&wdir, "https://alice.example", false, &phrase).await?;
    let bob = LocalIdentity::create("https://bob.example/issues", false).await?;
    write_mirror(&mirror, &bob.did, &bob.history)?;
    let store = SqlitePolicyStore::open(
        &wdir.join("policy.sqlite"),
        alice.did.clone(),
        alice.scid()?,
        None,
    )
    .await?;
    let manifest = ReadManifest::parse(MANIFEST.as_bytes())?;
    let pin = store.install_read_manifest(&manifest).await?;
    assert_eq!(pin, store.install_read_manifest(&manifest).await?);
    let changed = ReadManifest::parse(MANIFEST.replace("/issues/", "/pulls/").as_bytes())?;
    assert!(store.install_read_manifest(&changed).await.is_err());
    store.pool.close().await;

    let svc = runtime::open_with_config(
        &wdir,
        phrase,
        RuntimeConfig {
            history_dir: Some(mirror),
            egress: case.egress,
            ..RuntimeConfig::default()
        },
    )
    .await?;
    svc.connect_account(
        "alice-reader".into(),
        Credential::HttpBearer {
            origin: "https://api.github.com".into(),
            token: case.token,
        },
    )
    .await?;
    browser_connect(&svc, &bob, "https://app.bob.example", "alice").await?;
    let owner_url = format!(
        "http://{}/api/v1/grants",
        spawn_owner_api(svc.clone()).await?
    );
    let args = json!({"owner": case.owner, "repo":case.repo, "issue_number":case.issue});
    let client = reqwest::Client::new();
    let grant: Value = client
        .post(owner_url)
        .bearer_auth(&svc.owner_token)
        .json(
            &json!({"agent_did":bob.did, "credential_handle":"alice-reader", "op":OP, "target":args,
            "limit_calls":1, "expires_at":identity::now()+300, "step_up":false, "approval_ttl":60}),
        )
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    let gid = grant["id"].as_str().expect("owner grant id");
    let base = format!("http://{}", spawn_public_a2a(svc.clone()).await?);
    let request = |id: &str, issue: u64| {
        let mut target = args.clone();
        target["issue_number"] = json!(issue);
        json!({"jsonrpc":"2.0","id":id,"method":"SendMessage","params":{"message":{
            "messageId":id, "role":"ROLE_USER","parts":[{"data":{"wallet_did":alice.did,
            "request_id":id,"action":"invoke","op":OP,"grant_id":gid,"args":target}}]}}})
    };
    let invoke = async |rpc: &Value| {
        send_a2a_rpc(&client, &base, &bob, &alice.did, rpc, REQUEST_PROOF_TYP).await
    };
    let (outside, _) = invoke(&request("issue-other", case.issue + 1)).await?;
    assert_eq!(outside, StatusCode::FORBIDDEN);
    let rpc = request("issue-authorized", case.issue);
    let (status, reply) = invoke(&rpc).await?;
    assert_eq!(status, StatusCode::OK);
    let task = &reply["result"]["task"];
    assert_eq!(task["status"]["state"], STATE_COMPLETED);
    let output = &task["artifacts"][0]["parts"][0]["data"];
    let state = output["state"].as_str().expect("projected issue state");
    assert!(matches!(state, "open" | "closed"));
    assert_eq!(output, &json!({"state":state}));
    let (_, retry) = invoke(&rpc).await?;
    assert_eq!(retry["result"]["task"]["id"], task["id"]);
    let (spent, _) = invoke(&request("issue-spent", case.issue)).await?;
    assert_eq!(spent, StatusCode::FORBIDDEN);
    assert_eq!(svc.list_grants().await?[0].used_calls, 1);
    Ok(state.into())
}

#[tokio::test]
async fn imported_issue_state_one_scoped_read() -> Result<()> {
    let calls = Arc::new(AtomicUsize::new(0));
    let count = calls.clone();
    let app =
        Router::new().fallback(
            move |headers: axum::http::HeaderMap,
                  uri: axum::http::Uri,
                  method: axum::http::Method| async move {
                count.fetch_add(1, Ordering::SeqCst);
                assert_eq!(method, axum::http::Method::GET);
                assert_eq!(uri.to_string(), "/repos/alice/finance/issues/42");
                assert_eq!(headers["authorization"], "Bearer read-fixture");
                Json(json!({"state":"closed", "title":"private-title", "body":"private-body"}))
            },
        );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let state = exercise(ReadCase {
        owner: "alice".into(),
        repo: "finance".into(),
        issue: 42,
        token: Zeroizing::new("read-fixture".into()),
        egress: EgressClient::loopback_for_test(&format!("http://{addr}"))?,
    })
    .await?;
    assert_eq!(state, "closed");
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    Ok(())
}

#[tokio::test]
#[ignore = "requires an explicitly selected private issue and GitHub credential"]
async fn live_imported_issue_state() -> Result<()> {
    let token = Zeroizing::new(std::env::var("SIGNET_GITHUB_TOKEN")?);
    let state = exercise(ReadCase {
        owner: std::env::var("SIGNET_GITHUB_OWNER")?,
        repo: std::env::var("SIGNET_GITHUB_REPO")?,
        issue: std::env::var("SIGNET_GITHUB_ISSUE")?.parse()?,
        token,
        egress: EgressClient::hardened()?,
    })
    .await?;
    println!("Live projected issue state: {state}");
    Ok(())
}

#[tokio::test]
async fn manifest_integrity_and_credential_origin() -> Result<()> {
    use signet_core::custody::{CustodyBackend, LocalCustody};
    use signet_core::providers::CapabilityAdapter;

    let manifest = ReadManifest::parse(MANIFEST.as_bytes())?;
    let target = json!({"owner":"alice","repo":"finance","issue_number":42});
    for invalid in ["..", "two/parts", "alice%2Fother", "alice?token=x"] {
        let mut args = target.clone();
        args["repo"] = json!(invalid);
        assert!(manifest.validate_args(&args).is_err());
    }
    let mut extra = target.clone();
    extra["headers"] = json!({});
    assert!(manifest.validate_args(&extra).is_err());

    let dir = tempdir()?;
    let store = SqlitePolicyStore::open(
        &dir.path().join("policy.sqlite"),
        "did:example:alice".into(),
        "scid".into(),
        None,
    )
    .await?;
    store.install_read_manifest(&manifest).await?;
    sqlx::query("UPDATE read_manifests SET document=?")
        .bind(MANIFEST.replace("/issues/", "/pulls/"))
        .execute(&store.pool)
        .await?;
    assert!(store.capability_registry().await.is_err());

    let mut vault = Vault::default();
    vault.insert(
        "alice".into(),
        Credential::HttpBearer {
            origin: "https://api.github.com".into(),
            token: Zeroizing::new("fixture".into()),
        },
    )?;
    let custody = LocalCustody::new(dir.path().join("wallet.age"), pass(), vault);
    let mut request = reqwest::Client::new().get("https://example.org/").build()?;
    assert!(
        custody
            .inject_bearer("alice", "https://api.github.com", &mut request)
            .await
            .is_err()
    );
    assert!(!request.headers().contains_key("authorization"));
    Ok(())
}

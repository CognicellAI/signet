use super::*;
use axum::{Form, http::HeaderMap};
use signet_core::{
    http_auth::HttpAuthScheme,
    policy::SqlitePolicyStore,
    providers::{CapabilityAdapter, declarative::DeclarativeAdapter},
};
use std::{collections::HashMap, io::Write, process::Stdio};

const COMMENT_DOC: &str =
    include_str!("../../tests/fixtures/packs/github/github.issue.comment.v1.json");

async fn mock(app: Router) -> Result<EgressClient> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let origin = format!("http://{}", listener.local_addr()?);
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    EgressClient::loopback_for_test(&origin)
}
async fn install(dir: &Path, w: &LocalIdentity, raw: &[u8]) -> Result<String> {
    let db =
        SqlitePolicyStore::open(&dir.join("policy.sqlite"), w.did.clone(), w.scid()?, None).await?;
    let digest = db.install_manifest(raw).await?;
    db.pool.close().await;
    Ok(digest)
}
fn setup_credential(scheme: Value) -> Result<Credential> {
    Ok(serde_json::from_value(
        json!({"type":"http_auth","provider":"github","origin":"https://api.github.com","auth":scheme}),
    )?)
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn signed_bridge_approval_budget_preflight_digest_and_transfer() -> Result<()> {
    let dir = tempdir()?;
    let wd = dir.path().join("wallet");
    let bd = dir.path().join("agent");
    let mirror = dir.path().join("mirror");
    std::fs::create_dir(&mirror)?;
    let w = init_empty_wallet_dir(&wd, "https://alice.example", false).await?;
    let b = init_empty_wallet_dir(&bd, "https://bob.example", false).await?;
    write_mirror(&mirror, &b.did, &b.history)?;
    let mut m: Value = serde_json::from_str(COMMENT_DOC)?;
    // Model an upstream that charges units per comment and verifies them before posting.
    m["input_schema"]["properties"]["units"] = json!({"type":"integer","minimum":1,"maximum":30});
    m["input_schema"]["required"]
        .as_array_mut()
        .unwrap()
        .push(json!("units"));
    m["param_bindings"]["units"] = json!({"in":"query"});
    m["budget_field"] = json!("units");
    m["budget_unit"] = json!("units");
    m["preflight"] = json!({"method":"GET","path":"/capacity","assertions":[{"pointer":"/available","op":"gte","arg":"units"}]});
    let bytes = serde_json::to_vec(&m)?;
    let digest = install(&wd, &w, &bytes).await?;
    assert_eq!(
        digest,
        install(&wd, &w, &serde_json::to_vec_pretty(&m)?).await?
    );
    let count = Arc::new(AtomicUsize::new(0));
    let n = count.clone();
    let e=mock(Router::new().route("/capacity",get(||async{Json(json!({"available":4}))})).route("/repos/acme/app/issues/42/comments",post(move |h:HeaderMap,Json(body):Json<Value>|async move{
        assert_eq!(h["authorization"],"Bearer private");assert_eq!(body,json!({"body":"check"}));n.fetch_add(1,Ordering::SeqCst);
        (StatusCode::CREATED,Json(json!({"id":7,"html_url":"https://example.org/comment/7","secret":"do not copy"})))
    }))).await?;
    let svc = runtime::open_with_config(
        &wd,
        pass(),
        RuntimeConfig {
            history_dir: Some(mirror),
            egress: e,
            ..Default::default()
        },
    )
    .await?;
    svc.connect_account(
        "alice".into(),
        setup_credential(json!({"scheme":"bearer","token":"private"}))?,
    )
    .await?;
    browser_connect(&svc, &b, "https://bob.example", "test").await?;
    let target = json!({"owner":"acme","repo":"app","issue":42});
    svc.store.publish_policy("units",Some("rev1"),r#"@effect("step_up")
        forbid(principal,action,resource) when { context.cost.amount > 3 && !context.approved_step_ups.contains("units@rev1") };"#,true).await?;
    let grant=svc.create_grant(&serde_json::from_value(json!({"agent_did":b.did,"credential_handle":"alice","op":COMMENT,"target":target,"limit_calls":10,"budget_max":8,"step_up":false,"expires_at":identity::now()+600}))?).await?;
    assert_eq!(grant.manifest_sha256.as_deref(), Some(digest.as_str()));
    let base = format!("http://{}", spawn_public_a2a(svc.clone()).await?);
    let client = reqwest::Client::new();
    let args = json!({"owner":"acme","repo":"app","issue":42,"body":"check","units":4});
    let invoke = |rid: &str, args: Value| json!({"jsonrpc":"2.0","id":rid,"method":"SendMessage","params":{"message":{"role":"ROLE_USER","messageId":rid,"parts":[{"data":{"wallet_did":w.did,"request_id":rid,"grant_id":grant.id,"op":COMMENT,"action":"invoke","args":args}}]}}});
    let (_, r) = send_a2a_rpc(
        &client,
        &base,
        &b,
        &w.did,
        &invoke("first", args.clone()),
        REQUEST_PROOF_TYP,
    )
    .await?;
    let task = &r["result"]["task"];
    assert_eq!(task["status"]["state"], STATE_AUTH_REQUIRED);
    assert_eq!(count.load(Ordering::SeqCst), 0);
    let result = svc
        .approve_task(
            task["id"].as_str().unwrap(),
            serde_json::from_value(json!({}))?,
        )
        .await?;
    assert_eq!(
        result.artifact,
        Some(json!({"comment_id":7,"url":"https://example.org/comment/7"}))
    );
    let mut small = args.clone();
    small["units"] = json!(1);
    let frame = json!({"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":COMMENT,"arguments":{"request_id":"bridge-1","args":small}}});
    let passfile = dir.path().join("pass");
    transfer::private_write(&passfile, b"test-passphrase-15chars", false)?;
    let file = wd.join("manifests").join(format!("{digest}.json"));
    let mut child = Command::new(env!("CARGO_BIN_EXE_signet-mcp-bridge"))
        .arg("--dir")
        .arg(&bd)
        .arg("--passphrase-file")
        .arg(&passfile)
        .arg("--wallet")
        .arg(&w.did)
        .arg("--endpoint")
        .arg(format!("{base}/a2a"))
        .arg("--manifest")
        .arg(&file)
        .arg("--grant")
        .arg(&grant.id)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()?;
    writeln!(child.stdin.take().unwrap(), "{frame}")?;
    let out = child.wait_with_output()?;
    assert!(out.status.success());
    let msg: Value = serde_json::from_slice(&out.stdout)?;
    assert_eq!(msg["result"]["structuredContent"]["state"], STATE_COMPLETED);
    assert_eq!(count.load(Ordering::SeqCst), 2);
    let (_, r) = send_a2a_rpc(
        &client,
        &base,
        &b,
        &w.did,
        &invoke("over-budget", args.clone()),
        REQUEST_PROOF_TYP,
    )
    .await?;
    assert_ne!(r["result"]["task"]["status"]["state"], STATE_COMPLETED);
    m["path_template"] = json!("/other/{owner}/{repo}/{issue}");
    std::fs::write(&file, serde_json::to_vec(&m)?)?;
    let (_, r) = send_a2a_rpc(
        &client,
        &base,
        &b,
        &w.did,
        &invoke("drift", small.clone()),
        REQUEST_PROOF_TYP,
    )
    .await?;
    assert_ne!(r["result"]["task"]["status"]["state"], STATE_COMPLETED);
    assert_eq!(count.load(Ordering::SeqCst), 2);
    std::fs::write(&file, &bytes)?;
    let db =
        SqlitePolicyStore::open(&wd.join("policy.sqlite"), w.did.clone(), w.scid()?, None).await?;
    for (table, sql, key) in [
        (
            "grants",
            "UPDATE grants SET manifest_sha256=? WHERE id=?",
            grant.id.as_str(),
        ),
        (
            "manifests",
            "UPDATE manifests SET manifest_sha256=? WHERE operation=?",
            COMMENT,
        ),
    ] {
        sqlx::query(sql)
            .bind("unreviewed")
            .bind(key)
            .execute(&db.pool)
            .await?;
        let (_, r) = send_a2a_rpc(
            &client,
            &base,
            &b,
            &w.did,
            &invoke(&format!("{table}-drift"), small.clone()),
            REQUEST_PROOF_TYP,
        )
        .await?;
        assert_ne!(r["result"]["task"]["status"]["state"], STATE_COMPLETED);
        assert_eq!(count.load(Ordering::SeqCst), 2);
        sqlx::query(sql)
            .bind(&digest)
            .bind(key)
            .execute(&db.pool)
            .await?;
    }
    db.pool.close().await;
    svc.release_instance_lock();
    let archive = dir.path().join("backup");
    transfer::export(&wd, &archive, &pass(), false).await?;
    let dest = dir.path().join("restored");
    transfer::restore(&dest, &archive, &pass(), false).await?;
    assert_eq!(
        std::fs::read(dest.join("manifests").join(format!("{digest}.json")))?,
        bytes
    );
    let s = runtime::open(&dest, pass(), None).await?;
    assert_eq!(
        s.registry().get(COMMENT)?.manifest_digest(),
        Some(digest.as_str())
    );
    assert!(s.list_grants().await?[0].revoked);
    let handoff = dir.path().join("handoff");
    transfer::export(&wd, &handoff, &pass(), true).await?;
    assert!(transfer::active(&wd).is_err());
    let moved = dir.path().join("moved");
    transfer::restore(&moved, &handoff, &pass(), true).await?;
    let resumed = runtime::open(&moved, pass(), None).await?;
    let grant = resumed.list_grants().await?.remove(0);
    assert!(!grant.revoked);
    assert_eq!(grant.manifest_sha256.as_deref(), Some(digest.as_str()));
    resumed
        .store
        .verify_dispatch_manifest(&grant, resumed.registry().get(COMMENT)?.manifest_digest())
        .await?;
    Ok(())
}
#[tokio::test]
async fn pinned_mcp_result_gate_and_preflight_block() -> Result<()> {
    let dir = tempdir()?;
    let wd = dir.path().join("wallet");
    let id = init_empty_wallet_dir(&wd, "https://alice.example", false).await?;
    install_examples(&wd, &id, &["github"]).await?;
    let svc = runtime::open(&wd, pass(), None).await?;
    svc.connect_account(
        "alice".into(),
        setup_credential(json!({"scheme":"bearer","token":"sentinel"}))?,
    )
    .await?;
    let base: Value = serde_json::from_str(COMMENT_DOC)?;
    let mut m = base.clone();
    m["transport"] = json!("mcp_http");
    m["method"] = json!("POST");
    m["tool"] = json!("post");
    m["protocol_version"] = json!("2025-11-25");
    m["path_template"] = json!("/mcp");
    m["param_bindings"] = json!({});
    m["success_status"] = json!(200);
    m["upstream_output_schema"] = json!({"type":"object","additionalProperties":false,"properties":{"id":{"type":"integer"},"html_url":{"type":"string"}},"required":["id","html_url"]});
    let args = json!({"owner":"A","repo":"R","issue":1,"body":"hello"});
    let target = json!({"owner":"A","repo":"R","issue":1});
    let data = json!({"id":1,"html_url":"https://example.org"});
    for (result, fallback, ok) in [
        (
            json!({"structuredContent":data,"content":[{"type":"text","text":"untrusted"}]}),
            false,
            true,
        ),
        (
            json!({"isError":true,"content":[{"type":"text","text":"untrusted"}]}),
            false,
            false,
        ),
        (
            json!({"structuredContent":data,"content":[{"type":"resource_link","uri":"https://example.org"}]}),
            false,
            false,
        ),
        (
            json!({"content":[{"type":"text","text":data.to_string()}]}),
            true,
            true,
        ),
        (
            json!({"content":[{"type":"text","text":data.to_string()}]}),
            false,
            false,
        ),
        (
            json!({"content":[{"type":"text","text":"not json"}]}),
            true,
            false,
        ),
        (Value::Null, false, false),
    ] {
        m["parse_text_json"] = json!(fallback);
        let a = DeclarativeAdapter::parse(&serde_json::to_vec(&m)?)?;
        let e = mock(Router::new().route(
            "/mcp",
            post(move |h: HeaderMap, Json(req): Json<Value>| async move {
                assert_eq!(h["mcp-protocol-version"], "2025-11-25");
                assert_eq!(h["authorization"], "Bearer sentinel");
                assert_eq!(req["method"], "tools/call");
                Json(if result.is_null() {
                    json!({"jsonrpc":"2.0","method":"notifications/tools/list_changed"})
                } else {
                    json!({"jsonrpc":"2.0","id":req["id"],"result":result})
                })
            }),
        ))
        .await?;
        let r = a
            .execute(
                svc.custody.as_ref(),
                &e,
                "alice",
                None,
                &target,
                &args,
                signet_core::providers::DispatchBounds {
                    remaining_seconds: 60,
                    max_response_bytes: 65536,
                },
            )
            .await;
        if ok {
            assert_eq!(
                r?.payload,
                json!({"comment_id":1,"url":"https://example.org"})
            )
        } else {
            assert!(!r.err().unwrap().to_string().contains("untrusted"))
        }
    }
    let mut m = base;
    m["preflight"] = json!({"method":"GET","path":"/check","assertions":[{"pointer":"/id","op":"exact","arg":"issue"}]});
    let a = DeclarativeAdapter::parse(&serde_json::to_vec(&m)?)?;
    let e = mock(Router::new().route("/check", get(|| async { Json(json!({"id":2})) }))).await?;
    let err = a
        .execute(
            svc.custody.as_ref(),
            &e,
            "alice",
            None,
            &target,
            &args,
            signet_core::providers::DispatchBounds {
                remaining_seconds: 60,
                max_response_bytes: 65536,
            },
        )
        .await
        .err()
        .unwrap();
    assert_eq!(
        err.downcast_ref::<signet_core::providers::ProviderStatus>()
            .unwrap()
            .0,
        409
    );
    Ok(())
}

#[tokio::test]
async fn owner_pkce_and_singleflight_refresh_persist_before_dispatch() -> Result<()> {
    use sha2::{Digest, Sha256};
    let challenge = Arc::new(Mutex::new(String::new()));
    let expected = challenge.clone();
    let redirect = Arc::new(Mutex::new(String::new()));
    let registered = redirect.clone();
    let refreshes = Arc::new(AtomicUsize::new(0));
    let n = refreshes.clone();
    let e=mock(Router::new()
        .route("/.well-known/oauth-protected-resource/api",get(||async{Json(json!({"resource":"https://api.github.com/api","authorization_servers":["https://as.example/tenant"]}))}))
        .route("/.well-known/oauth-authorization-server/tenant",get(||async{Json(json!({"issuer":"https://as.example/tenant","authorization_endpoint":"https://as.example/authorize","token_endpoint":"https://as.example/token","code_challenge_methods_supported":["S256"],"authorization_response_iss_parameter_supported":true}))}))
        .route("/token",post(move|h:HeaderMap,Form(body):Form<HashMap<String,String>>|{
            let challenge=expected.clone();let registered=registered.clone();let n=n.clone();async move{
                assert_eq!(body["resource"],"https://api.github.com/api");
                assert_eq!(h["authorization"],format!("Basic {}",base64::engine::general_purpose::STANDARD.encode("client:client-secret")));
                assert!(!body.contains_key("client_secret") && !body.contains_key("client_id"));
                Json(if body["grant_type"]=="authorization_code"{
                    if body["code"]=="compat" { assert_eq!(body["redirect_uri"],*registered.lock().await); }
                    else { assert!(!body.contains_key("redirect_uri")); }
                    assert!(matches!(body["code"].as_str(),"good"|"compat"));assert_eq!(*challenge.lock().await,B64.encode(Sha256::digest(body["code_verifier"].as_bytes())));
                    json!({"scope":"read","token_type":"bearer","access_token":"initial","expires_in":1,"refresh_token":"rotate-once"})
                }else{
                    assert_eq!(body["scope"],"read");assert_eq!(body["refresh_token"],"rotate-once");assert_eq!(n.fetch_add(1,Ordering::SeqCst),0);tokio::time::sleep(Duration::from_millis(25)).await;
                    json!({"token_type":"bearer","access_token":"rotated","expires_in":3600,"refresh_token":"next"})
                })
            }
        }))).await?;
    let dir = tempdir()?;
    let wd = dir.path().join("wallet");
    let id = init_empty_wallet_dir(&wd, "https://alice.example", false).await?;
    install_examples(&wd, &id, &["github"]).await?;
    let svc = runtime::open_with_config(
        &wd,
        pass(),
        RuntimeConfig {
            egress: e.clone(),
            ..Default::default()
        },
    )
    .await?;
    let addr = spawn_owner_api(svc.clone()).await?;
    let base = format!("http://{addr}");
    let client = reqwest::Client::new();
    *redirect.lock().await = format!("{base}/oauth/callback");
    let setup = json!({"client_auth_method":"client_secret_basic","client_secret":"client-secret","client_id":"client","issuer":"https://as.example/tenant","resource":"https://api.github.com/api","provider":"github","handle":"alice","scopes":["read","profile"]});
    assert_eq!(
        client
            .post(format!("{base}/api/v1/oauth/start"))
            .json(&setup)
            .send()
            .await?
            .status(),
        401
    );
    assert_eq!(
        client
            .get(format!("{base}/oauth/connect"))
            .bearer_auth(&svc.owner_token)
            .send()
            .await?
            .status(),
        404
    );
    assert_eq!(
        client
            .post(format!("{base}/oauth/connect"))
            .bearer_auth(&svc.owner_token)
            .send()
            .await?
            .status(),
        404
    );
    let malformed = client
        .get(format!("{base}/oauth/callback?code=private-callback-code"))
        .send()
        .await?;
    assert_eq!(malformed.status(), 400);
    assert_eq!(malformed.headers()["cache-control"], "no-store");
    assert!(!malformed.text().await?.contains("private-callback-code"));
    let start = || async {
        let r: Value = client
            .post(format!("{base}/api/v1/oauth/start"))
            .bearer_auth(&svc.owner_token)
            .json(&setup)
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;
        let url = url::Url::parse(r["authorization_url"].as_str().unwrap())?;
        let q: HashMap<_, _> = url.query_pairs().into_owned().collect();
        assert_eq!(q["code_challenge_method"], "S256");
        assert_eq!(q["resource"], "https://api.github.com/api");
        assert_eq!(q["scope"], "read profile");
        assert_eq!(q["redirect_uri"], format!("{base}/oauth/callback"));
        *challenge.lock().await = q["code_challenge"].clone();
        anyhow::Ok(q["state"].clone())
    };
    let callback = |state: String, issuer: &str| {
        client.get(
            url::Url::parse_with_params(
                &format!("{base}/oauth/callback"),
                [("code", "good"), ("state", state.as_str()), ("iss", issuer)],
            )
            .unwrap(),
        )
    };
    assert_eq!(
        callback("unsolicited".into(), "https://as.example/tenant")
            .send()
            .await?
            .status(),
        400
    );
    let refused = start().await?;
    let denial = client
        .get(url::Url::parse_with_params(
            &format!("{base}/oauth/callback"),
            [
                ("state", refused.as_str()),
                ("iss", "https://as.example/tenant"),
                ("error", "private-provider-error"),
                ("access_token", "private-callback-token"),
            ],
        )?)
        .send()
        .await?;
    assert_eq!(denial.status(), 400);
    assert_eq!(
        callback(refused.clone(), "https://as.example/tenant")
            .send()
            .await?
            .status(),
        400
    );
    let wrong = start().await?;
    assert_eq!(
        callback(wrong.clone(), "https://other.example")
            .send()
            .await?
            .status(),
        400
    );
    assert_eq!(
        callback(wrong, "https://as.example/tenant")
            .send()
            .await?
            .status(),
        400
    );
    let state = start().await?;
    assert_eq!(
        callback(state.clone(), "https://as.example/tenant")
            .header("host", "elsewhere.example")
            .send()
            .await?
            .status(),
        403
    );
    assert_eq!(
        callback(state.clone(), "https://as.example/tenant")
            .header("host", format!("localhost:{}", addr.port()))
            .send()
            .await?
            .status(),
        200
    );
    assert_eq!(
        callback(state, "https://as.example/tenant")
            .send()
            .await?
            .status(),
        400
    );
    let failed: Vec<_> = svc
        .telemetry
        .recent_events(&Default::default())
        .into_iter()
        .filter(|event| event.event_type == "account.oauth_callback_failed")
        .collect();
    for reason in [
        "host_rejected",
        "oauth_callback_malformed",
        "oauth_provider_denied",
        "oauth_state_unknown",
        "oauth_issuer_mismatch",
    ] {
        assert!(
            failed
                .iter()
                .any(|event| event.reason_code.as_deref() == Some(reason)),
            "missing {reason}"
        );
    }
    let audit = serde_json::to_string(&failed)?;
    for private in [
        &refused[..],
        "private-callback-code",
        "private-provider-error",
        "private-callback-token",
        "unsolicited",
        "https://other.example",
    ] {
        assert!(!audit.contains(private));
    }
    let mut compat = setup.clone();
    compat["oauth20_token_redirect_uri"] = json!(true);
    compat["handle"] = json!("compat-account");
    let reply: Value = client
        .post(format!("{base}/api/v1/oauth/start"))
        .bearer_auth(&svc.owner_token)
        .json(&compat)
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    let authorization = url::Url::parse(reply["authorization_url"].as_str().unwrap())?;
    let params: HashMap<_, _> = authorization.query_pairs().into_owned().collect();
    *challenge.lock().await = params["code_challenge"].clone();
    let response = url::Url::parse_with_params(
        &format!("{base}/oauth/callback"),
        [
            ("code", "compat"),
            ("state", &params["state"]),
            ("iss", "https://as.example/tenant"),
        ],
    )?;
    assert_eq!(client.get(response).send().await?.status(), 200);
    let inject = || async {
        let mut req = e.client().get("https://api.github.com/api").build()?;
        svc.custody
            .inject_http_auth("alice", "github", "oauth2", &mut req, &e)
            .await?;
        assert_eq!(req.headers()["authorization"], "Bearer rotated");
        anyhow::Ok(())
    };
    tokio::try_join!(inject(), inject())?;
    assert_eq!(refreshes.load(Ordering::SeqCst), 1);
    let mut wrong = e.client().get("https://other.example/api").build()?;
    assert!(
        svc.custody
            .inject_http_auth("alice", "github", "oauth2", &mut wrong, &e)
            .await
            .is_err()
    );
    let v = Vault::open(&wd.join("wallet.age"), &pass())?;
    let Credential::HttpAuth { auth, .. } = &v.credentials["alice"] else {
        panic!()
    };
    let HttpAuthScheme::OAuth2 { refresh_token, .. } = auth.as_ref() else {
        panic!()
    };
    assert_eq!(refresh_token.as_str(), "next");
    Ok(())
}

#[test]
fn manifest_schema_jcs_grant_bounds_and_header_validation() -> Result<()> {
    use signet_core::http_auth::{HttpAuthScheme, header};
    let pasted: HttpAuthScheme = serde_json::from_value(
        json!({"scheme":"oauth2","token_url":"https://issuer.example/token","client_id":"client","client_auth_method":"none","refresh_token":"example"}),
    )?;
    pasted.validate()?;
    assert_eq!(serde_json::to_value(pasted)?["scheme"], "oauth2");
    for name in [
        "Host",
        "Cookie",
        "Origin",
        "Content-Type",
        "Authorization",
        "X-Forwarded-Host",
        "X-HTTP-Method-Override",
    ] {
        assert!(header(name).is_err())
    }
    for (value, name, expected) in [
        (
            json!({"scheme":"basic","username":"abc","password":"def"}),
            "authorization",
            "Basic YWJjOmRlZg==",
        ),
        (
            json!({"scheme":"header_key","header_name":"x-api-key","prefix":"Key ","key":"sample"}),
            "x-api-key",
            "Key sample",
        ),
    ] {
        let auth: HttpAuthScheme = serde_json::from_value(value)?;
        auth.validate()?;
        let mut req = reqwest::Request::new(
            reqwest::Method::GET,
            url::Url::parse("https://provider.example")?,
        );
        auth.attach(&mut req)?;
        assert_eq!(req.headers()[name], expected);
        assert!(req.headers()[name].is_sensitive());
        assert!(auth.attach(&mut req).is_err());
    }
    let duplicate = COMMENT_DOC.replace("\"minLength\": 1,", "\"minLength\": 2, \"minLength\": 1,");
    assert!(DeclarativeAdapter::parse(duplicate.as_bytes()).is_err());
    assert!(
        DeclarativeAdapter::parse(
            COMMENT_DOC
                .replace("100000000", "9007199254740993")
                .as_bytes()
        )
        .is_err()
    );
    let a = DeclarativeAdapter::parse(include_bytes!(
        "../../tests/fixtures/packs/stripe/stripe.refund.create.v1.json"
    ))?;
    let args = json!({"charge":"ch_demo","amount_cents":450,"currency":"usd"});
    let target = a.invocation_target(&args)?;
    let mut wide = target.clone();
    wide["max_amount_cents"] = json!(460);
    assert!(a.validate_approval_target(&target, &wide).is_err());
    wide["max_amount_cents"] = json!(300);
    a.validate_approval_target(&target, &wide)?;
    assert_eq!(a.extract_facts(&args)?.budget_amount, 450);
    let mut m: Value = serde_json::from_str(COMMENT_DOC)?;
    m["target_matchers"] = json!([{"op":"prefix","arg":"repo","target":"repo"}]);
    assert!(DeclarativeAdapter::parse(&serde_json::to_vec(&m)?).is_err());
    let adapter = DeclarativeAdapter::parse(COMMENT_DOC.as_bytes())?;
    let args = json!({"owner":"acme","repo":"web-ui","issue":1,"body":"hello"});
    assert_eq!(
        adapter.extract_facts(&args)?.target_ref.as_deref(),
        Some("github:issue:acme/web-ui#1")
    );
    let scope = adapter.invocation_target(&args)?;
    let mut wrong = scope.clone();
    wrong["owner"] = json!("other");
    assert!(adapter.validate_approval_target(&scope, &wrong).is_err());
    Ok(())
}

#[tokio::test]
async fn signed_write_failures_charge_only_after_dispatch_and_audit_the_invocation() -> Result<()> {
    use signet_core::policy::STATE_FAILED;
    let dir = tempdir()?;
    let wd = dir.path().join("wallet");
    let mirror = dir.path().join("mirror");
    std::fs::create_dir(&mirror)?;
    let wallet = init_empty_wallet_dir(&wd, "https://alice.example", false).await?;
    let bob =
        init_empty_wallet_dir(&dir.path().join("agent"), "https://bob.example", false).await?;
    write_mirror(&mirror, &bob.did, &bob.history)?;
    let http = include_bytes!("../../tests/fixtures/packs/stripe/stripe.refund.create.v1.json");
    install(&wd, &wallet, http).await?;
    const ACK: &str = "stripe.refund.ack.v1";
    let mut ack: Value = serde_json::from_slice(http)?;
    ack["operation"] = json!(ACK);
    for key in ["output_schema", "output_projection", "success_status"] {
        ack.as_object_mut().unwrap().remove(key);
    }
    ack["response"] = json!({"body":"empty","success_status":[200]});
    install(&wd, &wallet, &serde_json::to_vec(&ack)?).await?;
    const MCP_REFUND: &str = "stripe.refund.tool.v1";
    let mut mcp: Value = serde_json::from_slice(http)?;
    for (k, v) in [
        ("operation", json!(MCP_REFUND)),
        ("transport", json!("mcp_http")),
        ("path_template", json!("/mcp")),
        ("tool", json!("refund")),
        ("protocol_version", json!("2025-11-25")),
        ("param_bindings", json!({})),
        ("preflight", Value::Null),
        ("upstream_output_schema", mcp["output_schema"].clone()),
    ] {
        mcp[k] = v;
    }
    install(&wd, &wallet, &serde_json::to_vec(&mcp)?).await?;
    const OAUTH_REFUND: &str = "stripe.refund.oauth.v1";
    let mut oauth: Value = serde_json::from_slice(http)?;
    oauth["operation"] = json!(OAUTH_REFUND);
    oauth["auth_scheme"] = json!("oauth2");
    install(&wd, &wallet, &serde_json::to_vec(&oauth)?).await?;
    let calls = Arc::new(AtomicUsize::new(0));
    let http_calls = calls.clone();
    let mcp_calls = calls.clone();
    let refresh_attempts = Arc::new(AtomicUsize::new(0));
    let upstream = Router::new()
        .route("/token", post(move || {
            let first = refresh_attempts.fetch_add(1, Ordering::SeqCst) == 0;
            async move {
                if first {
                    (StatusCode::SERVICE_UNAVAILABLE, Json(json!({})))
                } else {
                    // Cross the three-second decision deadline deterministically.
                    // Persisting the renewed token alone can do this under load.
                    tokio::time::sleep(std::time::Duration::from_millis(3100)).await;
                    (StatusCode::OK, Json(json!({
                        "token_type":"bearer", "access_token":"renewed", "expires_in":3600
                    })))
                }
            }
        }))
        .route("/v1/charges/{id}", get(|axum::extract::Path(id): axum::extract::Path<String>| async move {
            let currency = if id == "ch_preflight" { "eur" } else { "usd" };
            Json(json!({"id":id, "currency":currency, "amount_refunded":0}))
        }))
        .route("/v1/refunds", post(move |Form(form): Form<HashMap<String,String>>| async move {
            http_calls.fetch_add(1, Ordering::SeqCst);
            match form["charge"].as_str() {
                "ch_ack" | "ch_legacyempty" => (StatusCode::OK, String::new()),
                "ch_whitespace" => (StatusCode::OK, " ".to_owned()),
                "ch_unexpected" => (StatusCode::ACCEPTED, String::new()),
                "ch_http" => (StatusCode::UNPROCESSABLE_ENTITY, "upstream-private".to_owned()),
                "ch_json" => (StatusCode::OK, "invalid JSON".to_owned()),
                "ch_timeout" => std::future::pending().await,
                "ch_projection" => (StatusCode::OK, "{}".to_owned()),
                charge => (StatusCode::OK, json!({
                    "id":"re_1", "status":"succeeded", "amount":25, "currency":"usd", "charge":charge
                }).to_string()),
            }
        }))
        .route("/mcp", post(move |Json(req): Json<Value>| async move {
            mcp_calls.fetch_add(1, Ordering::SeqCst);
            Json(json!({"jsonrpc":"2.0", "id":req["id"], "result":{
                "isError":true, "content":[{"type":"text","text":"upstream-private"}]
            }}))
        }));
    let svc = runtime::open_with_config(
        &wd,
        pass(),
        RuntimeConfig {
            egress: mock(upstream).await?,
            history_dir: Some(mirror),
            ..Default::default()
        },
    )
    .await?;
    for (handle, auth) in [
        ("alice", json!({"scheme":"bearer", "token":"private-token"})),
        (
            "alice-oauth",
            json!({"scheme":"oauth2", "token_url":"https://issuer.example/token",
            "client_auth_method":"none", "client_id":"test", "refresh_token":"private-refresh"}),
        ),
    ] {
        let credential = serde_json::from_value(json!({
            "type":"http_auth", "provider":"stripe", "origin":"https://api.stripe.com", "auth":auth
        }))?;
        svc.connect_account(handle.to_owned(), credential).await?;
    }
    browser_connect(&svc, &bob, "https://bob.example", "test").await?;
    let base = format!("http://{}", spawn_public_a2a(svc.clone()).await?);
    let client = reqwest::Client::new();
    for (op, charge, reason, units) in [
        (
            STRIPE_REFUND,
            "ch_preflight",
            Some("pre_dispatch_failure"),
            0,
        ),
        (OAUTH_REFUND, "ch_refresh", Some("pre_dispatch_failure"), 0),
        (STRIPE_REFUND, "ch_drift", Some("manifest_drift"), 0),
        (STRIPE_REFUND, "ch_timeout", Some("outcome_unknown"), 1),
        (STRIPE_REFUND, "ch_http", Some("outcome_unknown"), 1),
        (STRIPE_REFUND, "ch_projection", Some("outcome_unknown"), 1),
        (STRIPE_REFUND, "ch_json", Some("outcome_unknown"), 1),
        (MCP_REFUND, "ch_tool", Some("outcome_unknown"), 1),
        (STRIPE_REFUND, "ch_ok", None, 1),
        (STRIPE_REFUND, "ch_legacyempty", Some("outcome_unknown"), 1),
        (ACK, "ch_ack", None, 1),
        (ACK, "ch_whitespace", Some("outcome_unknown"), 1),
        (ACK, "ch_unexpected", Some("outcome_unknown"), 1),
    ] {
        let credential_handle = if op == OAUTH_REFUND {
            "alice-oauth"
        } else {
            "alice"
        };
        let grant = svc
            .create_grant(&NewGrant {
                attachments: vec![],
                op: op.into(),
                agent_did: bob.did.clone(),
                credential_handle: credential_handle.into(),
                target: if op == MCP_REFUND {
                    json!({"amount_cents":25,"currency":"usd"})
                } else {
                    json!({"max_amount_cents":25,"currency":"usd"})
                },
                step_up: true,
                limit_calls: Some(1),
                budget_max: Some(25),
                approval_ttl: 300,
                expires_at: Some(identity::now() + 600),
                pinned_kid: None,
            })
            .await?;
        let frame = |id: &str, target: &str| {
            let data = json!({
                "wallet_did":wallet.did, "request_id":id, "grant_id":grant.id, "op":op, "action":"invoke",
                "args":{"charge":target,"currency":"usd","amount_cents":25,"reason":"requested_by_customer"}
            });
            json!({"jsonrpc":"2.0","id":id,"method":"SendMessage","params":{"message":{
                "role":"ROLE_USER", "messageId":id, "parts":[{"data":data}]
            }}})
        };
        let before = calls.load(Ordering::SeqCst);
        let rpc = frame(charge, charge);
        let (_, pending) =
            send_a2a_rpc(&client, &base, &bob, &wallet.did, &rpc, REQUEST_PROOF_TYP).await?;
        let task = &pending["result"]["task"];
        assert_eq!(task["status"]["state"], STATE_AUTH_REQUIRED, "{pending}");
        // Make the installed pin change exactly between reservation and dispatch.
        let drift_db = if charge == "ch_drift" {
            let db = sqlx::SqlitePool::connect_with(
                sqlx::sqlite::SqliteConnectOptions::new().filename(wd.join("policy.sqlite")),
            )
            .await?;
            sqlx::query("CREATE TRIGGER change_pin_after_reserving AFTER UPDATE OF used_calls ON grants
                         WHEN NEW.used_calls > OLD.used_calls BEGIN
                         UPDATE manifests SET manifest_sha256='changed' WHERE operation=NEW.op; END")
                .execute(&db).await?;
            Some(db)
        } else {
            None
        };
        let decided = svc
            .approve_task(
                task["id"].as_str().unwrap(),
                serde_json::from_value(json!({}))?,
            )
            .await?;
        if let Some(db) = drift_db {
            sqlx::query("DROP TRIGGER change_pin_after_reserving")
                .execute(&db)
                .await?;
            sqlx::query("UPDATE manifests SET manifest_sha256=? WHERE operation=?")
                .bind(&grant.manifest_sha256)
                .bind(op)
                .execute(&db)
                .await?;
            db.close().await;
        }
        if op == ACK {
            let expected = reason
                .is_none()
                .then(|| json!({"status":200,"acknowledged":true}));
            assert_eq!(decided.artifact, expected);
        }
        assert_eq!(decided.error.as_deref(), reason);
        assert_eq!(
            decided.state,
            if reason.is_some() {
                STATE_FAILED
            } else {
                STATE_COMPLETED
            }
        );
        let committed = svc
            .list_grants()
            .await?
            .into_iter()
            .find(|g| g.id == grant.id)
            .unwrap();
        assert_eq!(
            (committed.used_calls, committed.budget_spent),
            (units, 25 * units)
        );
        let (_, retry) =
            send_a2a_rpc(&client, &base, &bob, &wallet.did, &rpc, REQUEST_PROOF_TYP).await?;
        assert_eq!(retry["result"]["task"]["id"], decided.id);
        assert_eq!(retry["result"]["task"]["status"]["state"], decided.state);
        if let Some(reason) = reason {
            assert_eq!(
                retry["result"]["task"]["status"]["message"]["parts"][0]["text"],
                reason
            );
        }
        let events = svc.telemetry.recent_events(&Default::default());
        let scope = events
            .iter()
            .find(|e| e.event_type == "grant.created" && e.grant_id.as_ref() == Some(&grant.id))
            .unwrap();
        assert_eq!(scope.audit.target_ref, None);
        let target_ref = format!("stripe:charge:{charge}");
        for kind in [
            "task.auth_required",
            "task.approved",
            if reason.is_some() {
                "task.failed"
            } else {
                "task.completed"
            },
        ] {
            let event = events
                .iter()
                .find(|e| e.event_type == kind && e.task_id.as_ref() == Some(&decided.id))
                .unwrap();
            assert_eq!(
                event.audit.target_ref.as_deref(),
                Some(target_ref.as_str()),
                "{kind}"
            );
            if kind == "task.failed" {
                assert_eq!(event.reason_code.as_deref(), reason);
                assert_eq!(event.used_calls, Some(units));
                assert_eq!(event.audit.budget_spent, Some(25 * units));
            }
        }
        let audit = serde_json::to_string(&events)?;
        for private in ["requested_by_customer", "private-token", "upstream-private"] {
            assert!(!audit.contains(private));
        }
        assert_eq!(calls.load(Ordering::SeqCst), before + units as usize);
        let next = frame(&format!("{charge}-again"), "ch_ok");
        let (status, next) =
            send_a2a_rpc(&client, &base, &bob, &wallet.did, &next, REQUEST_PROOF_TYP).await?;
        if units == 0 {
            let pending = &next["result"]["task"];
            assert_eq!(pending["status"]["state"], STATE_AUTH_REQUIRED);
            let recovered = svc
                .approve_task(
                    pending["id"].as_str().unwrap(),
                    serde_json::from_value(json!({}))?,
                )
                .await?;
            let recovered = if charge == "ch_refresh" {
                assert_eq!(recovered.error.as_deref(), Some("pre_dispatch_failure"));
                assert_eq!(calls.load(Ordering::SeqCst), before);
                let current = svc
                    .list_grants()
                    .await?
                    .into_iter()
                    .find(|g| g.id == grant.id)
                    .unwrap();
                assert_eq!((current.used_calls, current.budget_spent), (0, 0));
                // A fresh request and fresh consent now use the persisted token.
                let (status, next) = send_a2a_rpc(
                    &client,
                    &base,
                    &bob,
                    &wallet.did,
                    &frame("fresh-after-renewal", "ch_ok"),
                    REQUEST_PROOF_TYP,
                )
                .await?;
                assert_eq!(status, StatusCode::OK);
                let task = &next["result"]["task"];
                assert_eq!(task["status"]["state"], STATE_AUTH_REQUIRED);
                svc.approve_task(task["id"].as_str().unwrap(), Default::default())
                    .await?
            } else {
                recovered
            };
            assert_eq!(recovered.state, STATE_COMPLETED);
            assert_eq!(calls.load(Ordering::SeqCst), before + 1);
        } else {
            assert_eq!(status, StatusCode::FORBIDDEN, "{next}");
            assert_eq!(calls.load(Ordering::SeqCst), before + 1);
        }
    }
    Ok(())
}

#[tokio::test]
async fn manifest_author_controls_linear_issue_mapping_across_mcp_sessions() -> Result<()> {
    use axum::response::IntoResponse;
    let dir = tempdir()?;
    let wd = dir.path().join("wallet");
    let wallet = init_empty_wallet_dir(&wd, "https://alice.example", false).await?;
    let create_manifest = include_bytes!("../../packs/linear/linear.issue.create.v2.json");
    let read_manifest = include_bytes!("../../packs/linear/linear.issue.read.v3.json");
    install(&wd, &wallet, create_manifest).await?;
    install(&wd, &wallet, read_manifest).await?;
    let svc = runtime::open(&wd, pass(), None).await?;
    svc.connect_account("alice".into(), serde_json::from_value(json!({
        "type":"http_auth","provider":"linear","origin":"https://mcp.linear.app",
        "auth":{"scheme":"oauth2","token_url":"https://issuer.example/token","client_id":"fixture",
        "client_auth_method":"none","refresh_token":"fixture-refresh","access_token":"fixture-access",
        "access_token_expires_at":identity::now()+600}
    }))?).await?;

    let sessions = Arc::new(AtomicUsize::new(0));
    let invocations = Arc::new(AtomicUsize::new(0));
    let closes = Arc::new(AtomicUsize::new(0));
    let routes = post({
        let sessions = sessions.clone();
        let invocations = invocations.clone();
        move |headers: HeaderMap, Json(request): Json<Value>| {
            let session = sessions.clone();
            let calls = invocations.clone();
            async move {
                assert_eq!(headers["authorization"], "Bearer fixture-access");
                let rpc = |result: Value| json!({"jsonrpc":"2.0","id":request["id"],"result":result});
                if request["method"] == "initialize" {
                    assert!(!headers.contains_key("mcp-session-id"));
                    let n = session.fetch_add(1, Ordering::SeqCst)+1;
                    let version = if n == 4 { "unexpected" } else { "2025-11-25" };
                    return ([("mcp-session-id", format!("fixture-{n}"))],Json(rpc(json!({
                        "protocolVersion":version,"capabilities":{"tools":{}}
                    })))).into_response();
                }
                assert_eq!(headers["mcp-protocol-version"], "2025-11-25");
                assert_eq!(headers["mcp-session-id"], format!("fixture-{}",session.load(Ordering::SeqCst)));
                if request["method"] == "notifications/initialized" {
                    return StatusCode::ACCEPTED.into_response();
                }
                assert_eq!(request["method"], "tools/call");
                let step = calls.fetch_add(1, Ordering::SeqCst);
                let args = &request["params"]["arguments"];
                if step == 0 {
                    assert_eq!(request["params"]["name"], "save_issue");
                    assert_eq!(args, &json!({"team":"example","title":"Sample issue"}));
                } else {
                    assert_eq!(request["params"]["name"], "get_issue");
                    assert_eq!(args, &json!({"id":"DEMO-42"}));
                }
                let mut issue = json!({"id":"DEMO-42","identifier":"decoy","extra":null,
                    "title":"Sample issue","url":"https://example.org/issue/DEMO-42"});
                if step >= 2 {
                    issue.as_object_mut().unwrap().remove("id");
                }
                let msg = rpc(json!({"content":[{"type":"text","text":issue.to_string()}]}));
                let frames = format!(": keepalive\r\n\r\ndata: {{\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\"}}\n\ndata: {msg}\r\n\r\n");
                ([("content-type","text/event-stream")],frames).into_response()
            }
        }
    }).delete({
        let closes = closes.clone();
        move |headers: HeaderMap| {
            closes.fetch_add(1, Ordering::SeqCst);
            assert!(headers.contains_key("mcp-session-id"));
            async { StatusCode::NO_CONTENT }
        }
    });
    let e = mock(Router::new().route("/mcp", routes)).await?;
    let registry = svc.registry();
    let create = registry.get("linear.issue.create.v2")?;
    let read = registry.get("linear.issue.read.v3")?;
    let args = json!({"team":"example","title":"Sample issue"});
    let result = create
        .execute(
            svc.custody.as_ref(),
            &e,
            "alice",
            None,
            &args,
            &args,
            signet_core::providers::DispatchBounds {
                remaining_seconds: 60,
                max_response_bytes: 65536,
            },
        )
        .await?
        .payload;
    assert_eq!(
        result,
        json!({"id":"DEMO-42","title":"Sample issue","url":"https://example.org/issue/DEMO-42"})
    );
    let args = json!({"id":result["id"]});
    let invoke = || {
        read.execute(
            svc.custody.as_ref(),
            &e,
            "alice",
            None,
            &args,
            &args,
            signet_core::providers::DispatchBounds {
                remaining_seconds: 60,
                max_response_bytes: 65536,
            },
        )
    };
    assert_eq!(invoke().await?.payload, result);
    let drift = invoke().await.expect_err("missing declared ID must fail");
    assert!(drift.to_string().contains("missing required property"));
    let mismatch = invoke()
        .await
        .expect_err("version mismatch must prevent tool dispatch");
    assert!(
        mismatch
            .downcast_ref::<signet_core::providers::BeforeDispatch>()
            .is_some()
    );
    // A builder can publish an explicit new mapping if the provider really renames the field.
    let mut revised: Value = serde_json::from_slice(read_manifest)?;
    revised["operation"] = json!("linear.issue.read.v4");
    let schema = &mut revised["upstream_output_schema"];
    let id = schema["properties"]
        .as_object_mut()
        .unwrap()
        .remove("id")
        .unwrap();
    schema["properties"]["identifier"] = id;
    schema["required"] = json!(["identifier", "title", "url"]);
    revised["output_schema"] = revised["upstream_output_schema"].clone();
    revised["output_projection"]
        .as_object_mut()
        .unwrap()
        .remove("id");
    revised["output_projection"]["identifier"] = json!("/identifier");
    let revision = DeclarativeAdapter::parse(&serde_json::to_vec(&revised)?)?;
    assert_ne!(revision.manifest_digest(), read.manifest_digest());
    let revised_output = revision
        .execute(
            svc.custody.as_ref(),
            &e,
            "alice",
            None,
            &args,
            &args,
            signet_core::providers::DispatchBounds {
                remaining_seconds: 60,
                max_response_bytes: 65536,
            },
        )
        .await?;
    assert_eq!(revised_output.payload["identifier"], "decoy");
    assert_eq!(invocations.load(Ordering::SeqCst), 4);
    assert_eq!(closes.load(Ordering::SeqCst), 4);
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn authenticated_catalog_is_wallet_caller_and_request_bound() -> Result<()> {
    use signet_core::discovery::verify_card;
    let root = tempdir()?;
    let alice_dir = root.path().join("alice");
    let carol_dir = root.path().join("carol");
    let mirror = root.path().join("mirror");
    std::fs::create_dir(&mirror)?;
    let alice = init_empty_wallet_dir(&alice_dir, "https://alice.example", false).await?;
    let carol = init_empty_wallet_dir(&carol_dir, "https://carol.example", false).await?;
    let bob = LocalIdentity::create("https://bob.example", false).await?;
    write_mirror(&mirror, &bob.did, &bob.history)?;
    let op = "linear.issue.read.v3";
    for (directory, wallet) in [(&alice_dir, &alice), (&carol_dir, &carol)] {
        install(
            directory,
            wallet,
            include_bytes!("../../packs/linear/linear.issue.read.v3.json"),
        )
        .await?;
        install(
            directory,
            wallet,
            include_bytes!("../../packs/linear/linear.issue.create.v2.json"),
        )
        .await?;
    }
    let provider_calls = Arc::new(AtomicUsize::new(0));
    let counter = provider_calls.clone();
    let mcp = post(move |Json(req): Json<Value>| {
        let counter = counter.clone();
        async move {
            use axum::response::IntoResponse;
            let result = match req["method"].as_str() {
                Some("initialize") => {
                    json!({"protocolVersion":"2025-11-25","capabilities":{"tools":{}}})
                }
                Some("notifications/initialized") => return StatusCode::ACCEPTED.into_response(),
                Some("tools/call") => {
                    assert_eq!(req["params"]["name"], "get_issue");
                    assert_eq!(req["params"]["arguments"], json!({"id":"DEMO-42"}));
                    counter.fetch_add(1, Ordering::SeqCst);
                    let issue = json!({"id":"DEMO-42","title":"Discovery test","url":"https://example.org/issue/DEMO-42"});
                    json!({"content":[{"type":"text","text":issue.to_string()}]})
                }
                other => panic!("unexpected upstream call {other:?}"),
            };
            Json(json!({"jsonrpc":"2.0","id":req["id"],"result":result})).into_response()
        }
    });
    let a = runtime::open_with_config(
        &alice_dir,
        pass(),
        RuntimeConfig {
            history_dir: Some(mirror.clone()),
            egress: mock(Router::new().route("/mcp", mcp)).await?,
            ..Default::default()
        },
    )
    .await?;
    a.connect_account("alice".into(), serde_json::from_value(json!({
        "type":"http_auth","provider":"linear","origin":"https://mcp.linear.app",
        "auth":{"scheme":"oauth2","token_url":"https://issuer.example/token","client_id":"fixture",
        "client_auth_method":"none","refresh_token":"fixture-refresh","access_token":"fixture-access",
        "access_token_expires_at":identity::now()+600}
    }))?).await?;
    let c = runtime::open(&carol_dir, pass(), Some(mirror)).await?;
    let http = reqwest::Client::new();
    let owner = spawn_owner_api(a.clone()).await?;
    let listings = format!(
        "http://{owner}/api/v1/agents/{}/operation-listings",
        bob.did
    );
    let make_visible = || http.put(&listings).json(&json!({"operations":[op]}));
    assert!(!make_visible().send().await?.status().is_success());
    let addr = spawn_public_a2a(a.clone()).await?;
    let other = spawn_public_a2a(c.clone()).await?;
    let discover = |address, wallet: String| {
        let http = http.clone();
        let bob = &bob;
        async move {
            let raw = serde_json::to_vec(
                &json!({"jsonrpc":"2.0","id":identity::nonce(),"method":"GetExtendedAgentCard"}),
            )?;
            let proof = sign_request_proof(bob, &wallet, &raw, AGS_REQUEST_PROOF_TYP).await?;
            let res = http
                .post(format!("http://{address}/a2a"))
                .header("content-type", "application/json")
                .bearer_auth(proof)
                .body(raw.clone())
                .send()
                .await?;
            let status = res.status();
            if status.is_success() {
                assert_eq!(res.headers()["cache-control"], "private, no-store");
            }
            Ok::<_, anyhow::Error>((
                status,
                res.json::<Value>().await?["result"].clone(),
                identity::sha256_hex(&raw),
            ))
        }
    };
    assert_eq!(
        discover(addr, alice.did.clone()).await?.0,
        StatusCode::FORBIDDEN
    );
    for (svc, label) in [(&a, "alice"), (&c, "carol")] {
        browser_connect(svc, &bob, "https://finbrief.example", label).await?;
        assert!(svc.store.list_grants().await?.is_empty());
    }
    assert!(
        make_visible()
            .bearer_auth(&a.owner_token)
            .send()
            .await?
            .status()
            .is_success()
    );
    let ah = identity::validate_history(&alice.did, &alice.history)?;
    let ch = identity::validate_history(&carol.did, &carol.history)?;
    let (alice_reply, carol_reply) = tokio::try_join!(
        discover(addr, alice.did.clone()),
        discover(other, carol.did.clone())
    )?;
    let (status, card, digest) = alice_reply;
    assert_eq!(status, StatusCode::OK, "{card}");
    let operations = verify_card(&card, &ah, &bob.did, &digest)?;
    assert_eq!(operations.len(), 1);
    assert_eq!(operations[0]["op"], op);
    assert_eq!(operations[0]["access_hint"], "approval_required");
    assert_eq!(operations[0]["input_schema"]["required"], json!(["id"]));
    assert!(operations[0].get("grant_target_schema").is_none());
    assert_eq!(card["skills"].as_array().unwrap().len(), 1);
    assert!(!card.to_string().contains("linear.issue.create"));
    assert!(verify_card(&card, &ch, &bob.did, &digest).is_err());
    assert!(verify_card(&card, &ah, &alice.did, &digest).is_err());
    assert!(verify_card(&card, &ah, &bob.did, "different request").is_err());
    let extension = |card: &mut Value| -> usize {
        card["capabilities"]["extensions"]
            .as_array()
            .unwrap()
            .iter()
            .position(|entry| entry["uri"] == signet_core::discovery::URI)
            .unwrap()
    };
    let now = identity::now();
    for (issued, expires, valid) in [
        (now + 1, now + 61, true),
        (now + 35, now + 95, false),
        (now - 60, now, false),
        (now, now + 61, false),
        (now + 2, now + 1, false),
    ] {
        let mut variant = card.clone();
        let index = extension(&mut variant);
        let params = &mut variant["capabilities"]["extensions"][index]["params"];
        params["issued_at"] = json!(issued);
        params["expires_at"] = json!(expires);
        let variant = alice.sign_agent_card(variant).await?;
        assert_eq!(verify_card(&variant, &ah, &bob.did, &digest).is_ok(), valid);
    }
    let mut variant = card.clone();
    let index = extension(&mut variant);
    variant["capabilities"]["extensions"][index]["params"]["operations"][0]["description"] =
        json!("contains\ncontrol character");
    let variant = alice.sign_agent_card(variant).await?;
    assert!(verify_card(&variant, &ah, &bob.did, &digest).is_err());

    let (status, card, digest) = carol_reply;
    assert_eq!(status, StatusCode::OK);
    assert!(verify_card(&card, &ch, &bob.did, &digest)?.is_empty());
    assert!(!discover(other, alice.did.clone()).await?.0.is_success());
    assert!(a.store.list_grants().await?.is_empty());
    assert!(a.list_tasks(TaskFilter::default()).await?.is_empty());
    assert_eq!(provider_calls.load(Ordering::SeqCst), 0);
    // Request construction uses only the wallet's verified catalog plus the issue reference.
    let operation = &operations[0];
    let input = operation["input_schema"]["required"][0].as_str().unwrap();
    let args = json!({(input):"DEMO-42"});
    let invoke = |jit: bool| {
        let mut data = json!({"wallet_did":alice.did,"request_id":identity::nonce(),"action":"invoke",
            "op":operation["op"],"args":args});
        if jit {
            data["jit_grant"] = json!({"reason":"Read the requested issue","requested_limit":2,"requested_budget_max":null,"requested_ttl_secs":600});
        }
        json!({"jsonrpc":"2.0","id":identity::nonce(),"method":"SendMessage","params":{"message":{
            "role":"ROLE_USER","messageId":identity::nonce(),"parts":[{"data":data}]}}})
    };
    let base = format!("http://{addr}");
    let (status, reply) = send_a2a_rpc(
        &http,
        &base,
        &bob,
        &alice.did,
        &invoke(true),
        AGS_REQUEST_PROOF_TYP,
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    let task = &reply["result"]["task"];
    assert_eq!(task["status"]["state"], STATE_AUTH_REQUIRED);
    assert_eq!(provider_calls.load(Ordering::SeqCst), 0);
    let approval: TaskApproval =
        serde_json::from_value(json!({"credential_handle":"alice","target":args,"step_up":false}))?;
    let completed = a
        .approve_task(
            task["id"].as_str().unwrap(),
            approval.reviewed(
                &a.store
                    .get_task(task["id"].as_str().unwrap())
                    .await?
                    .unwrap(),
                identity::now(),
                vec![],
            )?,
        )
        .await?;
    assert_eq!(completed.state, STATE_COMPLETED, "{:?}", completed.error);
    let get = json!({"jsonrpc":"2.0","id":"collect","method":"GetTask","params":{"id":task["id"]}});
    let (_, collected) =
        send_a2a_rpc(&http, &base, &bob, &alice.did, &get, AGS_REQUEST_PROOF_TYP).await?;
    assert!(
        collected["result"]["artifacts"]
            .to_string()
            .contains("DEMO-42")
    );
    let clear = || {
        http.put(&listings)
            .bearer_auth(&a.owner_token)
            .json(&json!({"operations":[]}))
    };
    assert!(clear().send().await?.status().is_success());
    let (_, granted, digest) = discover(addr, alice.did.clone()).await?;
    assert_eq!(
        verify_card(&granted, &ah, &bob.did, &digest)?[0]["access_hint"],
        "grant_present"
    );
    assert_eq!(a.store.list_grants().await?[0].used_calls, 1);
    assert!(a.store.discovery_rows(&bob.did, &bob.kid()).await?.len() == 1);
    a.revoke_grant(completed.grant_id.as_ref().unwrap()).await?;
    let (_, empty, digest) = discover(addr, alice.did.clone()).await?;
    assert!(verify_card(&empty, &ah, &bob.did, &digest)?.is_empty());
    let (_, denied) = send_a2a_rpc(
        &http,
        &base,
        &bob,
        &alice.did,
        &invoke(false),
        AGS_REQUEST_PROOF_TYP,
    )
    .await?;
    assert_ne!(denied["result"]["task"]["status"]["state"], STATE_COMPLETED);
    assert_eq!(provider_calls.load(Ordering::SeqCst), 1);
    assert!(
        make_visible()
            .bearer_auth(&a.owner_token)
            .send()
            .await?
            .status()
            .is_success()
    );
    a.disconnect_agent(&bob.did).await?;
    assert_eq!(
        discover(addr, alice.did.clone()).await?.0,
        StatusCode::FORBIDDEN
    );
    browser_connect(&a, &bob, "https://finbrief.example", "alice").await?;
    let (_, card, digest) = discover(addr, alice.did.clone()).await?;
    assert!(verify_card(&card, &ah, &bob.did, &digest)?.is_empty());
    Ok(())
}

#[tokio::test]
async fn conflicting_manifest_rejected_and_pinned_grant_history_portable() -> Result<()> {
    use signet_core::policy::PolicyStore;
    let dir = tempdir()?;
    let wd = dir.path().join("wallet");
    let wallet = init_empty_wallet_dir(&wd, "https://alice.example", false).await?;
    let mut first: Value = serde_json::from_str(COMMENT_DOC)?;
    first["description"] = json!("First comment contract");
    install(&wd, &wallet, &serde_json::to_vec(&first)?).await?;
    let agent = LocalIdentity::create("https://agent.example", false).await?;
    write_mirror(dir.path(), &agent.did, &agent.history)?;
    let service = runtime::open_with_config(
        &wd,
        pass(),
        RuntimeConfig {
            history_dir: Some(dir.path().into()),
            ..Default::default()
        },
    )
    .await?;
    browser_connect(&service, &agent, "https://app.example", "fixture").await?;
    let grant = service
        .store
        .create_grant(
            &NewGrant {
                agent_did: agent.did.clone(),
                credential_handle: "github".into(),
                op: COMMENT.into(),
                target: json!({"owner":"example","repo":"demo","issue":7}),
                pinned_kid: None,
                limit_calls: Some(2),
                budget_max: None,
                expires_at: Some(identity::now() + 3600),
                step_up: false,
                approval_ttl: 300,
                attachments: vec![],
            },
            &service.registry(),
        )
        .await?;
    service.revoke_grant(&grant.id).await?;
    drop(service);
    assert!(
        install(&wd, &wallet, COMMENT_DOC.as_bytes())
            .await
            .unwrap_err()
            .to_string()
            .contains("already pinned")
    );
    let bundle = dir.path().join("move");
    signet_core::transfer::export(&wd, &bundle, &pass(), true).await?;
    let dest = dir.path().join("dest");
    signet_core::transfer::restore(&dest, &bundle, &pass(), true).await?;
    let store = SqlitePolicyStore::open(
        &dest.join("policy.sqlite"),
        wallet.did.clone(),
        wallet.scid()?,
        None,
    )
    .await?;
    let history = store.grant_revisions(&grant.id).await?;
    assert_eq!(history.len(), 2);
    assert!(history[1].revoked);
    assert_eq!(history[0].permit_digest, grant.permit_digest);
    assert!(
        history
            .iter()
            .all(|g| g.manifest_sha256.is_some() && g.manifest_sha256 == grant.manifest_sha256)
    );
    assert!(
        store
            .capability_registry()
            .await?
            .get(COMMENT)?
            .manifest_digest()
            .is_some()
    );
    sqlx::query("UPDATE grant_revisions SET manifest_sha256=NULL WHERE id=?")
        .bind(&grant.id)
        .execute(&store.pool)
        .await?;
    assert!(
        store
            .validate_policy_restore()
            .await
            .unwrap_err()
            .to_string()
            .contains("without a pinned operation manifest")
    );
    Ok(())
}

#[test]
fn signed_get_requires_a_pinned_local_contract() -> Result<()> {
    let raw = include_bytes!("../fixtures/packs/s3/s3.presign.get.v1.json");
    let adapter = DeclarativeAdapter::parse(raw)?;
    let args = json!({"bucket":"example-bucket","key":"a/b.txt"});
    assert_eq!(
        adapter.audit_execution_target(&args).as_deref(),
        Some("s3://example-bucket/a/b.txt")
    );
    assert_eq!(adapter.review_args(&args), Some(args.clone()));
    assert!(
        adapter
            .validate_args(&json!({"bucket":"example-bucket","key":"a/../b"}))
            .is_err()
    );
    for (field, value) in [
        ("method", json!("PUT")),
        ("origin", json!("https://attacker.example")),
        ("required_scope_fields", json!(["bucket"])),
        ("max_ttl_secs", json!(61)),
        ("max_ttl_secs", json!(0)),
        ("signing_service", json!("")),
        ("review_fields", json!(["token"])),
        ("auth_scheme", json!("bearer")),
        ("transport", json!("http")),
    ] {
        let mut contract: Value = serde_json::from_slice(raw)?;
        contract[field] = value;
        assert!(
            DeclarativeAdapter::parse(&serde_json::to_vec(&contract)?).is_err(),
            "{field}"
        );
    }
    Ok(())
}

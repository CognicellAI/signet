use age::secrecy::SecretString;
use anyhow::Result;
use axum::{
    Json, Router,
    extract::State,
    http::{HeaderMap, StatusCode},
    routing::post,
};
use chrono::{TimeZone, Utc};
use serde_json::{Value, json};
use signet_core::{
    custody::sigv4_presign_get,
    identity::{
        self, ACCESS_REQUEST_TYP, AccessRequestClaims, AttemptQuery, ENROLL_TYP, INTENT_TYP,
        Intent, LEGACY_AGS_ENROLL_TYP, LocalIdentity, RESULT_TYP,
    },
    mcp, owner,
    policy::{DEFAULT_APPROVAL_TTL_SECS, Grant, SqlitePolicyStore},
    providers::{COMMENT, EgressClient, GET, Operation, STRIPE_REFUND, StripeRefund},
    runtime::{self, InvokeOutcome, RuntimeConfig},
    vault::Vault,
};
use std::{
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};
use tempfile::tempdir;
use tokio::sync::Mutex;

async fn enroll(store: &SqlitePolicyStore, agent: &LocalIdentity) -> Result<()> {
    let nonce = store.challenge(&agent.did).await?;
    let t = identity::now();
    let proof = agent
        .sign(
            ENROLL_TYP,
            &json!({
                "iss": agent.did,
                "aud": store.wallet,
                "purpose": "agent-authentication",
                "nonce": nonce,
                "iat": t,
                "exp": t + 120
            }),
        )
        .await?;
    store.enroll(&proof, &agent.history).await?;
    assert!(store.enroll(&proof, &agent.history).await.is_err());
    Ok(())
}

async fn intent(
    agent: &LocalIdentity,
    wallet: &str,
    grant: &str,
    op: &str,
    args: &Value,
    t: i64,
) -> Result<String> {
    let claims = Intent {
        ver: 1,
        iss: agent.did.clone(),
        aud: wallet.into(),
        sub: grant.into(),
        op: op.into(),
        args: args.clone(),
        iat: t,
        exp: t + 60,
        jti: identity::nonce(),
    };
    agent.sign(INTENT_TYP, &serde_json::to_value(claims)?).await
}

#[tokio::test]
async fn identity_policy_concurrency_approval_restart_and_legacy_ags_enroll() -> Result<()> {
    let dir = tempdir()?;
    let wallet = LocalIdentity::create("https://wallet.example/test", false).await?;
    let agent = LocalIdentity::create("https://agent.example/test", true).await?;
    let sibling = LocalIdentity::create("https://agent.example/sibling", false).await?;

    // Verify M4: LocalIdentity::create activates did:webvh pre-rotation (`nextKeyHashes`).
    assert!(identity::validate_history(&wallet.did, &wallet.history)?.pre_rotation);
    assert!(identity::validate_history(&agent.did, &agent.history)?.pre_rotation);

    let db = dir.path().join("wallet.db");
    let store = SqlitePolicyStore::open(&db, wallet.did.clone()).await?;
    enroll(&store, &agent).await?;

    // Verify backwards-compatible legacy `ags-agent-authentication+jwt` enrollment proof.
    let legacy_nonce = store.challenge(&sibling.did).await?;
    let t0 = identity::now();
    let legacy_proof = sibling
        .sign(
            LEGACY_AGS_ENROLL_TYP,
            &json!({
                "iss": sibling.did,
                "aud": store.wallet,
                "purpose": "agent-authentication",
                "nonce": legacy_nonce,
                "iat": t0,
                "exp": t0 + 120
            }),
        )
        .await?;
    store.enroll(&legacy_proof, &sibling.history).await?;

    let target = json!({"owner":"alice","repo":"demo","issue":42});
    let args = json!({"owner":"alice","repo":"demo","issue":42,"body":"approved text"});
    let mut altered = args.clone();
    altered["issue"] = json!(43);
    let mut rule = Grant {
        agent: agent.did.clone(),
        credential: "github".into(),
        op: COMMENT.into(),
        target,
        limit: 3,
        daily_limit: None,
        expires: identity::now() + 600,
        step_up: true,
        approval_ttl: DEFAULT_APPROVAL_TTL_SECS,
    };
    let grant = store.grant(&rule).await?;
    for (signer, aud, arg, t) in [
        (&agent, &sibling.did, &args, identity::now()),
        (&sibling, &wallet.did, &args, identity::now()),
        (&agent, &wallet.did, &altered, identity::now()),
        (&agent, &wallet.did, &args, identity::now() - 120),
    ] {
        let token = intent(signer, aud, &grant, COMMENT, arg, t).await?;
        assert!(store.authorize(&token, COMMENT, arg).await.is_err());
    }
    let p = intent(&agent, &wallet.did, &grant, COMMENT, &args, identity::now()).await?;
    assert!(store.authorize(&p, COMMENT, &altered).await.is_err());
    let (one, two) = tokio::join!(
        store.authorize(&p, COMMENT, &args),
        store.authorize(&p, COMMENT, &args)
    );
    assert_ne!(one.is_ok(), two.is_ok());
    let action = one.or(two)?;
    assert!(action.pending && store.claim(&action.id).await.is_err());
    store.revoke(&grant).await?;
    assert!(store.approve(&action.id).await.is_err());
    assert!(store.claim(&action.id).await.is_err());

    rule.agent = sibling.did.clone();
    rule.limit = 1;
    let grant2 = store.grant(&rule).await?;
    let p2 = intent(
        &sibling,
        &wallet.did,
        &grant2,
        COMMENT,
        &args,
        identity::now(),
    )
    .await?;
    let action = store.authorize(&p2, COMMENT, &args).await?;
    store.approve(&action.id).await?;
    store.claim(&action.id).await?;
    assert!(store.claim(&action.id).await.is_err());
    let fresh = intent(
        &sibling,
        &wallet.did,
        &grant2,
        COMMENT,
        &args,
        identity::now(),
    )
    .await?;
    assert!(store.authorize(&fresh, COMMENT, &args).await.is_err());
    store.pool.close().await;

    let restored = SqlitePolicyStore::open(&db, wallet.did.clone()).await?;
    assert!(restored.authorize(&p, COMMENT, &args).await.is_err());
    assert!(restored.authorize(&p2, COMMENT, &args).await.is_err());
    assert!(
        restored
            .grant(&Grant {
                op: "unknown".into(),
                ..rule
            })
            .await
            .is_err()
    );
    Ok(())
}

#[test]
fn final_github_and_stripe_requests_are_bound_to_pinned_rules() -> Result<()> {
    let op = Operation::parse(
        COMMENT,
        json!({"repo":"test","owner":"alice","issue":42,"body":"hello"}),
    )?;
    let Operation::Comment(c) = op else {
        unreachable!()
    };
    let req = c.authorized_request(&signet_core::providers::github_client()?, "fixture-value")?;
    let rule: Value =
        serde_json::from_str(include_str!("../docs/contracts/github-egress-v1.json"))?;
    assert_eq!(req.url().origin().ascii_serialization(), rule["origin"]);
    assert_eq!(req.method().as_str(), rule["method"]);
    assert_eq!(
        req.url().as_str(),
        "https://api.github.com/repos/alice/test/issues/42/comments"
    );
    assert_eq!(req.method(), reqwest::Method::POST);
    assert_eq!(req.headers()["authorization"], "Bearer fixture-value");
    assert_eq!(
        serde_json::from_slice::<Value>(req.body().unwrap().as_bytes().unwrap())?,
        json!({"body":"hello"})
    );
    assert!(
        Operation::parse(
            COMMENT,
            json!({"owner":"alice","repo":"../other","issue":42,"body":"hello"})
        )
        .is_err()
    );

    // Stripe bounded refund egress rule check
    let stripe_op = StripeRefund::parse(json!({
        "charge": "ch_3Qtest123456",
        "amount_cents": 1850,
        "currency": "usd",
        "reason": "requested_by_customer"
    }))?;
    let stripe_req = stripe_op.authorized_request(
        &signet_core::providers::github_client()?,
        "sk_test_fixture",
        "attempt_abc123",
    )?;
    let stripe_rule: Value =
        serde_json::from_str(include_str!("../docs/contracts/stripe-egress-v1.json"))?;
    assert_eq!(
        stripe_req.url().origin().ascii_serialization(),
        stripe_rule["origin"]
    );
    assert_eq!(
        stripe_req.url().as_str(),
        "https://api.stripe.com/v1/refunds"
    );
    assert_eq!(stripe_req.method().as_str(), stripe_rule["method"]);
    assert_eq!(
        stripe_req.headers()["authorization"],
        "Bearer sk_test_fixture"
    );
    assert_eq!(
        stripe_req.headers()["idempotency-key"],
        "signet-attempt_abc123"
    );
    let body_str = std::str::from_utf8(stripe_req.body().unwrap().as_bytes().unwrap())?;
    assert_eq!(
        body_str,
        "charge=ch_3Qtest123456&amount=1850&reason=requested_by_customer"
    );
    Ok(())
}

#[test]
fn aws_sigv4_official_presign_vector_and_s3_input_hardening() -> Result<()> {
    // Official AWS S3 SigV4 presigning reference test vector (adjusted for path-style bucket/key).
    let ts = Utc.with_ymd_and_hms(2013, 5, 24, 0, 0, 0).unwrap();
    let presigned = sigv4_presign_get(
        "https://s3.amazonaws.com",
        "us-east-1",
        "AKIAIOSFODNN7EXAMPLE",
        "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
        "examplebucket",
        "test.txt",
        86400,
        ts,
    )?;
    assert_eq!(
        presigned,
        "https://s3.amazonaws.com/examplebucket/test.txt?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=AKIAIOSFODNN7EXAMPLE%2F20130524%2Fus-east-1%2Fs3%2Faws4_request&X-Amz-Date=20130524T000000Z&X-Amz-Expires=86400&X-Amz-SignedHeaders=host&X-Amz-Signature=733255ef022bec3f2a8701cd61d4b371f3f28c9f193a1f02279211d48d5193d7"
    );

    // Verify M6 S3 key and endpoint hardening.
    assert!(Operation::parse(GET, json!({"bucket":"valid-bucket","key":"/leading"})).is_err());
    assert!(Operation::parse(GET, json!({"bucket":"valid-bucket","key":"bad\nkey"})).is_err());
    assert!(Operation::parse(GET, json!({"bucket":"valid-bucket","key":"a/../b"})).is_err());
    assert!(signet_core::vault::validate_s3_endpoint("http://s3.amazonaws.com").is_err());
    assert!(signet_core::vault::validate_s3_endpoint("http://127.0.0.1:9000").is_ok());
    assert!(
        signet_core::vault::validate_s3_endpoint("https://user:pass@s3.amazonaws.com").is_err()
    );
    Ok(())
}

#[test]
fn public_wire_vectors() -> Result<()> {
    let mut cases: Vec<Value> = serde_json::from_str(include_str!("fixtures/intents-v1.json"))?;
    cases.push(serde_json::from_str(include_str!(
        "fixtures/ags-intent-v1.json"
    ))?);
    for case in cases {
        let text = |key: &str| case[key].as_str().unwrap();
        let history = identity::validate_history(text("issuer"), text("history"))?;
        let (header, intent) = identity::inspect::<Intent>(text("token"))?;
        identity::verify(text("token"), &header, "signet-intent+jwt", &history)?;
        let verify = |v: &Value| {
            intent.check(
                v["audience"].as_str().unwrap_or(text("audience")),
                v["op"].as_str().unwrap_or(text("op")),
                v.get("args").unwrap_or(&case["args"]),
                v["time"].as_i64().unwrap_or(case["time"].as_i64().unwrap()),
            )
        };
        verify(&case)?;
        for invalid in case["reject"].as_array().unwrap() {
            assert!(verify(invalid).is_err());
        }
        let mut parts = text("token")
            .split('.')
            .map(String::from)
            .collect::<Vec<_>>();
        let replacement = if parts[2].starts_with('A') { "B" } else { "A" };
        parts[2].replace_range(0..1, replacement);
        assert!(
            identity::verify(&parts.join("."), &header, "signet-intent+jwt", &history).is_err()
        );
    }
    Ok(())
}

#[derive(Clone, Default)]
struct MockStripeState {
    calls: Arc<AtomicUsize>,
    seen_idempotency: Arc<Mutex<Vec<String>>>,
    charge_currencies: Arc<Mutex<std::collections::HashMap<String, String>>>,
    refunded_by_charge: Arc<Mutex<std::collections::HashMap<String, u64>>>,
    delay: Duration,
}

async fn mock_stripe_get_charge(
    State(st): State<MockStripeState>,
    axum::extract::Path(charge_id): axum::extract::Path<String>,
    headers: HeaderMap,
) -> (StatusCode, Json<Value>) {
    assert_eq!(
        headers.get("authorization").and_then(|v| v.to_str().ok()),
        Some("Bearer sk_test_mock_secret")
    );
    let currency = st
        .charge_currencies
        .lock()
        .await
        .get(&charge_id)
        .cloned()
        .unwrap_or_else(|| "usd".to_owned());
    let refunded = st
        .refunded_by_charge
        .lock()
        .await
        .get(&charge_id)
        .copied()
        .unwrap_or(0);
    (
        StatusCode::OK,
        Json(json!({
            "id": charge_id,
            "object": "charge",
            "amount": 10_000,
            "amount_refunded": refunded,
            "currency": currency,
            "status": "succeeded"
        })),
    )
}

async fn mock_stripe_refund(
    State(st): State<MockStripeState>,
    headers: HeaderMap,
    body: String,
) -> (StatusCode, Json<Value>) {
    st.calls.fetch_add(1, Ordering::SeqCst);
    if !st.delay.is_zero() {
        tokio::time::sleep(st.delay).await;
    }
    assert_eq!(
        headers.get("authorization").and_then(|v| v.to_str().ok()),
        Some("Bearer sk_test_mock_secret")
    );
    let idem = headers
        .get("idempotency-key")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_owned();
    assert!(idem.starts_with("signet-"));
    st.seen_idempotency.lock().await.push(idem);

    let params: std::collections::HashMap<String, String> = form_urlencoded::parse(body.as_bytes())
        .into_owned()
        .collect();
    let amount: u64 = params["amount"].parse().unwrap();
    let charge_id = params["charge"].clone();
    *st.refunded_by_charge
        .lock()
        .await
        .entry(charge_id.clone())
        .or_insert(0) += amount;
    (
        StatusCode::OK,
        Json(json!({
            "id": "re_test_999",
            "object": "refund",
            "amount": amount,
            "charge": charge_id,
            "currency": "usd",
            "status": "succeeded"
        })),
    )
}

#[tokio::test]
async fn headless_api_stripe_ceiling_hybrid_step_up_sse_and_nonblocking_revocation() -> Result<()> {
    let tmp = tempdir()?;
    let wallet_dir = tmp.path().join("wallet");
    std::fs::create_dir_all(&wallet_dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&wallet_dir, std::fs::Permissions::from_mode(0o700))?;
    }
    let pass = SecretString::from("correct-horse-battery-staple-99".to_owned());
    let wallet_id = LocalIdentity::create("https://wallet.example/headless", false).await?;
    let wallet_did = wallet_id.did.clone();
    Vault {
        identity: Some(wallet_id),
        ..Default::default()
    }
    .save(&wallet_dir.join("wallet.age"), &pass, true)?;

    let bob_agent = LocalIdentity::create("https://bob.example/support-agent", true).await?;
    let mirror_dir = tmp.path().join("mirror");
    std::fs::create_dir_all(&mirror_dir)?;
    std::fs::write(
        mirror_dir.join(runtime::identity_filename(&bob_agent.did)),
        &bob_agent.history,
    )?;

    // Start mock Stripe API server with 300ms artificial latency to prove H1 (revocation never blocks).
    let stripe_state = MockStripeState {
        calls: Arc::new(AtomicUsize::new(0)),
        seen_idempotency: Arc::new(Mutex::new(Vec::new())),
        charge_currencies: Arc::new(Mutex::new(std::collections::HashMap::from([(
            "ch_eur_wrong_currency".to_owned(),
            "eur".to_owned(),
        )]))),
        refunded_by_charge: Arc::new(Mutex::new(std::collections::HashMap::new())),
        delay: Duration::from_millis(300),
    };
    let stripe_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let stripe_addr = stripe_listener.local_addr()?;
    let stripe_router = Router::new()
        .route(
            "/v1/charges/{id}",
            axum::routing::get(mock_stripe_get_charge),
        )
        .route("/v1/refunds", post(mock_stripe_refund))
        .with_state(stripe_state.clone());
    tokio::spawn(async move {
        let _ = axum::serve(stripe_listener, stripe_router).await;
    });

    // Start webhook receiver to verify outbound step-up notifications.
    let webhook_events: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(Vec::new()));
    let wh_clone = webhook_events.clone();
    let wh_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let wh_addr = wh_listener.local_addr()?;
    tokio::spawn(async move {
        let app = Router::new().route(
            "/hook",
            post(move |Json(payload): Json<Value>| {
                let wh = wh_clone.clone();
                async move {
                    wh.lock().await.push(payload);
                    StatusCode::OK
                }
            }),
        );
        let _ = axum::serve(wh_listener, app).await;
    });

    // Open headless WalletService with short 150ms step_up_wait so slow approvals cleanly return 202 Pending!
    let service = runtime::open_with_config(
        &wallet_dir,
        pass,
        RuntimeConfig {
            history_dir: Some(mirror_dir),
            approval_webhook: Some(url::Url::parse(&format!("http://{wh_addr}/hook"))?),
            step_up_wait: Duration::from_millis(150),
            egress: EgressClient::loopback_for_test(&format!("http://{stripe_addr}"))?,
        },
    )
    .await?;

    let owner_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let owner_addr = owner_listener.local_addr()?;
    let public_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let public_addr = public_listener.local_addr()?;

    let svc_owner = service.clone();
    tokio::spawn(async move {
        let _ = axum::serve(owner_listener, owner::router(svc_owner, owner_addr)).await;
    });
    let svc_pub = service.clone();
    tokio::spawn(async move {
        let _ = axum::serve(
            public_listener,
            mcp::router_with_limits(svc_pub, vec!["127.0.0.1".into(), "localhost".into()], 4, 50)
                .into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await;
    });

    let http = reqwest::Client::builder().no_proxy().build()?;
    let owner_base = format!("http://{owner_addr}/api/v1");
    let bearer = format!("Bearer {}", service.owner_token);

    // H4 security checks: missing bearer -> 401; forged Host -> 403; browser Origin header -> 403.
    assert_eq!(
        http.get(format!("{owner_base}/wallet"))
            .send()
            .await?
            .status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        http.get(format!("{owner_base}/wallet"))
            .header("Authorization", &bearer)
            .header("Host", "evil.example:8091")
            .send()
            .await?
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        http.get(format!("{owner_base}/wallet"))
            .header("Authorization", &bearer)
            .header("Origin", "http://127.0.0.1:3000")
            .send()
            .await?
            .status(),
        StatusCode::FORBIDDEN
    );

    // 1. Inspect dynamic operations via GET /api/v1/wallet
    let info: Value = http
        .get(format!("{owner_base}/wallet"))
        .header("Authorization", &bearer)
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(info["wallet_did"], wallet_did);
    assert_eq!(info["operations"].as_array().unwrap().len(), 3);

    // 2. Connect Stripe account via POST /api/v1/accounts; verify GET never leaks `api_key`.
    let connected = http
        .post(format!("{owner_base}/accounts"))
        .header("Authorization", &bearer)
        .json(&json!({
            "handle": "stripe-main",
            "credential": { "type": "stripe", "api_key": "sk_test_mock_secret" }
        }))
        .send()
        .await?;
    assert_eq!(connected.status(), StatusCode::CREATED);
    let accounts_raw = http
        .get(format!("{owner_base}/accounts"))
        .header("Authorization", &bearer)
        .send()
        .await?
        .text()
        .await?;
    assert!(!accounts_raw.contains("sk_test_mock_secret"));

    // 3. Pair Bob's external did:webvh agent via Owner Control API
    let ch_res: Value = http
        .post(format!("{owner_base}/agents/challenges"))
        .header("Authorization", &bearer)
        .json(&json!({ "did": bob_agent.did }))
        .send()
        .await?
        .json()
        .await?;
    let challenge = ch_res["challenge"].as_str().unwrap();
    let now = identity::now();
    let enroll_jws = bob_agent
        .sign(
            ENROLL_TYP,
            &json!({
                "iss": bob_agent.did,
                "aud": wallet_did,
                "nonce": challenge,
                "purpose": "agent-authentication",
                "iat": now,
                "exp": now + 120
            }),
        )
        .await?;
    let enrolled: Value = http
        .post(format!("{owner_base}/agents/enroll"))
        .header("Authorization", &bearer)
        .json(&json!({ "proof": enroll_jws }))
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(enrolled["pre_rotation"], true);
    assert_eq!(enrolled["domain"], "bob.example");

    // 4. Create Stripe bounded refund grant: max $50.00 (5000 cents), auto <= $25.00 (2500 cents),
    //    step-up > $25.00 with 600-second decoupled human approval_ttl, max 3 calls.
    let grant_res: Value = http
        .post(format!("{owner_base}/grants"))
        .header("Authorization", &bearer)
        .json(&json!({
            "agent": bob_agent.did,
            "credential": "stripe-main",
            "op": STRIPE_REFUND,
            "target": {
                "max_amount_cents": 5000,
                "currency": "usd",
                "step_up_above_cents": 2500
            },
            "expires": identity::now() + 3600,
            "limit": 10,
            "daily_limit": 4,
            "step_up": false,
            "approval_ttl": 600
        }))
        .send()
        .await?
        .json()
        .await?;
    let grant_id = grant_res["grant_id"].as_str().unwrap().to_owned();

    // 5a. Auto-approved refund ($18.50 <= $25.00 threshold) succeeds in 1 round-trip!
    //     Simultaneously revoke an unrelated second grant while the 300ms Stripe HTTP call is in flight (proves H1 fix!).
    let extra_grant: Value = http
        .post(format!("{owner_base}/grants"))
        .header("Authorization", &bearer)
        .json(&json!({
            "agent": bob_agent.did,
            "credential": "stripe-main",
            "op": STRIPE_REFUND,
            "target": { "max_amount_cents": 1000, "currency": "usd" },
            "expires": identity::now() + 3600,
            "limit": 1,
            "step_up": false
        }))
        .send()
        .await?
        .json()
        .await?;
    let extra_grant_id = extra_grant["grant_id"].as_str().unwrap().to_owned();

    let small_args = json!({
        "charge": "ch_small1850",
        "amount_cents": 1850,
        "currency": "usd",
        "reason": "requested_by_customer"
    });
    let small_jws = intent(
        &bob_agent,
        &wallet_did,
        &grant_id,
        STRIPE_REFUND,
        &small_args,
        identity::now(),
    )
    .await?;

    let invoke_fut = http
        .post(format!("http://{public_addr}/v1/invoke"))
        .header("Signet-Intent", &small_jws)
        .json(&json!({ "op": STRIPE_REFUND, "args": small_args }))
        .send();

    let revoke_fut = async {
        tokio::time::sleep(Duration::from_millis(30)).await;
        let started = std::time::Instant::now();
        let res = http
            .post(format!("{owner_base}/grants/{extra_grant_id}/revoke"))
            .header("Authorization", &bearer)
            .send()
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        // Must complete well before the 300ms Stripe HTTP call finishes!
        assert!(started.elapsed() < Duration::from_millis(180));
    };

    let (small_resp, _) = tokio::join!(invoke_fut, revoke_fut);
    let small_resp = small_resp?;
    assert_eq!(small_resp.status(), StatusCode::OK);
    let small_json: Value = small_resp.json().await?;
    assert_eq!(small_json["status"], "completed");
    assert_eq!(small_json["result"]["refund_id"], "re_test_999");
    assert_eq!(small_json["result"]["amount_cents"], 1850);

    // 5b. Prompt-injected $5,000.00 (500_000 cents > 5,000 ceiling) blocked cold BEFORE touching Stripe!
    let calls_before = stripe_state.calls.load(Ordering::SeqCst);
    let attack_args = json!({
        "charge": "ch_attack5000",
        "amount_cents": 500_000,
        "currency": "usd"
    });
    let attack_jws = intent(
        &bob_agent,
        &wallet_did,
        &grant_id,
        STRIPE_REFUND,
        &attack_args,
        identity::now(),
    )
    .await?;
    let attack_resp = http
        .post(format!("http://{public_addr}/v1/invoke"))
        .header("Signet-Intent", &attack_jws)
        .json(&json!({ "op": STRIPE_REFUND, "args": attack_args }))
        .send()
        .await?;
    assert_eq!(attack_resp.status(), StatusCode::FORBIDDEN);
    assert_eq!(stripe_state.calls.load(Ordering::SeqCst), calls_before);

    // 5c. $42.00 refund (4200 cents: > $25 step-up threshold, <= $50 ceiling) triggers hybrid step-up:
    //     Returns HTTP 202 Pending `{attempt_id, expires_at}` with ~600s decoupled TTL, fires webhook,
    //     executes on `POST /api/v1/attempts/{id}/approve`, and delivers receipt on signed `result` query!
    let mut sse_rx = service.subscribe_events();
    let step_args = json!({
        "charge": "ch_step4200",
        "amount_cents": 4200,
        "currency": "usd",
        "reason": "duplicate"
    });
    let step_jws = intent(
        &bob_agent,
        &wallet_did,
        &grant_id,
        STRIPE_REFUND,
        &step_args,
        identity::now(),
    )
    .await?;
    let step_resp = http
        .post(format!("http://{public_addr}/v1/invoke"))
        .header("Signet-Intent", &step_jws)
        .json(&json!({ "op": STRIPE_REFUND, "args": step_args }))
        .send()
        .await?;
    assert_eq!(step_resp.status(), StatusCode::ACCEPTED);
    let pending_json: Value = step_resp.json().await?;
    assert_eq!(pending_json["status"], "pending");
    let attempt_id = pending_json["attempt_id"].as_str().unwrap().to_owned();
    // Prove decoupled clock: expires_at is > 500s in the future, NOT capped at the 60s JWS exp!
    assert!(pending_json["expires_at"].as_i64().unwrap() >= identity::now() + 500);

    // Verify SSE broadcast & formatted parsed_args (`42.00 USD`)
    let sse_evt = tokio::time::timeout(Duration::from_secs(2), sse_rx.recv()).await??;
    assert_eq!(sse_evt.kind, "approval_requested");
    assert_eq!(sse_evt.attempt_id, attempt_id);
    assert_eq!(
        sse_evt.parsed_args.as_ref().unwrap()["amount_formatted"],
        "42.00 USD"
    );

    // Verify outbound webhook received the structured event too.
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(!webhook_events.lock().await.is_empty());

    // Owner approves via headless API -> Mode A dispatches immediately to Stripe with Idempotency-Key.
    let approved_resp: Value = http
        .post(format!("{owner_base}/attempts/{attempt_id}/approve"))
        .header("Authorization", &bearer)
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(approved_resp["state"], "executed");
    assert_eq!(approved_resp["result"]["refund_id"], "re_test_999");

    // Agent retrieves completed result using a signed AttemptQuery JWS (and replay is rejected).
    let q_now = identity::now();
    let q_jws = bob_agent
        .sign(
            RESULT_TYP,
            &serde_json::to_value(AttemptQuery {
                ver: 1,
                iss: bob_agent.did.clone(),
                aud: wallet_did.clone(),
                attempt_id: attempt_id.clone(),
                iat: q_now,
                exp: q_now + 60,
                jti: identity::nonce(),
            })?,
        )
        .await?;

    let resumed = http
        .post(format!(
            "http://{public_addr}/v1/attempts/{attempt_id}/result"
        ))
        .header("Signet-Intent", &q_jws)
        .send()
        .await?;
    assert_eq!(resumed.status(), StatusCode::OK);
    let resumed_json: Value = resumed.json().await?;
    assert_eq!(resumed_json["status"], "completed");
    assert_eq!(resumed_json["result"]["amount_cents"], 4200);

    // Replaying the same AttemptQuery JWS must fail closed!
    let replay_resumed = http
        .post(format!(
            "http://{public_addr}/v1/attempts/{attempt_id}/result"
        ))
        .header("Signet-Intent", &q_jws)
        .send()
        .await?;
    assert_eq!(replay_resumed.status(), StatusCode::FORBIDDEN);

    // 6. Exercise dynamic `/mcp` Streamable HTTP endpoint (initialize -> tools/list -> tools/call)
    //    and verify H2 `BoundedSessionManager` rejects session #5 when max_sessions == 4.
    let mcp_url = format!("http://{public_addr}/mcp");
    let mcp_headers = |sid: Option<&str>| {
        let mut h = reqwest::header::HeaderMap::new();
        h.insert("content-type", "application/json".parse().unwrap());
        h.insert(
            "accept",
            "application/json, text/event-stream".parse().unwrap(),
        );
        if let Some(s) = sid {
            h.insert("mcp-session-id", s.parse().unwrap());
            h.insert("mcp-protocol-version", "2025-03-26".parse().unwrap());
        }
        h
    };
    let parse_mcp_sse = |raw: &str| -> Value {
        if let Ok(v) = serde_json::from_str::<Value>(raw) {
            return v;
        }
        let line = raw
            .lines()
            .find_map(|l| {
                let d = l.strip_prefix("data:")?.trim();
                (!d.is_empty()).then_some(d)
            })
            .expect("non-empty SSE data line");
        serde_json::from_str(line).expect("JSON-RPC SSE payload")
    };

    let init_body = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-03-26",
            "capabilities": {},
            "clientInfo": { "name": "test-mcp", "version": "1.0" }
        }
    });
    let init_res = http
        .post(&mcp_url)
        .headers(mcp_headers(None))
        .json(&init_body)
        .send()
        .await?;
    assert_eq!(init_res.status(), StatusCode::OK);
    let sid = init_res
        .headers()
        .get("mcp-session-id")
        .unwrap()
        .to_str()?
        .to_owned();
    let _ = init_res.text().await?;
    http.post(&mcp_url)
        .headers(mcp_headers(Some(&sid)))
        .json(&json!({ "jsonrpc": "2.0", "method": "notifications/initialized", "params": {} }))
        .send()
        .await?;

    let list_raw = http
        .post(&mcp_url)
        .headers(mcp_headers(Some(&sid)))
        .json(&json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {} }))
        .send()
        .await?
        .text()
        .await?;
    let listed = parse_mcp_sse(&list_raw);
    let tool_names: Vec<&str> = listed["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    assert!(tool_names.contains(&STRIPE_REFUND));
    assert!(tool_names.contains(&COMMENT));
    assert!(tool_names.contains(&GET));

    // Call Stripe auto refund over `/mcp` (`tools/call` + `Signet-Intent` header) using remaining allowance!
    let mcp_args = json!({
        "charge": "ch_mcp1200",
        "amount_cents": 1200,
        "currency": "usd"
    });
    let mcp_jws = intent(
        &bob_agent,
        &wallet_did,
        &grant_id,
        STRIPE_REFUND,
        &mcp_args,
        identity::now(),
    )
    .await?;
    let mut call_h = mcp_headers(Some(&sid));
    call_h.insert("signet-intent", mcp_jws.parse().unwrap());
    let call_raw = http
        .post(&mcp_url)
        .headers(call_h)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": { "name": STRIPE_REFUND, "arguments": mcp_args }
        }))
        .send()
        .await?
        .text()
        .await?;
    let call_val = parse_mcp_sse(&call_raw);
    assert_ne!(call_val["result"]["isError"], json!(true));
    let inner_res: Value =
        serde_json::from_str(call_val["result"]["content"][0]["text"].as_str().unwrap())?;
    assert_eq!(inner_res["refund_id"], "re_test_999");

    // Exhaust the remaining 3 MCP session slots (total cap = 4), then verify slot #5 is rejected (H2)!
    for _ in 0..3 {
        let r = http
            .post(&mcp_url)
            .headers(mcp_headers(None))
            .json(&init_body)
            .send()
            .await?;
        assert_eq!(r.status(), StatusCode::OK);
    }
    let overflow = http
        .post(&mcp_url)
        .headers(mcp_headers(None))
        .json(&init_body)
        .send()
        .await?;
    assert_ne!(overflow.status(), StatusCode::OK);

    // 7. Verify M3 file permissions (`0600` on `policy.sqlite` and `wallet.age`).
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for name in ["wallet.age", "policy.sqlite"] {
            let mode = std::fs::metadata(wallet_dir.join(name))?
                .permissions()
                .mode();
            assert_eq!(
                mode & 0o077,
                0,
                "{name} had non-owner permissions: {mode:o}"
            );
        }
    }

    // 8. Spec #1 regression: EUR charge lied about as `"currency": "usd"` by the agent is blocked
    //    at `GET /v1/charges/{id}` preflight BEFORE `POST /v1/refunds` is ever called!
    let mutations_before_eur = stripe_state.calls.load(Ordering::SeqCst);
    let eur_args = json!({
        "charge": "ch_eur_wrong_currency",
        "amount_cents": 1000,
        "currency": "usd"
    });
    let eur_jws = intent(
        &bob_agent,
        &wallet_did,
        &grant_id,
        STRIPE_REFUND,
        &eur_args,
        identity::now(),
    )
    .await?;
    let eur_resp = http
        .post(format!("http://{public_addr}/v1/invoke"))
        .header("Signet-Intent", &eur_jws)
        .json(&json!({ "op": STRIPE_REFUND, "args": eur_args }))
        .send()
        .await?;
    assert_eq!(eur_resp.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        stripe_state.calls.load(Ordering::SeqCst),
        mutations_before_eur
    );

    // 9. Spec #2 regression: Cumulative per-charge cap! `ch_step4200` already had $42.00 refunded;
    //    a second $20.00 partial refund ($62.00 cumulative > $50.00 cap) is rejected BEFORE touching Stripe!
    let second_partial = json!({
        "charge": "ch_step4200",
        "amount_cents": 2000,
        "currency": "usd"
    });
    let second_jws = intent(
        &bob_agent,
        &wallet_did,
        &grant_id,
        STRIPE_REFUND,
        &second_partial,
        identity::now(),
    )
    .await?;
    let partial_resp = http
        .post(format!("http://{public_addr}/v1/invoke"))
        .header("Signet-Intent", &second_jws)
        .json(&json!({ "op": STRIPE_REFUND, "args": second_partial }))
        .send()
        .await?;
    assert_eq!(partial_resp.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        stripe_state.calls.load(Ordering::SeqCst),
        mutations_before_eur
    );

    // 10. Spec #3 regression: Caller-supplied `idempotency_key` + deterministic `attempt_id_for(iss, jti)`
    //     survive lost responses without double-refunding or burning a second call!
    let idem_args = json!({
        "charge": "ch_idem_safe",
        "amount_cents": 1500,
        "currency": "usd",
        "idempotency_key": "ticket-77-refund-1"
    });
    let idem_jws_1 = intent(
        &bob_agent,
        &wallet_did,
        &grant_id,
        STRIPE_REFUND,
        &idem_args,
        identity::now(),
    )
    .await?;
    let (_, idem_claims_1) = identity::inspect::<Intent>(&idem_jws_1)?;
    let expected_attempt_id = identity::attempt_id_for(&bob_agent.did, &idem_claims_1.jti);

    let first_idem_resp: Value = http
        .post(format!("http://{public_addr}/v1/invoke"))
        .header("Signet-Intent", &idem_jws_1)
        .json(&json!({ "op": STRIPE_REFUND, "args": idem_args }))
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(first_idem_resp["attempt_id"], expected_attempt_id);
    let mutations_after_first = stripe_state.calls.load(Ordering::SeqCst);

    // Retry with a BRAND NEW signed JWS (`jti` #2) carrying the same `idempotency_key` (simulating lost response):
    // returns the exact cached receipt with ZERO extra Stripe POST calls!
    let idem_jws_2 = intent(
        &bob_agent,
        &wallet_did,
        &grant_id,
        STRIPE_REFUND,
        &idem_args,
        identity::now(),
    )
    .await?;
    let retry_idem_resp: Value = http
        .post(format!("http://{public_addr}/v1/invoke"))
        .header("Signet-Intent", &idem_jws_2)
        .json(&json!({ "op": STRIPE_REFUND, "args": idem_args }))
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(retry_idem_resp["attempt_id"], expected_attempt_id);
    assert_eq!(retry_idem_resp["result"]["amount_cents"], 1500);
    assert_eq!(
        stripe_state.calls.load(Ordering::SeqCst),
        mutations_after_first
    );

    // Daily limit check: `daily_limit` was 4, and we have now used 4 non-rejected attempts today
    // ($18.50, $42.00, $12.00 MCP, $15.00 idempotent). A 5th distinct call today must fail!
    let fifth_args = json!({
        "charge": "ch_fifth_today",
        "amount_cents": 500,
        "currency": "usd"
    });
    let fifth_jws = intent(
        &bob_agent,
        &wallet_did,
        &grant_id,
        STRIPE_REFUND,
        &fifth_args,
        identity::now(),
    )
    .await?;
    assert_eq!(
        http.post(format!("http://{public_addr}/v1/invoke"))
            .header("Signet-Intent", &fifth_jws)
            .json(&json!({ "op": STRIPE_REFUND, "args": fifth_args }))
            .send()
            .await?
            .status(),
        StatusCode::FORBIDDEN
    );

    // 11. Standards #1 regression: disconnecting `stripe-main` revokes all active grants on that handle,
    //     so reconnecting a different Stripe account under `stripe-main` cannot inherit old grants!
    assert_eq!(
        http.delete(format!("{owner_base}/accounts/stripe-main"))
            .header("Authorization", &bearer)
            .send()
            .await?
            .status(),
        StatusCode::OK
    );
    let grants_after_disconnect: Value = http
        .get(format!("{owner_base}/grants"))
        .header("Authorization", &bearer)
        .send()
        .await?
        .json()
        .await?;
    assert!(
        grants_after_disconnect["grants"]
            .as_array()
            .unwrap()
            .iter()
            .all(|g| g["revoked"] == json!(true))
    );

    Ok(())
}

#[tokio::test]
async fn approval_after_stale_did_cache_s3_url_scrubbing_reenroll_continuity_and_embedded_fencing()
-> Result<()> {
    let tmp = tempdir()?;
    let wallet_dir = tmp.path().join("wallet");
    std::fs::create_dir_all(&wallet_dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&wallet_dir, std::fs::Permissions::from_mode(0o700))?;
    }
    let pass = SecretString::from("correct-horse-battery-staple-99".to_owned());
    let wallet_id = LocalIdentity::create("https://wallet.example/standards", false).await?;
    let wallet_did = wallet_id.did.clone();

    // Standards #2b: include a legacy malformed credential alongside valid ones—`Vault::open`
    // and `runtime::open_with_config` MUST still open so the owner can delete/repair or export!
    let mut initial_vault = Vault {
        identity: Some(wallet_id),
        ..Default::default()
    };
    initial_vault.credentials.insert(
        "legacy-broken".into(),
        signet_core::vault::Credential::Github {
            token: zeroize::Zeroizing::new("bad token with spaces".into()),
        },
    );
    initial_vault.save(&wallet_dir.join("wallet.age"), &pass, true)?;

    let bob = LocalIdentity::create("https://bob.example/agent", false).await?;
    let mirror = tmp.path().join("mirror");
    std::fs::create_dir_all(&mirror)?;
    std::fs::write(
        mirror.join(runtime::identity_filename(&bob.did)),
        &bob.history,
    )?;

    // Mock Stripe for delayed approval after >5-minute DID cache expiry
    let stripe_state = MockStripeState::default();
    let stripe_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let stripe_addr = stripe_listener.local_addr()?;
    let stripe_router = Router::new()
        .route(
            "/v1/charges/{id}",
            axum::routing::get(mock_stripe_get_charge),
        )
        .route("/v1/refunds", post(mock_stripe_refund))
        .with_state(stripe_state.clone());
    tokio::spawn(async move {
        let _ = axum::serve(stripe_listener, stripe_router).await;
    });

    let svc = runtime::open_with_config(
        &wallet_dir,
        pass.clone(),
        RuntimeConfig {
            history_dir: Some(mirror),
            approval_webhook: None,
            step_up_wait: Duration::from_millis(50),
            egress: EgressClient::loopback_for_test(&format!("http://{stripe_addr}"))?,
        },
    )
    .await?;

    // Owner repairs/deletes the legacy broken credential cleanly!
    svc.disconnect_account("legacy-broken").await?;

    // Enroll Bob, then attempt re-enrollment with a FORKED/unrelated history claiming the same DID -> rejected!
    let ch1 = svc.create_challenge(&bob.did).await?;
    let t = identity::now();
    let p1 = bob
        .sign(
            ENROLL_TYP,
            &json!({"iss": bob.did, "aud": wallet_did, "nonce": ch1, "purpose": "agent-authentication", "iat": t, "exp": t + 120}),
        )
        .await?;
    svc.enroll_agent(&p1).await?;

    let sqlite =
        SqlitePolicyStore::open(&wallet_dir.join("policy.sqlite"), wallet_did.clone()).await?;
    let ch2 = sqlite.challenge(&bob.did).await?;
    let p2 = bob
        .sign(
            ENROLL_TYP,
            &json!({"iss": bob.did, "aud": wallet_did, "nonce": ch2, "purpose": "agent-authentication", "iat": t, "exp": t + 120}),
        )
        .await?;
    let unrelated = LocalIdentity::create("https://bob.example/agent", false).await?;
    assert!(sqlite.enroll(&p2, &unrelated.history).await.is_err());

    // Connect S3 + Stripe
    svc.connect_account(
        "s3-local".into(),
        signet_core::vault::Credential::S3 {
            region: "us-east-1".into(),
            endpoint: "http://127.0.0.1:9000".into(),
            access_key: "AKIA_TEST".into(),
            secret_key: zeroize::Zeroizing::new("SECRET_TEST_123456".into()),
        },
    )
    .await?;
    svc.connect_account(
        "stripe-local".into(),
        signet_core::vault::Credential::Stripe {
            api_key: zeroize::Zeroizing::new("sk_test_mock_secret".into()),
        },
    )
    .await?;

    // Standards #3 regression: synchronous S3 capability issuance MUST NOT leave bearer URL in SQLite!
    let s3_grant = svc
        .create_grant(&Grant {
            agent: bob.did.clone(),
            credential: "s3-local".into(),
            op: GET.into(),
            target: json!({"bucket": "test-bucket", "key": "doc.txt"}),
            expires: identity::now() + 600,
            limit: 2,
            daily_limit: None,
            step_up: false,
            approval_ttl: 300,
        })
        .await?;
    let s3_args = json!({"bucket": "test-bucket", "key": "doc.txt"});
    let s3_jws = intent(&bob, &wallet_did, &s3_grant, GET, &s3_args, identity::now()).await?;
    let s3_out = svc.invoke(&s3_jws, GET, s3_args).await?;
    assert!(s3_out["url"].as_str().unwrap().contains("X-Amz-Signature="));

    let lingering: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM attempts WHERE state='capability_issued' AND result_json IS NOT NULL",
    )
    .fetch_one(&sqlite.pool)
    .await?;
    assert_eq!(
        lingering, 0,
        "S3 bearer URL must never persist in SQLite after delivery"
    );

    // Spec #4 regression: Step-up approval AFTER the 5-minute DID cache expires (`refreshed` aged to now - 400)
    // refreshes the DID projection cleanly and executes the Stripe refund instead of getting stuck in `ready`!
    let stripe_grant = svc
        .create_grant(&Grant {
            agent: bob.did.clone(),
            credential: "stripe-local".into(),
            op: STRIPE_REFUND.into(),
            target: json!({"max_amount_cents": 5000, "currency": "usd"}),
            expires: identity::now() + 1800,
            limit: 2,
            daily_limit: None,
            step_up: true,
            approval_ttl: 900,
        })
        .await?;
    let st_args = json!({"charge": "ch_delayed_approve", "amount_cents": 2500, "currency": "usd"});
    let st_jws = intent(
        &bob,
        &wallet_did,
        &stripe_grant,
        STRIPE_REFUND,
        &st_args,
        identity::now(),
    )
    .await?;
    let pending_out = svc
        .invoke_structured(&st_jws, STRIPE_REFUND, st_args)
        .await?;
    let InvokeOutcome::Pending { attempt_id, .. } = pending_out else {
        panic!("expected pending step-up");
    };

    // Simulate 6.5 minutes passing so `agents.refreshed` is stale (> 300s), while inside 15-min `approval_ttl`!
    sqlx::query("UPDATE agents SET refreshed=? WHERE did=?")
        .bind(identity::now() - 400)
        .bind(&bob.did)
        .execute(&sqlite.pool)
        .await?;

    let approved = svc.approve_attempt(&attempt_id).await?;
    assert_eq!(approved.state, "executed");
    assert_eq!(approved.result.unwrap()["refund_id"], "re_test_999");

    // Standards #2a regression: embedded `runtime::open` enforces single-instance lock AND `handed-off` fencing!
    assert!(
        runtime::open(&wallet_dir, pass.clone(), None)
            .await
            .is_err(),
        "second concurrent embedded WalletService instance must fail lock"
    );
    sqlite.pool.close().await;
    drop(svc);

    let handoff_bundle = tmp.path().join("handoff.age");
    signet_core::transfer::export(&wallet_dir, &handoff_bundle, &pass, true).await?;
    assert!(
        runtime::open(&wallet_dir, pass, None).await.is_err(),
        "embedded WalletService must refuse to open a handed-off source directory"
    );

    Ok(())
}

#[tokio::test]
async fn adr_0006_shared_agent_two_owners_concurrent_access_requests_restart_and_transfer()
-> Result<()> {
    let tmp = tempdir()?;
    let pass = SecretString::from("correct-horse-battery-staple-99".to_owned());

    // Shared agent operated by Bob ("bob_agent") serves BOTH Alice and Carol under the SAME DID!
    let bob_agent = LocalIdentity::create("https://bob.example/shared-agent", true).await?;
    let mirror = tmp.path().join("mirror");
    std::fs::create_dir_all(&mirror)?;
    std::fs::write(
        mirror.join(runtime::identity_filename(&bob_agent.did)),
        &bob_agent.history,
    )?;

    let setup_wallet = |name: &str| {
        let dir = tmp.path().join(name);
        let pass_c = pass.clone();
        let mirror_c = mirror.clone();
        let addr = format!("https://{name}.wallet.example/main");
        async move {
            std::fs::create_dir_all(&dir)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))?;
            }
            let wid = LocalIdentity::create(&addr, false).await?;
            Vault {
                identity: Some(wid),
                ..Default::default()
            }
            .save(&dir.join("wallet.age"), &pass_c, true)?;
            let svc = runtime::open(&dir, pass_c, Some(mirror_c)).await?;

            let own_l = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
            let own_addr = own_l.local_addr()?;
            let pub_l = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
            let pub_addr = pub_l.local_addr()?;
            let (tx1, rx1) = tokio::sync::oneshot::channel::<()>();
            let (tx2, rx2) = tokio::sync::oneshot::channel::<()>();
            let s1 = svc.clone();
            let h1 = tokio::spawn(async move {
                let _ = axum::serve(own_l, owner::router(s1, own_addr))
                    .with_graceful_shutdown(async move {
                        let _ = rx1.await;
                    })
                    .await;
            });
            let s2 = svc.clone();
            let h2 = tokio::spawn(async move {
                let _ = axum::serve(
                    pub_l,
                    mcp::router(s2, vec!["127.0.0.1".into(), "localhost".into()])
                        .into_make_service_with_connect_info::<SocketAddr>(),
                )
                .with_graceful_shutdown(async move {
                    let _ = rx2.await;
                })
                .await;
            });
            Ok::<_, anyhow::Error>((dir, svc, own_addr, pub_addr, tx1, tx2, h1, h2))
        }
    };

    let (alice_dir, alice_svc, alice_own, alice_pub, alice_tx1, alice_tx2, alice_h1, alice_h2) =
        setup_wallet("alice").await?;
    let (_carol_dir, carol_svc, carol_own, carol_pub, _c_tx1, _c_tx2, _carol_h1, _carol_h2) =
        setup_wallet("carol").await?;

    let http = reqwest::Client::builder().no_proxy().build()?;
    let alice_bearer = format!("Bearer {}", alice_svc.owner_token);
    let carol_bearer = format!("Bearer {}", carol_svc.owner_token);
    let alice_did = alice_svc.store.wallet_did().to_owned();
    let carol_did = carol_svc.store.wallet_did().to_owned();

    // 1. Verify `/mcp` `tools/list` does NOT leak host setup or access-request tools to the LLM!
    let init_res = http
        .post(format!("http://{alice_pub}/mcp"))
        .header("content-type", "application/json")
        .header("accept", "application/json, text/event-stream")
        .json(&json!({
            "jsonrpc": "2.0", "id": 1, "method": "initialize",
            "params": {"protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}}
        }))
        .send()
        .await?;
    let sid = init_res
        .headers()
        .get("mcp-session-id")
        .unwrap()
        .to_str()?
        .to_owned();
    let _ = init_res.text().await?;
    http.post(format!("http://{alice_pub}/mcp"))
        .header("content-type", "application/json")
        .header("accept", "application/json, text/event-stream")
        .header("mcp-session-id", &sid)
        .header("mcp-protocol-version", "2025-03-26")
        .json(&json!({"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}}))
        .send()
        .await?;
    let list_text = http
        .post(format!("http://{alice_pub}/mcp"))
        .header("content-type", "application/json")
        .header("accept", "application/json, text/event-stream")
        .header("mcp-session-id", &sid)
        .header("mcp-protocol-version", "2025-03-26")
        .json(&json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}))
        .send()
        .await?
        .text()
        .await?;
    assert!(!list_text.contains("access_request") && !list_text.contains("host"));

    // 2. Alice and Carol connect their own S3 accounts AND authorize Bob's host separately (zero grants!).
    http.post(format!("http://{alice_own}/api/v1/accounts"))
        .header("Authorization", &alice_bearer)
        .json(&json!({
            "handle": "alice-s3",
            "credential": {
                "type": "s3", "region": "us-east-1", "endpoint": "http://127.0.0.1:9001",
                "access_key": "AKIA_ALICE", "secret_key": "ALICE_SECRET_KEY_123"
            }
        }))
        .send()
        .await?;
    http.post(format!("http://{carol_own}/api/v1/accounts"))
        .header("Authorization", &carol_bearer)
        .json(&json!({
            "handle": "carol-s3",
            "credential": {
                "type": "s3", "region": "us-east-1", "endpoint": "http://127.0.0.1:9002",
                "access_key": "AKIA_CAROL", "secret_key": "CAROL_SECRET_KEY_456"
            }
        }))
        .send()
        .await?;

    let alice_host: Value = http
        .post(format!("http://{alice_own}/api/v1/hosts"))
        .header("Authorization", &alice_bearer)
        .json(&json!({ "label": "Bob Shared Host" }))
        .send()
        .await?
        .json()
        .await?;
    let alice_host_id = alice_host["id"].as_str().unwrap().to_owned();
    let alice_host_tok = format!("Bearer {}", alice_host["token"].as_str().unwrap());

    let carol_host: Value = http
        .post(format!("http://{carol_own}/api/v1/hosts"))
        .header("Authorization", &carol_bearer)
        .json(&json!({ "label": "Bob Shared Host" }))
        .send()
        .await?
        .json()
        .await?;
    let carol_host_id = carol_host["id"].as_str().unwrap().to_owned();
    let carol_host_tok = format!("Bearer {}", carol_host["token"].as_str().unwrap());

    // 3. Automated host pairing of `bob_agent` on BOTH wallets over `/v1/hosts/challenges` + `/v1/hosts/enroll`.
    for (pub_addr, w_did, h_tok, own_addr, own_bearer) in [
        (
            alice_pub,
            &alice_did,
            &alice_host_tok,
            alice_own,
            &alice_bearer,
        ),
        (
            carol_pub,
            &carol_did,
            &carol_host_tok,
            carol_own,
            &carol_bearer,
        ),
    ] {
        let ch: Value = http
            .post(format!("http://{pub_addr}/v1/hosts/challenges"))
            .header("Authorization", h_tok)
            .json(&json!({ "did": bob_agent.did }))
            .send()
            .await?
            .json()
            .await?;
        let now = identity::now();
        let enroll_proof = bob_agent
            .sign(
                ENROLL_TYP,
                &json!({
                    "iss": bob_agent.did, "aud": w_did, "nonce": ch["challenge"],
                    "purpose": "agent-authentication", "iat": now, "exp": now + 120
                }),
            )
            .await?;
        let enr = http
            .post(format!("http://{pub_addr}/v1/hosts/enroll"))
            .header("Authorization", h_tok)
            .json(&json!({ "proof": enroll_proof }))
            .send()
            .await?;
        assert_eq!(enr.status(), StatusCode::CREATED);

        // Zero provider grants created by pairing!
        let grants: Value = http
            .get(format!("http://{own_addr}/api/v1/grants"))
            .header("Authorization", own_bearer)
            .send()
            .await?
            .json()
            .await?;
        assert_eq!(grants["grants"].as_array().unwrap().len(), 0);
    }

    let sign_ar = |aud: String, host_id: String, req_id: &str, target: Value, limit: i64| {
        let agent_ref = &bob_agent;
        let req_id_s = req_id.to_owned();
        async move {
            let t = identity::now();
            let claims = AccessRequestClaims {
                ver: 1,
                iss: agent_ref.did.clone(),
                aud,
                host_id,
                request_id: req_id_s,
                op: GET.into(),
                target,
                limit,
                daily_limit: None,
                expires_in: 600,
                step_up: None,
                iat: t,
                exp: t + 60,
                jti: identity::nonce(),
            };
            agent_ref
                .sign(ACCESS_REQUEST_TYP, &serde_json::to_value(claims)?)
                .await
        }
    };

    // 4a. Routing / cross-wallet guard (ADR-0006 Point 2): sending a valid proof signed for Carol's wallet
    //     to Alice's wallet (or using Carol's host token on Alice's wallet) MUST be rejected!
    let wrong_wallet_proof = sign_ar(
        carol_did.clone(),
        alice_host_id.clone(),
        "wrong-aud",
        json!({"bucket": "alice-bucket", "key": "q4.pdf"}),
        1,
    )
    .await?;
    assert_eq!(
        http.post(format!("http://{alice_pub}/v1/access-requests"))
            .header("Authorization", &alice_host_tok)
            .json(&json!({ "proof": wrong_wallet_proof }))
            .send()
            .await?
            .status(),
        StatusCode::FORBIDDEN
    );

    // 4b. Host submits concurrent access requests:
    //     - On Alice's wallet: TWO concurrent S3 targets (`q4.pdf` and `q3.pdf`) for the SAME agent + tool!
    //     - On Carol's wallet: ONE S3 target (`secret.pdf`).
    let alice_q4_target = json!({"bucket": "alice-bucket", "key": "q4.pdf"});
    let alice_q3_target = json!({"bucket": "alice-bucket", "key": "q3.pdf"});
    let carol_target = json!({"bucket": "carol-bucket", "key": "secret.pdf"});

    let ar_alice_q4_jws = sign_ar(
        alice_did.clone(),
        alice_host_id.clone(),
        "task-alice-q4",
        alice_q4_target.clone(),
        3,
    )
    .await?;
    let ar_alice_q4_res = http
        .post(format!("http://{alice_pub}/v1/access-requests"))
        .header("Authorization", &alice_host_tok)
        .json(&json!({ "proof": ar_alice_q4_jws }))
        .send()
        .await?;
    assert_eq!(ar_alice_q4_res.status(), StatusCode::ACCEPTED);
    let ar_alice_q4: Value = ar_alice_q4_res.json().await?;
    let alice_q4_req_id = ar_alice_q4["id"].as_str().unwrap().to_owned();

    // Idempotent retry with identical content returns 200 OK and the SAME access request ID!
    let retry_same_jws = sign_ar(
        alice_did.clone(),
        alice_host_id.clone(),
        "task-alice-q4",
        alice_q4_target.clone(),
        3,
    )
    .await?;
    let retry_same = http
        .post(format!("http://{alice_pub}/v1/access-requests"))
        .header("Authorization", &alice_host_tok)
        .json(&json!({ "proof": retry_same_jws }))
        .send()
        .await?;
    assert_eq!(retry_same.status(), StatusCode::OK);
    assert_eq!(
        retry_same.json::<Value>().await?["id"],
        json!(alice_q4_req_id)
    );

    // Reusing `task-alice-q4` with CHANGED target returns 409 Conflict!
    let conflict_jws = sign_ar(
        alice_did.clone(),
        alice_host_id.clone(),
        "task-alice-q4",
        json!({"bucket": "alice-bucket", "key": "tampered.pdf"}),
        3,
    )
    .await?;
    assert_eq!(
        http.post(format!("http://{alice_pub}/v1/access-requests"))
            .header("Authorization", &alice_host_tok)
            .json(&json!({ "proof": conflict_jws }))
            .send()
            .await?
            .status(),
        StatusCode::CONFLICT
    );

    // Second concurrent request on Alice's wallet for `q3.pdf` (same agent, wallet, tool)
    let ar_alice_q3_jws = sign_ar(
        alice_did.clone(),
        alice_host_id.clone(),
        "task-alice-q3",
        alice_q3_target.clone(),
        1,
    )
    .await?;
    let ar_alice_q3: Value = http
        .post(format!("http://{alice_pub}/v1/access-requests"))
        .header("Authorization", &alice_host_tok)
        .json(&json!({ "proof": ar_alice_q3_jws }))
        .send()
        .await?
        .json()
        .await?;
    let alice_q3_req_id = ar_alice_q3["id"].as_str().unwrap().to_owned();

    // Concurrent request on Carol's wallet
    let ar_carol_jws = sign_ar(
        carol_did.clone(),
        carol_host_id.clone(),
        "task-carol-secret",
        carol_target.clone(),
        1,
    )
    .await?;
    let ar_carol: Value = http
        .post(format!("http://{carol_pub}/v1/access-requests"))
        .header("Authorization", &carol_host_tok)
        .json(&json!({ "proof": ar_carol_jws }))
        .send()
        .await?
        .json()
        .await?;
    let carol_req_id = ar_carol["id"].as_str().unwrap().to_owned();

    // Verify Alice's human-readable prompt wording (`action_prompt`)
    let alice_reqs: Value = http
        .get(format!("http://{alice_own}/api/v1/access-requests"))
        .header("Authorization", &alice_bearer)
        .send()
        .await?
        .json()
        .await?;
    assert!(
        alice_reqs["access_requests"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["action_prompt"] == "Issue one download link for alice-bucket/q3.pdf")
    );

    // 5. Decisions while host is offline / restarting:
    //    - Alice approves `q4.pdf` AND narrows `limit` from 3 -> 1 (`step_up` automatically defaults to `false`
    //      so Alice is NOT double-prompted on an exact single-use read!).
    //    - Alice also approves `q3.pdf` (`limit: 1`) — proving concurrent grants don't overwrite each other!
    //    - Carol DENIES `secret.pdf`!
    let approved_q4: Value = http
        .post(format!(
            "http://{alice_own}/api/v1/access-requests/{alice_q4_req_id}/approve"
        ))
        .header("Authorization", &alice_bearer)
        .json(&json!({ "credential": "alice-s3", "limit": 1, "expires_in": 300 }))
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(approved_q4["status"], "approved");
    assert_eq!(approved_q4["effective_grant"]["limit"], 1);
    assert_eq!(approved_q4["effective_grant"]["step_up"], false);

    let approved_q3: Value = http
        .post(format!(
            "http://{alice_own}/api/v1/access-requests/{alice_q3_req_id}/approve"
        ))
        .header("Authorization", &alice_bearer)
        .json(&json!({ "credential": "alice-s3" }))
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(approved_q3["status"], "approved");
    assert_ne!(approved_q4["grant_id"], approved_q3["grant_id"]);

    let denied_carol: Value = http
        .post(format!(
            "http://{carol_own}/api/v1/access-requests/{carol_req_id}/deny"
        ))
        .header("Authorization", &carol_bearer)
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(denied_carol["status"], "denied");

    // Denial cooldown check: immediate re-request on Carol's wallet for the same denied target -> 429!
    let spam_carol_jws = sign_ar(
        carol_did.clone(),
        carol_host_id.clone(),
        "task-carol-spam-2",
        carol_target.clone(),
        1,
    )
    .await?;
    assert_eq!(
        http.post(format!("http://{carol_pub}/v1/access-requests"))
            .header("Authorization", &carol_host_tok)
            .json(&json!({ "proof": spam_carol_jws }))
            .send()
            .await?
            .status(),
        StatusCode::TOO_MANY_REQUESTS
    );

    // 6. Simulate host restart: host polls both wallets using persisted `(wallet_url, request_id)`!
    let poll_alice_q4: Value = http
        .get(format!(
            "http://{alice_pub}/v1/access-requests/{alice_q4_req_id}"
        ))
        .header("Authorization", &alice_host_tok)
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(poll_alice_q4["status"], "approved");
    let q4_grant_id = poll_alice_q4["grant_id"].as_str().unwrap().to_owned();
    assert_eq!(poll_alice_q4["effective_grant"]["limit"], 1);

    let poll_alice_q3: Value = http
        .get(format!(
            "http://{alice_pub}/v1/access-requests/{alice_q3_req_id}"
        ))
        .header("Authorization", &alice_host_tok)
        .send()
        .await?
        .json()
        .await?;
    let q3_grant_id = poll_alice_q3["grant_id"].as_str().unwrap().to_owned();

    let poll_carol: Value = http
        .get(format!(
            "http://{carol_pub}/v1/access-requests/{carol_req_id}"
        ))
        .header("Authorization", &carol_host_tok)
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(poll_carol["status"], "denied");
    assert!(poll_carol.get("grant_id").is_none());

    // 7. Revocation before dispatch test on `q3_grant_id` -> zero issuance!
    http.post(format!(
        "http://{alice_own}/api/v1/grants/{q3_grant_id}/revoke"
    ))
    .header("Authorization", &alice_bearer)
    .send()
    .await?;
    let q3_intent = intent(
        &bob_agent,
        &alice_did,
        &q3_grant_id,
        GET,
        &alice_q3_target,
        identity::now(),
    )
    .await?;
    assert_eq!(
        http.post(format!("http://{alice_pub}/v1/invoke"))
            .header("Signet-Intent", &q3_intent)
            .json(&json!({ "op": GET, "args": alice_q3_target }))
            .send()
            .await?
            .status(),
        StatusCode::FORBIDDEN
    );

    // 8. Resumed task on Alice's `q4.pdf` gets ONE link total; duplicate delivery yields ZERO extra!
    let q4_intent_1 = intent(
        &bob_agent,
        &alice_did,
        &q4_grant_id,
        GET,
        &alice_q4_target,
        identity::now(),
    )
    .await?;
    let q4_res_1 = http
        .post(format!("http://{alice_pub}/v1/invoke"))
        .header("Signet-Intent", &q4_intent_1)
        .json(&json!({ "op": GET, "args": alice_q4_target }))
        .send()
        .await?;
    assert_eq!(q4_res_1.status(), StatusCode::OK);
    let q4_body: Value = q4_res_1.json().await?;
    assert!(
        q4_body["result"]["url"]
            .as_str()
            .unwrap()
            .contains("/alice-bucket/q4.pdf?")
    );

    // Duplicate delivery (fresh JWS #2 against narrowed `limit: 1`) -> denied!
    let q4_intent_2 = intent(
        &bob_agent,
        &alice_did,
        &q4_grant_id,
        GET,
        &alice_q4_target,
        identity::now(),
    )
    .await?;
    assert_eq!(
        http.post(format!("http://{alice_pub}/v1/invoke"))
            .header("Signet-Intent", &q4_intent_2)
            .json(&json!({ "op": GET, "args": alice_q4_target }))
            .send()
            .await?
            .status(),
        StatusCode::FORBIDDEN
    );

    // Verify exact issuance counts: Alice = 1 total (`q4.pdf`), Carol = 0 total!
    let alice_attempts = alice_svc.list_attempts().await?;
    assert_eq!(
        alice_attempts
            .iter()
            .filter(|a| a.state == "capability_issued")
            .count(),
        1
    );
    assert_eq!(carol_svc.list_attempts().await?.len(), 0);

    // 9. Host revocation + backup/handoff transfer rules (ADR-0006 + ADR-0004):
    //    Submit one pending request on Alice's wallet, shut down, verify backup revokes hosts &
    //    interrupts pending requests while planned handoff preserves hosts & interrupts pending requests!
    let pending_jws = sign_ar(
        alice_did.clone(),
        alice_host_id.clone(),
        "task-pending-before-move",
        json!({"bucket": "alice-bucket", "key": "later.pdf"}),
        1,
    )
    .await?;
    assert_eq!(
        http.post(format!("http://{alice_pub}/v1/access-requests"))
            .header("Authorization", &alice_host_tok)
            .json(&json!({ "proof": pending_jws }))
            .send()
            .await?
            .status(),
        StatusCode::ACCEPTED
    );

    // Verify Carol revoking Bob's host immediately blocks further host polling on Carol's wallet.
    http.post(format!(
        "http://{carol_own}/api/v1/hosts/{carol_host_id}/revoke"
    ))
    .header("Authorization", &carol_bearer)
    .send()
    .await?;
    assert_eq!(
        http.get(format!(
            "http://{carol_pub}/v1/access-requests/{carol_req_id}"
        ))
        .header("Authorization", &carol_host_tok)
        .send()
        .await?
        .status(),
        StatusCode::FORBIDDEN
    );

    drop(http);
    let _ = alice_tx1.send(());
    let _ = alice_tx2.send(());
    let _ = alice_h1.await;
    let _ = alice_h2.await;
    alice_svc.release_instance_lock();
    drop(alice_svc);

    let backup_file = tmp.path().join("alice-backup.age");
    signet_core::transfer::export(&alice_dir, &backup_file, &pass, false).await?;
    let restored_backup_dir = tmp.path().join("alice-from-backup");
    signet_core::transfer::restore(&restored_backup_dir, &backup_file, &pass, false).await?;
    let backup_svc = runtime::open(&restored_backup_dir, pass.clone(), None).await?;
    assert!(backup_svc.list_hosts().await?.iter().all(|h| h.revoked));
    assert!(
        backup_svc
            .list_access_requests()
            .await?
            .iter()
            .all(|r| r.status != "pending")
    );
    drop(backup_svc);

    let handoff_file = tmp.path().join("alice-handoff.age");
    signet_core::transfer::export(&alice_dir, &handoff_file, &pass, true).await?;
    let restored_handoff_dir = tmp.path().join("alice-from-handoff");
    signet_core::transfer::restore(&restored_handoff_dir, &handoff_file, &pass, true).await?;
    let handoff_svc = runtime::open(&restored_handoff_dir, pass, None).await?;
    assert!(handoff_svc.list_hosts().await?.iter().any(|h| !h.revoked));
    assert!(
        handoff_svc
            .list_access_requests()
            .await?
            .iter()
            .any(|r| r.status == "interrupted")
    );

    Ok(())
}

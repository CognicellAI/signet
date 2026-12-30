use age::secrecy::SecretString;
use anyhow::Result;
use axum::{
    Json, Router,
    extract::State,
    http::StatusCode,
    routing::{get, post},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use serde_json::{Value, json};
use signet_core::{
    a2a,
    custody::sigv4_presign_get,
    identity::{
        self, AGS_REQUEST_PROOF_TYP, CONNECT_PROOF_TYP, ConnectPayload, ConnectProofClaims,
        LocalIdentity, PEER_ONBOARDING_PURPOSE, REQUEST_INTEGRITY_PURPOSE, REQUEST_PROOF_TYP,
        RequestProofClaims, SignedConnectRequest,
    },
    owner,
    policy::{
        CardVisibility, NewGrant, STATE_AUTH_REQUIRED, STATE_CANCELED, STATE_COMPLETED,
        STATE_REJECTED, TaskApproval, TaskFilter,
    },
    providers::EgressClient,
    runtime::{self, RuntimeConfig, WalletService},
    transfer,
    vault::{Credential, Vault},
};
use std::{
    net::SocketAddr,
    path::Path,
    process::Command,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};
use tempfile::tempdir;
use tokio::sync::Mutex;

const COMMENT: &str = "github.issue.comment.v1";
const PRESIGN_GET: &str = "s3.presign.get.v1";
const STRIPE_REFUND: &str = "stripe.refund.create.v1";
async fn install_examples(dir: &Path, id: &LocalIdentity, names: &[&str]) -> Result<()> {
    let db = signet_core::policy::SqlitePolicyStore::open(
        &dir.join("policy.sqlite"),
        id.did.clone(),
        id.scid()?,
        None,
    )
    .await?;
    for name in names {
        let pack =
            signet_core::packs::Bundle::from_dir(&Path::new("tests/fixtures/packs").join(name))?
                .verify(None, true, None)
                .await?;
        db.install_pack(pack, None).await?;
    }
    Ok(())
}
fn pass() -> SecretString {
    SecretString::from("test-passphrase-15chars".to_owned())
}

async fn init_wallet_dir(dir: &Path, address: &str, p256: bool) -> Result<LocalIdentity> {
    let id = init_empty_wallet_dir(dir, address, p256).await?;
    install_examples(dir, &id, &["s3", "stripe", "github"]).await?;
    Ok(id)
}

async fn init_empty_wallet_dir(dir: &Path, address: &str, p256: bool) -> Result<LocalIdentity> {
    let mut builder = std::fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    if !dir.exists() {
        builder.create(dir)?;
    }
    let id =
        LocalIdentity::create_with_service(address, p256, Some("http://127.0.0.1:8090/a2a"), None)
            .await?;
    Vault {
        unprotected: true,
        identity: Some(id.clone()),
        ..Default::default()
    }
    .save(&dir.join("wallet.age"), &pass(), true)?;
    transfer::private_write(&dir.join("did.jsonl"), id.history.as_bytes(), false)?;

    Ok(id)
}

fn write_mirror(mirror_dir: &Path, did: &str, history: &str) -> Result<()> {
    let name = runtime::identity_filename(did);
    std::fs::write(mirror_dir.join(name), history)?;
    Ok(())
}

async fn sign_request_proof(
    agent: &LocalIdentity,
    wallet_did: &str,
    raw_body: &[u8],
    typ: &str,
) -> Result<String> {
    let t = identity::now();
    let claims = RequestProofClaims {
        iss: agent.did.clone(),
        aud: wallet_did.to_owned(),
        purpose: REQUEST_INTEGRITY_PURPOSE.to_owned(),
        content_sha256: identity::sha256_hex(raw_body),
        jti: identity::nonce(),
        iat: t,
        exp: t + 60,
    };
    agent.sign(typ, &serde_json::to_value(claims)?).await
}

fn signet_proof(token: &str) -> runtime::RequestProofHeaders {
    runtime::RequestProofHeaders {
        authorization: vec![format!("SignetProof {token}")],
        ..Default::default()
    }
}

async fn signed_connect(
    agent: &LocalIdentity,
    payload: ConnectPayload,
) -> Result<SignedConnectRequest> {
    let payload_json = serde_json::to_string(&payload)?;
    let proof_jws = sign_request_proof(
        agent,
        &payload.wallet_did,
        payload_json.as_bytes(),
        REQUEST_PROOF_TYP,
    )
    .await?;
    Ok(SignedConnectRequest {
        proof_jws,
        payload_json,
    })
}

async fn browser_connect(
    service: &WalletService,
    agent: &LocalIdentity,
    app_origin: &str,
    account_label: &str,
) -> Result<String> {
    let challenge = identity::nonce();
    let account_id_hash = identity::sha256_hex(account_label.as_bytes());
    let req_claims = ConnectPayload {
        wallet_did: service.store.wallet_did(),
        app_origin: app_origin.to_owned(),
        account_label: account_label.to_owned(),
        account_id_hash: account_id_hash.clone(),
        challenge: challenge.clone(),
        callback_url: format!("{app_origin}/connect/callback"),
    };
    let req_jwt = signed_connect(agent, req_claims).await?;
    let inspected = service.inspect_connect_request(&req_jwt).await?;
    assert_eq!(inspected.agent_did, agent.did);
    assert_eq!(inspected.app_origin, app_origin);
    assert_eq!(inspected.account_label, account_label);

    let confirmed = service.confirm_connect(&req_jwt).await?;
    let (hdr, proof_claims) = identity::inspect::<ConnectProofClaims>(&confirmed.connect_proof)?;
    let wallet_hist =
        identity::validate_history(&service.store.wallet_did(), &service.current_history())?;
    identity::verify(
        &confirmed.connect_proof,
        &hdr,
        CONNECT_PROOF_TYP,
        &wallet_hist,
    )?;
    assert_eq!(proof_claims.challenge, challenge);
    assert_eq!(proof_claims.account_id_hash, account_id_hash);
    assert_eq!(proof_claims.app_origin, app_origin);
    Ok(confirmed.connect_proof)
}

async fn spawn_public_a2a(service: Arc<WalletService>) -> Result<SocketAddr> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let router = a2a::router(
        service,
        vec![addr.to_string(), format!("localhost:{}", addr.port())],
    );
    tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            router.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await;
    });
    Ok(addr)
}

async fn spawn_owner_api(service: Arc<WalletService>) -> Result<SocketAddr> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let router = owner::router(service, addr);
    tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    Ok(addr)
}

async fn send_a2a_rpc(
    client: &reqwest::Client,
    base: &str,
    agent: &LocalIdentity,
    wallet_did: &str,
    rpc_body: &Value,
    typ: &str,
) -> Result<(StatusCode, Value)> {
    let raw = serde_json::to_vec(rpc_body)?;
    let proof = sign_request_proof(agent, wallet_did, &raw, typ).await?;
    let resp = client
        .post(format!("{base}/a2a"))
        .header("Content-Type", "application/a2a+json")
        .header("Authorization", format!("SignetProof {proof}"))
        .body(raw)
        .send()
        .await?;
    let status = resp.status();
    let json: Value = resp.json().await?;
    Ok((status, json))
}

#[tokio::test]
async fn eddsa_es256_ags_proof_verification_and_rotation() -> Result<()> {
    let dir = tempdir()?;
    let mirror = dir.path().join("mirror");
    std::fs::create_dir_all(&mirror)?;
    let wdir = dir.path().join("wallet");
    let wallet_id = init_wallet_dir(&wdir, "https://wallet.example", false).await?;

    let ed_agent = LocalIdentity::create("https://ed-agent.example", false).await?;
    let p256_agent = LocalIdentity::create("https://p256-agent.example", true).await?;

    // Also load the real AGS fixture (EdDSA, path-based did:webvh, #authentication, no nextKeyHashes).
    let ags_fixture: Value = serde_json::from_str(include_str!("fixtures/ags-intent-v1.json"))?;
    let ags_did = ags_fixture["issuer"].as_str().unwrap().to_owned();
    let ags_history = ags_fixture["history"].as_str().unwrap().to_owned();
    let ags_hist = identity::validate_history(&ags_did, &ags_history)?;
    assert!(
        !ags_hist.pre_rotation,
        "AGS fixture has advisory empty nextKeyHashes"
    );
    assert!(
        ags_hist
            .auth_keys
            .contains_key(&format!("{ags_did}#authentication"))
    );

    write_mirror(&mirror, &ed_agent.did, &ed_agent.history)?;
    write_mirror(&mirror, &p256_agent.did, &p256_agent.history)?;
    write_mirror(&mirror, &ags_did, &ags_history)?;

    let svc = runtime::open(&wdir, pass(), Some(mirror.clone())).await?;
    browser_connect(&svc, &ed_agent, "https://app.example", "alice@acme.com").await?;
    browser_connect(&svc, &p256_agent, "https://app.example", "alice@acme.com").await?;

    // Verify both EdDSA and ES256 request proofs against exact raw body bytes.
    let body = br#"{"jsonrpc":"2.0","id":"1","method":"GetTask","params":{"id":"tsk_missing"}}"#;
    let ed_proof = sign_request_proof(&ed_agent, &wallet_id.did, body, REQUEST_PROOF_TYP).await?;
    let (_, claims) = svc
        .verify_a2a_request(&signet_proof(&ed_proof), body)
        .await?;
    assert_eq!(claims.iss, ed_agent.did);

    // Replay with exact same jti fails.
    assert!(
        svc.verify_a2a_request(&signet_proof(&ed_proof), body)
            .await
            .is_err()
    );

    // Tampered body fails content_sha256.
    let p256_proof =
        sign_request_proof(&p256_agent, &wallet_id.did, body, AGS_REQUEST_PROOF_TYP).await?;
    assert!(
        svc.verify_a2a_request(
            &signet_proof(&p256_proof),
            br#"{"jsonrpc":"2.0","id":"1","method":"GetTask","params":{"id":"tsk_other"}}"#
        )
        .await
        .is_err()
    );
    // Valid body succeeds for ES256 + ags-request-proof+jwt.
    svc.verify_a2a_request(&signet_proof(&p256_proof), body)
        .await?;

    // Rotate ed_agent's authentication key cleanly and verify forward history update + rollback rejection.
    let mut rotated_agent = ed_agent.clone();
    rotated_agent
        .update_endpoint_or_domain(None, Some("https://ed-agent.example/a2a"), true, None)
        .await?;
    write_mirror(&mirror, &rotated_agent.did, &rotated_agent.history)?;
    svc.store
        .upsert_agent(&ed_agent.did, &rotated_agent.history, None)
        .await?;
    // Rollback to shorter old history must be rejected!
    assert!(
        svc.store
            .upsert_agent(&ed_agent.did, &ed_agent.history, None)
            .await
            .is_err()
    );
    // Proof signed with the NEW rotated key succeeds immediately.
    let rot_proof =
        sign_request_proof(&rotated_agent, &wallet_id.did, body, REQUEST_PROOF_TYP).await?;
    svc.verify_a2a_request(&signet_proof(&rot_proof), body)
        .await?;
    // Proof signed with the OLD revoked key fails!
    let stale_proof =
        sign_request_proof(&ed_agent, &wallet_id.did, body, REQUEST_PROOF_TYP).await?;
    assert!(
        svc.verify_a2a_request(&signet_proof(&stale_proof), body)
            .await
            .is_err()
    );
    Ok(())
}

#[tokio::test]
async fn rfc9421_http_message_signature_profile() -> Result<()> {
    let dir = tempdir()?;
    let mirror = dir.path().join("mirror");
    std::fs::create_dir_all(&mirror)?;
    let wdir = dir.path().join("wallet");
    let wallet_id = init_wallet_dir(&wdir, "https://wallet.example", false).await?;

    let ed_agent = LocalIdentity::create("https://ed-agent.example", false).await?;
    let p256_agent = LocalIdentity::create("https://p256-agent.example", true).await?;
    write_mirror(&mirror, &ed_agent.did, &ed_agent.history)?;
    write_mirror(&mirror, &p256_agent.did, &p256_agent.history)?;
    let svc = runtime::open(&wdir, pass(), Some(mirror)).await?;
    browser_connect(&svc, &ed_agent, "https://app.example", "alice@acme.com").await?;
    browser_connect(&svc, &p256_agent, "https://app.example", "alice@acme.com").await?;

    let body = br#"{"jsonrpc":"2.0","id":"1","method":"GetTask","params":{"id":"tsk_missing"}}"#;

    // Ed25519 round-trip: headers verify and bind the exact raw body.
    let ed_headers = runtime::RequestProofHeaders::http_message(
        &ed_agent.sign_http_message(&wallet_id.did, body).await?,
    );
    let (hdr, claims) = svc.verify_a2a_request(&ed_headers, body).await?;
    assert_eq!(hdr.typ, "rfc9421");
    assert_eq!(hdr.alg, "ed25519");
    assert_eq!(claims.iss, ed_agent.did);
    assert_eq!(claims.content_sha256, identity::sha256_hex(body));

    // P-256 round-trip.
    let p256_headers = runtime::RequestProofHeaders::http_message(
        &p256_agent.sign_http_message(&wallet_id.did, body).await?,
    );
    let (hdr, _) = svc.verify_a2a_request(&p256_headers, body).await?;
    assert_eq!(hdr.alg, "ecdsa-p256-sha256");

    // Replaying the exact same nonce fails.
    assert!(svc.verify_a2a_request(&ed_headers, body).await.is_err());

    // Tampered body fails the signed Content-Digest.
    let tampered = runtime::RequestProofHeaders::http_message(
        &p256_agent.sign_http_message(&wallet_id.did, body).await?,
    );
    assert!(
        svc.verify_a2a_request(
            &tampered,
            br#"{"jsonrpc":"2.0","id":"1","method":"GetTask","params":{"id":"tsk_other"}}"#
        )
        .await
        .is_err()
    );

    // A proof addressed to a different wallet fails the audience check.
    let other_headers = runtime::RequestProofHeaders::http_message(
        &ed_agent
            .sign_http_message("did:webvh:QmOther:other.example", body)
            .await?,
    );
    assert!(svc.verify_a2a_request(&other_headers, body).await.is_err());

    // Presenting both Authorization and RFC 9421 headers fails closed.
    let mut dual = runtime::RequestProofHeaders::http_message(
        &ed_agent.sign_http_message(&wallet_id.did, body).await?,
    );
    dual.authorization = vec!["Bearer abcd.efgh.ijkl".into()];
    assert!(svc.verify_a2a_request(&dual, body).await.is_err());

    // Duplicate signature headers fail closed.
    let mut duplicated = runtime::RequestProofHeaders::http_message(
        &ed_agent.sign_http_message(&wallet_id.did, body).await?,
    );
    duplicated.signature.push(duplicated.signature[0].clone());
    assert!(svc.verify_a2a_request(&duplicated, body).await.is_err());

    // A covered component outside the strict profile (proxy-rewritten @authority) fails.
    let rogue_input = format!(
        "sig1=(\"content-digest\" \"@authority\");alg=\"ed25519\";created={};expires={};keyid=\"{}\";nonce=\"{}\";tag=\"request-integrity\"",
        identity::now(),
        identity::now() + 60,
        ed_agent.kid(),
        identity::nonce()
    );
    let rogue = runtime::RequestProofHeaders {
        signature_input: vec![rogue_input],
        signature: vec![format!("sig1=:{}:", "A".repeat(86) + "==")],
        content_digest: vec![format!(
            "sha-256=:{}:",
            base64::engine::general_purpose::STANDARD.encode(identity::sha256_bytes(body))
        )],
        a2a_target_did: vec![wallet_id.did.clone()],
        authorization: Vec::new(),
    };
    assert!(svc.verify_a2a_request(&rogue, body).await.is_err());

    // The signed agent card advertises both transport profiles.
    let card = svc.build_signed_agent_card().await?;
    let params = &card["capabilities"]["extensions"][0]["params"];
    let profiles: Vec<&str> = params["proof_profiles"]
        .as_array()
        .expect("proof_profiles")
        .iter()
        .filter_map(|v| v.as_str())
        .collect();
    assert!(profiles.contains(&"rfc9421"));
    assert!(profiles.contains(&"request-proof+jwt"));
    assert_eq!(
        params["rfc9421"]["required_components"][0],
        "content-digest"
    );
    Ok(())
}

#[tokio::test]
async fn browser_connect_csrf_and_unconnected_spam_defense() -> Result<()> {
    let dir = tempdir()?;
    let mirror = dir.path().join("mirror");
    std::fs::create_dir_all(&mirror)?;
    let wdir = dir.path().join("wallet");
    let wallet_id = init_wallet_dir(&wdir, "https://alice-wallet.example", false).await?;

    let bob_agent =
        LocalIdentity::create("https://bob.example/identity/shared-agent", false).await?;
    write_mirror(&mirror, &bob_agent.did, &bob_agent.history)?;

    let svc = runtime::open(&wdir, pass(), Some(mirror)).await?;
    let a2a_addr = spawn_public_a2a(svc.clone()).await?;
    let base = format!("http://{a2a_addr}");
    let client = reqwest::Client::new();

    // 1. Unconnected caller hitting public /a2a fails 403 and leaves zero tasks in Alice's queue.
    let spam_rpc = json!({
        "jsonrpc": "2.0",
        "id": "spam-1",
        "method": "SendMessage",
        "params": {
            "message": {
                "messageId": "m-spam",
                "role": "ROLE_USER",
                "parts": [{
                    "mediaType": "application/json",
                    "data": {
                        "wallet_did": wallet_id.did,
                        "request_id": "req-spam-1",
                        "action": "request_grant",
                        "op": PRESIGN_GET,
                        "args": { "bucket": "alice-vault", "key": "secret.txt" },
                        "jit_grant": { "reason": "Spam request", "requested_budget_max":null,"requested_limit": 1, "requested_ttl_secs": 300 }
                    }
                }]
            }
        }
    });
    let (status, _) = send_a2a_rpc(
        &client,
        &base,
        &bob_agent,
        &wallet_id.did,
        &spam_rpc,
        REQUEST_PROOF_TYP,
    )
    .await?;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(svc.list_tasks(TaskFilter::default()).await?.is_empty());

    // 2. Two simultaneous browser Connect attempts against Bob's shared agent:
    //    Alice (`alice@acme.com`) vs Mallory (`mallory@evil.com`).
    let alice_challenge = identity::nonce();
    let mallory_challenge = identity::nonce();
    let alice_req = signed_connect(
        &bob_agent,
        ConnectPayload {
            wallet_did: wallet_id.did.clone(),
            app_origin: "https://app.bob.example".into(),
            account_label: "alice@acme.com".into(),
            account_id_hash: identity::sha256_hex(b"acct_alice"),
            challenge: alice_challenge.clone(),
            callback_url: "https://app.bob.example/connect/callback".into(),
        },
    )
    .await?;
    let mallory_req = signed_connect(
        &bob_agent,
        ConnectPayload {
            wallet_did: wallet_id.did.clone(),
            app_origin: "https://app.bob.example".into(),
            account_label: "mallory@evil.com".into(),
            account_id_hash: identity::sha256_hex(b"acct_mallory"),
            challenge: mallory_challenge.clone(),
            callback_url: "https://app.bob.example/connect/callback".into(),
        },
    )
    .await?;

    // Inspecting both shows distinct `account_label` so Alice rejects Mallory's attempt!
    let (insp_alice, insp_mallory) = tokio::try_join!(
        svc.inspect_connect_request(&alice_req),
        svc.inspect_connect_request(&mallory_req)
    )?;
    assert_eq!(insp_alice.account_label, "alice@acme.com");
    assert_eq!(insp_mallory.account_label, "mallory@evil.com");

    // Alice confirms ONLY Alice's request; Bob's Mallory session cannot accept Alice's proof
    // because `account_id_hash` and `challenge` are bound to `acct_alice`!
    let mut tampered = alice_req.clone();
    tampered.payload_json.push(' ');
    assert!(svc.inspect_connect_request(&tampered).await.is_err());
    svc.inspect_connect_request(&alice_req).await?;
    let (first, second) = tokio::join!(
        svc.confirm_connect(&alice_req),
        svc.confirm_connect(&alice_req)
    );
    assert_ne!(first.is_ok(), second.is_ok());
    let confirmed = first.or(second)?;
    let reused = signed_connect(&bob_agent, serde_json::from_str(&alice_req.payload_json)?).await?;
    assert!(svc.confirm_connect(&reused).await.is_err());
    let (_, rejected) = identity::inspect::<RequestProofClaims>(&reused.proof_jws)?;
    assert!(
        svc.store
            .record_nonce(&rejected.iss, &rejected.jti, rejected.exp + 30)
            .await?
    );
    let (_, claims) = identity::inspect::<ConnectProofClaims>(&confirmed.connect_proof)?;
    assert_eq!(claims.challenge, alice_challenge);
    assert_ne!(claims.challenge, mallory_challenge);
    assert_eq!(claims.account_id_hash, identity::sha256_hex(b"acct_alice"));

    // Replay of Alice's connect request fails.
    assert!(svc.confirm_connect(&alice_req).await.is_err());
    Ok(())
}

#[tokio::test]
async fn a2a_jit_grant_narrowing_recurring_step_up_and_cancel() -> Result<()> {
    let dir = tempdir()?;
    let mirror = dir.path().join("mirror");
    std::fs::create_dir_all(&mirror)?;
    let wdir = dir.path().join("wallet");
    let wallet_id = init_wallet_dir(&wdir, "https://alice.example", false).await?;

    let bob_agent = LocalIdentity::create("https://bob.example/agent", false).await?;
    write_mirror(&mirror, &bob_agent.did, &bob_agent.history)?;

    let collector = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let endpoint = format!("http://{}", collector.local_addr()?);
    type CollectorRecords = Arc<Mutex<Vec<(String, Value)>>>;
    type CollectorState = (CollectorRecords, Arc<std::sync::atomic::AtomicBool>);
    let captured = CollectorRecords::default();
    let available = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let receiver = Router::new()
        .route(
            "/v1/{signal}",
            post(
                |axum::extract::Path(signal): axum::extract::Path<String>,
                 State((records, available)): State<CollectorState>,
                 Json(body): Json<Value>| async move {
                    if !available.load(Ordering::Relaxed) {
                        return StatusCode::SERVICE_UNAVAILABLE;
                    }
                    records.lock().await.push((signal, body));
                    StatusCode::OK
                },
            ),
        )
        .with_state((captured.clone(), available.clone()));
    let receiver_task = tokio::spawn(async move { axum::serve(collector, receiver).await });
    let svc = runtime::open_with_config(
        &wdir,
        pass(),
        RuntimeConfig {
            history_dir: Some(mirror),
            otel: Some(signet_core::telemetry::OtelConfig {
                traces_endpoint: Some(format!("{endpoint}/v1/traces")),
                logs_endpoint: Some(format!("{endpoint}/v1/logs")),
                audit_checkpoints: true,
                metrics_endpoint: Some(format!("{endpoint}/v1/metrics")),
                ..Default::default()
            }),
            ..RuntimeConfig::default()
        },
    )
    .await?;
    svc.connect_account(
        "alice-s3".into(),
        Credential::Sigv4 {
            provider: "s3".into(),
            service: "s3".into(),
            region: "us-east-1".into(),
            endpoint: "https://s3.us-east-1.amazonaws.com".into(),
            access_key: "AKIAALICEDEMO".into(),
            secret_key: zeroize::Zeroizing::new("alice-secret-key-material".into()),
        },
    )
    .await?;
    browser_connect(
        &svc,
        &bob_agent,
        "https://app.bob.example",
        "alice@acme.com",
    )
    .await?;

    let a2a_addr = spawn_public_a2a(svc.clone()).await?;
    let owner_addr = spawn_owner_api(svc.clone()).await?;
    let base = format!("http://{a2a_addr}");
    let owner_base = format!("http://{owner_addr}/api/v1");
    let client = reqwest::Client::new();

    // Verify both rejections before the protected handler executes.
    let traceparent = "00-0123456789abcdef0123456789abcdef-0123456789abcdef-01";
    for (request, status) in [
        (
            client.get(format!("{owner_base}/wallet")),
            StatusCode::UNAUTHORIZED,
        ),
        (
            client
                .get(format!("{owner_base}/wallet"))
                .header("Origin", "https://outside.example"),
            StatusCode::FORBIDDEN,
        ),
        (
            client
                .get(format!("{base}/.well-known/agent-card.json"))
                .header("Host", "unlisted.example"),
            StatusCode::FORBIDDEN,
        ),
    ] {
        let res = request.header("traceparent", traceparent).send().await?;
        assert_eq!(res.status(), status);
        assert!(
            res.headers()["traceparent"]
                .to_str()?
                .starts_with(&traceparent[..35])
        );
    }
    let limited = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let limited_addr = limited.local_addr()?;
    let limited_router = a2a::router_with_limits(svc.clone(), vec![limited_addr.to_string()], 1);
    let limited_server = tokio::spawn(async move { axum::serve(limited, limited_router).await });
    let discovery = format!("http://{limited_addr}/.well-known/did.json");
    assert_eq!(
        client.get(&discovery).send().await?.status(),
        StatusCode::OK
    );
    assert_eq!(
        client.get(&discovery).send().await?.status(),
        StatusCode::TOO_MANY_REQUESTS
    );
    svc.telemetry.flush().await;
    // Age the disposable projection so the next signed call crosses the normal refresh path.
    let fixture_db = sqlx::SqlitePool::connect_with(
        sqlx::sqlite::SqliteConnectOptions::new().filename(wdir.join("policy.sqlite")),
    )
    .await?;
    sqlx::query(
        "UPDATE agents SET projection_json=json_set(projection_json,'$.refreshed',0) WHERE did=?1",
    )
    .bind(&bob_agent.did)
    .execute(&fixture_db)
    .await?;
    fixture_db.close().await;

    // 1. Verify signed Agent Card in default `minimal` mode, then toggle to `full`.
    let card_min: Value = client
        .get(format!("{base}/.well-known/agent-card.json"))
        .send()
        .await?
        .json()
        .await?;
    let wallet_hist = identity::validate_history(&wallet_id.did, &svc.current_history())?;
    identity::verify_agent_card(&card_min, &wallet_hist)?;
    assert_eq!(card_min["skills"].as_array().unwrap().len(), 1);
    assert_eq!(card_min["skills"][0]["id"], "signet.grant.request.v1");

    let set_full = client
        .put(format!("{owner_base}/settings"))
        .header("Authorization", format!("Bearer {}", svc.owner_token))
        .json(&json!({ "agent_card_visibility": "full" }))
        .send()
        .await?;
    assert_eq!(set_full.status(), StatusCode::OK);

    let card_full: Value = client
        .get(format!("{base}/.well-known/agent-card.json"))
        .send()
        .await?
        .json()
        .await?;
    identity::verify_agent_card(&card_full, &wallet_hist)?;
    assert!(card_full["skills"].as_array().unwrap().len() >= 4);

    let wallet: Value = client
        .get(format!("{owner_base}/wallet"))
        .bearer_auth(&svc.owner_token)
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    let operations = wallet["operations"].as_array().unwrap();
    let stripe = operations
        .iter()
        .find(|op| op["operation"] == STRIPE_REFUND)
        .unwrap();
    assert_eq!(stripe["discovery_eligible"], true);

    // 2. Flow A: Single-round-trip JIT Grant + First Execution (`s3.presign.get.v1`).
    let jit_rpc = json!({
        "jsonrpc": "2.0",
        "id": "jit-1",
        "method": "SendMessage",
        "params": {
            "message": {
                "messageId": "m-jit-1",
                "role": "ROLE_USER",
                "parts": [{
                    "mediaType": "application/json",
                    "data": {
                        "wallet_did": wallet_id.did,
                        "request_id": "req-jit-1",
                        "action": "invoke",
                        "op": PRESIGN_GET,
                        "args": { "bucket": "alice-vault", "key": "q4-board-report.txt" },
                        "jit_grant": {
                            "reason": "Prepare Q4 board summary",
                            "requested_budget_max":null,"requested_limit": 2,
                            "requested_ttl_secs": 3600,
                            "step_up": false
                        }
                    }
                }]
            }
        }
    });
    let (st, res) = send_a2a_rpc(
        &client,
        &base,
        &bob_agent,
        &wallet_id.did,
        &jit_rpc,
        REQUEST_PROOF_TYP,
    )
    .await?;
    assert_eq!(st, StatusCode::OK);
    let task_id = res["result"]["task"]["id"].as_str().unwrap().to_owned();
    assert_eq!(
        res["result"]["task"]["status"]["state"],
        STATE_AUTH_REQUIRED
    );

    // A transport cannot create authority or obtain a signed request for JIT consent.
    let token_info: Value = client
        .post(format!("{owner_base}/bridge-tokens"))
        .bearer_auth(&svc.owner_token)
        .json(&json!({"label":"telemetry-check"}))
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    let transport = token_info["token"].as_str().unwrap();
    let jit_view: Value = client
        .get(format!("{owner_base}/tasks/{task_id}"))
        .bearer_auth(transport)
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    assert_eq!(jit_view["approval_current"], false);
    assert!(jit_view["approval_request_jws"].is_null());
    let rejected_proof = "rejected-bridge-proof.must-never-appear.in-otel";
    assert_eq!(
        client
            .post(format!("{owner_base}/tasks/{task_id}/approve"))
            .bearer_auth(transport)
            .json(&json!({"jws":rejected_proof}))
            .send()
            .await?
            .status(),
        StatusCode::FORBIDDEN
    );

    // Alice narrows `limit_calls` from 2 -> 1 and approves via Owner Control API.
    let approve_resp = client
        .post(format!("{owner_base}/tasks/{task_id}/approve"))
        .header("Authorization", format!("Bearer {}", svc.owner_token))
        .json(
            &TaskApproval {
                credential_handle: Some("alice-s3".into()),
                target: None,
                limit_calls: Some(1),
                budget_max: None,
                expires_in: Some(1800),
                step_up: Some(false),
                ..Default::default()
            }
            .reviewed(
                &svc.store.get_task(&task_id).await?.unwrap(),
                identity::now(),
                vec![],
            )?,
        )
        .send()
        .await?;
    assert_eq!(approve_resp.status(), StatusCode::OK);
    let approved_task: Value = approve_resp.json().await?;
    let local_receipt = approved_task["receipt"].as_str().unwrap();
    let (header, claims) = identity::inspect::<Value>(local_receipt)?;
    identity::verify(
        local_receipt,
        &header,
        "signet.decision.receipt.v1",
        &wallet_hist,
    )?;
    assert_eq!(claims["approver_id"], "local");
    assert_eq!(claims["grant_id"], approved_task["grant_id"]);
    assert_eq!(approved_task["state"], STATE_COMPLETED);
    let grant_id = approved_task["grant_id"].as_str().unwrap().to_owned();

    // Bob fetches completed task via A2A GetTask and gets real SigV4 presigned URL.
    let get_rpc = json!({ "jsonrpc": "2.0", "id": "get-1", "method": "GetTask", "params": { "id": task_id } });
    let (st_get, get_res) = send_a2a_rpc(
        &client,
        &base,
        &bob_agent,
        &wallet_id.did,
        &get_rpc,
        REQUEST_PROOF_TYP,
    )
    .await?;
    assert_eq!(st_get, StatusCode::OK);
    assert_eq!(get_res["result"]["status"]["state"], STATE_COMPLETED);
    let url = get_res["result"]["artifacts"][0]["parts"][0]["data"]["presigned_url"]
        .as_str()
        .unwrap();
    assert!(url.contains("X-Amz-Signature="));
    let (replay_status, replay) = send_a2a_rpc(
        &client,
        &base,
        &bob_agent,
        &wallet_id.did,
        &jit_rpc,
        REQUEST_PROOF_TYP,
    )
    .await?;
    assert_eq!(replay_status, StatusCode::OK);
    assert_eq!(replay["result"]["task"]["id"], task_id);

    // Quota was narrowed to 1 and already consumed on first execution -> second call fails 403!
    let second_rpc = json!({
        "jsonrpc": "2.0",
        "id": "jit-2",
        "method": "SendMessage",
        "params": {
            "message": {
                "messageId": "m-jit-2",
                "role": "ROLE_USER",
                "parts": [{
                    "mediaType": "application/json",
                    "data": {
                        "wallet_did": wallet_id.did,
                        "request_id": "req-jit-2",
                        "action": "invoke",
                        "op": PRESIGN_GET,
                        "grant_id": grant_id,
                        "args": { "bucket": "alice-vault", "key": "q4-board-report.txt" }
                    }
                }]
            }
        }
    });
    let (st2, _) = send_a2a_rpc(
        &client,
        &base,
        &bob_agent,
        &wallet_id.did,
        &second_rpc,
        REQUEST_PROOF_TYP,
    )
    .await?;
    assert_eq!(st2, StatusCode::FORBIDDEN);
    assert_eq!(get_res["result"]["metadata"]["grant_id"], grant_id);
    client
        .post(format!("{owner_base}/grants/{grant_id}/revoke"))
        .bearer_auth(&svc.owner_token)
        .send()
        .await?
        .error_for_status()?;
    let (denied, _) = send_a2a_rpc(
        &client,
        &base,
        &bob_agent,
        &wallet_id.did,
        &second_rpc,
        REQUEST_PROOF_TYP,
    )
    .await?;
    assert_eq!(denied, StatusCode::FORBIDDEN);
    // Roll the separate perimeter ring over on the disposable public listener.
    for _ in 0..130 {
        assert_eq!(
            client
                .get(&discovery)
                .header("Host", "unlisted.example")
                .send()
                .await?
                .status(),
            StatusCode::FORBIDDEN
        );
    }
    limited_server.abort();
    let recent = svc
        .telemetry
        .recent_events(&signet_core::telemetry::RecentEventsFilter {
            agent_did: Some(bob_agent.did.clone()),
            ..Default::default()
        });
    for name in ["grant.created", "task.approved", "grant.revoked"] {
        assert!(recent.iter().any(|e| e.event_type == name));
    }
    let denied = recent
        .iter()
        .find(|e| e.reason_code.as_deref() == Some("grant_revoked"))
        .unwrap();
    assert!(denied.audit.grant_version.is_some());
    assert_eq!(denied.grant_id.as_deref(), Some(grant_id.as_str()));
    let bad_proof = "invalid-proof-telemetry-canary";
    let rejected = client
        .post(format!("{base}/a2a"))
        .header("Content-Type", "application/json")
        .header("Authorization", format!("SignetProof {bad_proof}"))
        .header(
            "traceparent",
            "00-0123456789abcdef0123456789abcdef-0123456789abcdef-01",
        )
        .json(&second_rpc)
        .send()
        .await?;
    assert_eq!(rejected.status(), StatusCode::UNAUTHORIZED);
    assert!(
        rejected.headers()["traceparent"]
            .to_str()?
            .starts_with("00-0123456789abcdef0123456789abcdef-")
    );
    svc.telemetry.flush().await;
    let migration_dir = dir.path().join("migration");
    init_wallet_dir(&migration_dir, "https://move.example", false).await?;
    let password_file = dir.path().join("migration.pass");
    transfer::private_write(&password_file, b"test-passphrase-15chars", false)?;
    let migration = tokio::task::spawn_blocking(move || {
        Command::new(env!("CARGO_BIN_EXE_signet"))
            .env_clear()
            .env("OTEL_EXPORTER_OTLP_ENDPOINT", endpoint)
            .env("SIGNET_LOG", "json")
            .arg("--dir")
            .arg(migration_dir)
            .arg("--passphrase-file")
            .arg(password_file)
            .args([
                "migrate-service",
                "--service-url",
                "https://new-service.example/a2a",
            ])
            .output()
    })
    .await??;
    assert!(
        migration.status.success(),
        "Migration fixture failed: {}",
        String::from_utf8_lossy(&migration.stderr)
    );
    assert!(!String::from_utf8_lossy(&migration.stdout).contains("test-passphrase-15chars"));
    let records = captured.lock().await;
    for (signal, envelope) in [
        ("traces", "resourceSpans"),
        ("logs", "resourceLogs"),
        ("metrics", "resourceMetrics"),
    ] {
        assert!(
            records
                .iter()
                .any(|(name, body)| name == signal && body[envelope].is_array())
        );
    }
    let exported = serde_json::to_string(&*records)?;
    for event in [
        "connect.confirmed",
        "task.auth_required",
        "task.approved",
        "task.completed",
        "task.idempotent_replay",
        "grant.revoked",
        "grant_revoked",
        "a2a.auth_rejected",
        "wallet.migrated_service",
        "0123456789abcdef0123456789abcdef",
    ] {
        assert!(exported.contains(event), "Collector missing {event}");
    }
    for field in [
        "owner.csrf_blocked",
        "owner.auth_rejected",
        "bridge.decision_rejected",
        "invalid_decision",
        "a2a.host_rejected",
        "a2a.rate_limited",
        "agent.did_refreshed",
        "signet.canonical_request_digest",
        "signet.grant_version",
        "signet.caller_kid",
        "signet.proof_jti",
        "signet.artifact_sha256",
        "signet.artifact_expires_at",
        "rpc.system.name",
        "rpc.status_code",
        "jsonrpc.request.id",
        "service.instance.id",
        "network.peer.address",
    ] {
        assert!(exported.contains(field), "missing {field}");
    }
    verify_checkpoints(&records, &wallet_hist)?;
    for secret in [
        url,
        "X-Amz-Signature",
        "alice-secret-key-material",
        "AKIAALICEDEMO",
        svc.owner_token.as_str(),
        transport,
        rejected_proof,
        local_receipt,
        bad_proof,
    ] {
        assert!(
            !exported.contains(secret),
            "Sensitive value in collector payload"
        );
    }
    drop(records);

    // A caller can ask for background use. If the owner's choice is absent,
    // a recurring grant still requires approval for each future invocation.
    let mut recurring_rpc = jit_rpc.clone();
    let data = &mut recurring_rpc["params"]["message"]["parts"][0]["data"];
    data["request_id"] = json!("req-recurring-default");
    data["args"]["key"] = json!("recurring.txt");
    let (_, pending) = send_a2a_rpc(
        &client,
        &base,
        &bob_agent,
        &wallet_id.did,
        &recurring_rpc,
        REQUEST_PROOF_TYP,
    )
    .await?;
    let pending_id = pending["result"]["task"]["id"].as_str().unwrap();
    let approved = client
        .post(format!("{owner_base}/tasks/{pending_id}/approve"))
        .bearer_auth(&svc.owner_token)
        .json(
            &TaskApproval {
                credential_handle: Some("alice-s3".into()),
                ..Default::default()
            }
            .reviewed(
                &svc.store.get_task(pending_id).await?.unwrap(),
                identity::now(),
                vec![],
            )?,
        )
        .send()
        .await?
        .error_for_status()?
        .json::<Value>()
        .await?;
    let grants = svc.list_grants().await?;
    assert!(
        grants
            .iter()
            .any(|g| g.id == approved["grant_id"] && g.step_up)
    );

    // A step-up on that grant approves this invocation under its existing limits.
    let mut follow_up = with_request_id("req-recurring-step-up", &recurring_rpc);
    follow_up["params"]["message"]["parts"][0]["data"]["grant_id"] = approved["grant_id"].clone();
    let (_, result) = send_a2a_rpc(
        &client,
        &base,
        &bob_agent,
        &wallet_id.did,
        &follow_up,
        REQUEST_PROOF_TYP,
    )
    .await?;
    let step_up = &result["result"]["task"];
    assert_eq!(step_up["status"]["state"], STATE_AUTH_REQUIRED);
    let id = step_up["id"].as_str().unwrap();
    let approve_url = format!("{owner_base}/tasks/{id}/approve");
    let refused = client
        .post(&approve_url)
        .bearer_auth(&svc.owner_token)
        .json(&json!({"limit_calls": 1}))
        .send()
        .await?;
    assert_eq!(refused.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        refused.json::<Value>().await?["error"],
        "existing-grant approval requires an empty approval object"
    );
    let pending = client
        .get(format!("{owner_base}/tasks?state={STATE_AUTH_REQUIRED}"))
        .bearer_auth(&svc.owner_token)
        .send()
        .await?
        .error_for_status()?
        .json::<Value>()
        .await?;
    let row = pending["tasks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["id"] == id)
        .unwrap();
    assert_eq!(
        row["approval_summary"],
        json!({
            "operation": PRESIGN_GET, "args":{"bucket": "alice-vault", "key": "recurring.txt"}
        })
    );
    let current = svc
        .list_grants()
        .await?
        .into_iter()
        .find(|g| g.id == approved["grant_id"])
        .unwrap();
    assert_eq!((current.used_calls, current.limit_calls), (1, Some(2)));
    let completed = client
        .post(&approve_url)
        .bearer_auth(&svc.owner_token)
        .json(&json!({}))
        .send()
        .await?
        .error_for_status()?
        .json::<Value>()
        .await?;
    assert_eq!(completed["state"], STATE_COMPLETED);

    // 3. Flow B + Flow C: Standing recurring grant + CancelTask.
    let standing = svc
        .create_grant(&NewGrant {
            attachments: vec![],
            agent_did: bob_agent.did.clone(),
            pinned_kid: None,
            credential_handle: "alice-s3".into(),
            op: PRESIGN_GET.into(),
            target: json!({ "bucket": "alice-vault", "key": "weekly.csv" }),
            limit_calls: Some(3),
            budget_max: None,
            expires_at: Some(identity::now() + 3600),
            step_up: false,
            approval_ttl: 300,
        })
        .await?;
    let weekly_rpc = json!({
        "jsonrpc": "2.0",
        "id": "w-1",
        "method": "SendMessage",
        "params": {
            "message": {
                "messageId": "m-w-1",
                "role": "ROLE_USER",
                "parts": [{
                    "data": {
                        "wallet_did": wallet_id.did,
                        "request_id": "req-weekly-1",
                        "action": "invoke",
                        "op": PRESIGN_GET,
                        "grant_id": standing.id,
                        "args": { "bucket": "alice-vault", "key": "weekly.csv" }
                    }
                }]
            }
        }
    });
    let (stw, resw) = send_a2a_rpc(
        &client,
        &base,
        &bob_agent,
        &wallet_id.did,
        &weekly_rpc,
        REQUEST_PROOF_TYP,
    )
    .await?;
    assert_eq!(stw, StatusCode::OK);
    assert_eq!(resw["result"]["task"]["status"]["state"], STATE_COMPLETED);

    // Request a standing grant, then cancel it via A2A CancelTask.
    let req_grant_rpc = json!({
        "jsonrpc": "2.0",
        "id": "rg-1",
        "method": "SendMessage",
        "params": {
            "message": {
                "messageId": "m-rg-1",
                "role": "ROLE_USER",
                "parts": [{
                    "data": {
                        "wallet_did": wallet_id.did,
                        "request_id": "req-grant-cancel",
                        "action": "request_grant",
                        "op": COMMENT,
                        "args": { "owner": "alice", "repo": "demo", "issue": 7 },
                        "jit_grant": { "reason": "Post summary", "requested_budget_max":null,"requested_limit": 1, "requested_ttl_secs": 600 }
                    }
                }]
            }
        }
    });
    let (_, rg_res) = send_a2a_rpc(
        &client,
        &base,
        &bob_agent,
        &wallet_id.did,
        &req_grant_rpc,
        REQUEST_PROOF_TYP,
    )
    .await?;
    let cancel_tid = rg_res["result"]["task"]["id"].as_str().unwrap().to_owned();
    let cancel_rpc = json!({ "jsonrpc": "2.0", "id": "c-1", "method": "CancelTask", "params": { "id": cancel_tid } });
    let (stc, c_res) = send_a2a_rpc(
        &client,
        &base,
        &bob_agent,
        &wallet_id.did,
        &cancel_rpc,
        REQUEST_PROOF_TYP,
    )
    .await?;
    assert_eq!(stc, StatusCode::OK);
    assert_eq!(c_res["result"]["status"]["state"], STATE_CANCELED);
    // Exercise expiration and owner denial through independent fresh requests.
    let mut request = with_request_id("expire-demo", &req_grant_rpc);
    let (_, pending) = send_a2a_rpc(
        &client,
        &base,
        &bob_agent,
        &wallet_id.did,
        &request,
        REQUEST_PROOF_TYP,
    )
    .await?;
    let pending_id = pending["result"]["task"]["id"].as_str().unwrap();
    svc.sweep_expired(identity::now() + 3600).await?;
    assert_eq!(
        svc.store.get_task(pending_id).await?.unwrap().state,
        STATE_CANCELED
    );
    request = with_request_id("deny-demo", &req_grant_rpc);
    let (_, pending) = send_a2a_rpc(
        &client,
        &base,
        &bob_agent,
        &wallet_id.did,
        &request,
        REQUEST_PROOF_TYP,
    )
    .await?;
    let pending_id = pending["result"]["task"]["id"].as_str().unwrap();
    svc.deny_task(pending_id).await?;
    request = with_request_id("cooldown-demo", &req_grant_rpc);
    let (limited, _) = send_a2a_rpc(
        &client,
        &base,
        &bob_agent,
        &wallet_id.did,
        &request,
        REQUEST_PROOF_TYP,
    )
    .await?;
    assert_eq!(limited, StatusCode::TOO_MANY_REQUESTS);
    svc.telemetry.flush().await;
    let exported = serde_json::to_string(&*captured.lock().await)?;
    for value in [
        "task.expired",
        "agent.cooldown_triggered",
        "denial_cooldown",
    ] {
        assert!(exported.contains(value), "missing {value}");
    }
    available.store(false, Ordering::Relaxed);
    let reopened = send_a2a_rpc(
        &client,
        &base,
        &bob_agent,
        &wallet_id.did,
        &get_rpc,
        REQUEST_PROOF_TYP,
    );
    let (outage_status, _) = tokio::time::timeout(Duration::from_secs(2), reopened).await??;
    assert_eq!(outage_status, StatusCode::OK);
    svc.telemetry.flush().await;
    let metrics = client
        .get(format!("{owner_base}/metrics"))
        .bearer_auth(&svc.owner_token)
        .send()
        .await?
        .error_for_status()?
        .text()
        .await?;
    assert!(metrics.lines().any(|line| {
        line.starts_with("signet_telemetry_export_errors_total{")
            && line
                .rsplit_once(' ')
                .is_some_and(|(_, count)| count.parse::<u64>().is_ok_and(|n| n > 0))
    }));
    receiver_task.abort();
    Ok(())
}

fn with_request_id(id: &str, template: &Value) -> Value {
    let mut request = template.clone();
    request["params"]["message"]["parts"][0]["data"]["request_id"] = json!(id);
    request
}

fn verify_checkpoints(records: &[(String, Value)], history: &identity::History) -> Result<()> {
    fn attr<'a>(log: &'a Value, key: &str) -> &'a Value {
        &log["attributes"]
            .as_array()
            .unwrap()
            .iter()
            .find(|a| a["key"] == key)
            .unwrap()["value"]
    }
    fn seq(log: &Value) -> u64 {
        attr(log, "signet.seq")["intValue"]
            .as_str()
            .unwrap()
            .parse()
            .unwrap()
    }
    let mut logs = Vec::new();
    for (_, body) in records.iter().filter(|(signal, _)| signal == "logs") {
        for resource in body["resourceLogs"].as_array().unwrap() {
            let attrs = resource["resource"]["attributes"].as_array().unwrap();
            if !attrs.iter().any(|a| {
                a["key"] == "signet.wallet_scid" && a["value"]["stringValue"] == history.scid
            }) {
                continue;
            }
            assert!(attrs.iter().any(|a| a["key"] == "service.instance.id"));
            for scope in resource["scopeLogs"].as_array().unwrap() {
                logs.extend(
                    scope["logRecords"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .filter(|l| attr(l, "signet.tier")["stringValue"] == "critical"),
                );
            }
        }
    }
    logs.sort_by_key(|l| seq(l));
    let mut previous = Value::Null;
    let mut count = 0;
    for checkpoint in logs.iter().filter(|l| l["eventName"] == "audit.checkpoint") {
        let token = attr(checkpoint, "signet.checkpoint_jws")["stringValue"]
            .as_str()
            .unwrap();
        let (hdr, claims) = identity::inspect::<Value>(token)?;
        identity::verify(token, &hdr, "signet-audit-checkpoint+jwt", history)?;
        let range = claims["seq_start"].as_u64().unwrap()..=claims["seq_end"].as_u64().unwrap();
        let batch: Vec<_> = logs
            .iter()
            .filter(|l| l["eventName"] != "audit.checkpoint" && range.contains(&seq(l)))
            .map(|l| (*l).clone())
            .collect();
        assert_eq!(claims["iss"], history.did);
        assert_eq!(claims["wallet_scid"], history.scid);
        assert_eq!(claims["event_count"], batch.len());
        assert_eq!(
            claims["batch_sha256"],
            identity::sha256_hex(&identity::canonical_json_bytes(&json!(batch))?)
        );
        assert_eq!(claims["prev_checkpoint_sha256"], previous);
        count += 1;
        assert_eq!(claims["checkpoint_seq"], count);
        previous = json!(identity::sha256_hex(token.as_bytes()));
    }
    assert!(count >= 2, "expected a verifiable checkpoint chain");
    Ok(())
}

#[tokio::test]
async fn business_idempotency_cumulative_budget_and_stripe_output_projection() -> Result<()> {
    #[derive(Clone)]
    struct MockStripe {
        refund_posts: Arc<AtomicUsize>,
        seen_idem_keys: Arc<Mutex<Vec<String>>>,
        refunded_total: Arc<AtomicUsize>,
    }

    async fn get_charge(
        axum::extract::Path(id): axum::extract::Path<String>,
        State(st): State<MockStripe>,
    ) -> Json<Value> {
        let refunded = if id == "ch_3Qx99" {
            st.refunded_total.load(Ordering::SeqCst)
        } else {
            0
        };
        Json(json!({
            "id": id,
            "currency": "usd",
            "amount": 10000,
            "amount_refunded": refunded,
            "customer_email": "alice-private@acme.com",
            "billing_details": { "address": "123 Secret St" }
        }))
    }

    async fn post_refund(
        State(st): State<MockStripe>,
        headers: axum::http::HeaderMap,
        axum::Form(form): axum::Form<std::collections::HashMap<String, String>>,
    ) -> Json<Value> {
        let count = st.refund_posts.fetch_add(1, Ordering::SeqCst) + 1;
        if let Some(idem) = headers.get("Idempotency-Key").and_then(|v| v.to_str().ok()) {
            st.seen_idem_keys.lock().await.push(idem.to_owned());
        }
        st.refunded_total.fetch_add(1500, Ordering::SeqCst);
        Json(json!({
            "id": format!("re_mock_{count}"), "amount": form["amount"].parse::<i64>().unwrap(), "charge":form["charge"],
            "status": "succeeded",
            "currency": "usd",
            "receipt_email": "pii-must-be-stripped@acme.com",
            "metadata": { "internal_note": "secret" }
        }))
    }

    let stripe_state = MockStripe {
        refund_posts: Arc::new(AtomicUsize::new(0)),
        seen_idem_keys: Arc::new(Mutex::new(Vec::new())),
        refunded_total: Arc::new(AtomicUsize::new(0)),
    };
    let stripe_app = Router::new()
        .route("/v1/charges/{id}", get(get_charge))
        .route("/v1/refunds", post(post_refund))
        .with_state(stripe_state.clone());
    let stripe_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let stripe_addr = stripe_listener.local_addr()?;
    tokio::spawn(async move {
        let _ = axum::serve(stripe_listener, stripe_app).await;
    });

    let dir = tempdir()?;
    let mirror = dir.path().join("mirror");
    std::fs::create_dir_all(&mirror)?;
    let wdir = dir.path().join("wallet");
    let wallet_id = init_wallet_dir(&wdir, "https://alice.example", false).await?;
    let bob_agent = LocalIdentity::create("https://bob.example/stripe-bot", false).await?;
    write_mirror(&mirror, &bob_agent.did, &bob_agent.history)?;

    let cfg = RuntimeConfig {
        history_dir: Some(mirror),
        egress: EgressClient::loopback_for_test(&format!("http://{stripe_addr}"))?,
        ..RuntimeConfig::default()
    };
    let svc = runtime::open_with_config(&wdir, pass(), cfg).await?;
    svc.connect_account(
        "alice-stripe".into(),
        Credential::HttpAuth {
            provider: "stripe".into(),
            origin: "https://api.stripe.com".into(),
            network: None,
            auth: Box::new(signet_core::http_auth::HttpAuthScheme::Bearer {
                token: zeroize::Zeroizing::new("sk_test_mock_key_12345".into()),
            }),
        },
    )
    .await?;
    browser_connect(
        &svc,
        &bob_agent,
        "https://app.bob.example",
        "alice@acme.com",
    )
    .await?;

    // Grant allows 5 calls, max 2500 cents per charge, AND cumulative budget_max = 3000 cents across charges!
    let grant = svc
        .create_grant(&NewGrant {
            attachments: vec![],
            agent_did: bob_agent.did.clone(),
            pinned_kid: None,
            credential_handle: "alice-stripe".into(),
            op: STRIPE_REFUND.into(),
            target: json!({
                "max_amount_cents": 2500,
                "currency": "usd"
            }),
            limit_calls: Some(5),
            budget_max: Some(3000),
            expires_at: Some(identity::now() + 3600),
            step_up: false,
            approval_ttl: 300,
        })
        .await?;

    let a2a_addr = spawn_public_a2a(svc.clone()).await?;
    let base = format!("http://{a2a_addr}");
    let client = reqwest::Client::new();

    // 1. Refund #1 ($15.00) with request_id = "refund-req-1".
    let rpc1 = json!({
        "jsonrpc": "2.0",
        "id": "r1",
        "method": "SendMessage",
        "params": {
            "message": {
                "messageId": "m1",
                "role": "ROLE_USER",
                "parts": [{
                    "data": {
                        "wallet_did": wallet_id.did,
                        "request_id": "refund-req-1",
                        "action": "invoke",
                        "op": STRIPE_REFUND,
                        "grant_id": grant.id,
                        "args": { "charge": "ch_3Qx99", "amount_cents": 1500, "currency": "usd", "reason": "duplicate" }
                    }
                }]
            }
        }
    });
    let (st1, res1) = send_a2a_rpc(
        &client,
        &base,
        &bob_agent,
        &wallet_id.did,
        &rpc1,
        REQUEST_PROOF_TYP,
    )
    .await?;
    assert_eq!(st1, StatusCode::OK);
    let art1 = &res1["result"]["task"]["artifacts"][0]["parts"][0]["data"];
    assert_eq!(art1["refund_id"], "re_mock_1");
    // Strict output projection: PII fields must NEVER be present.
    assert!(art1.get("receipt_email").is_none());
    assert!(art1.get("metadata").is_none());
    assert_eq!(stripe_state.refund_posts.load(Ordering::SeqCst), 1);

    // 2. Lost-response retry with a FRESH jti signature and SAME request_id = "refund-req-1":
    //    Must return the EXACT original task with ZERO second POST to Stripe!
    let (st1_retry, res1_retry) = send_a2a_rpc(
        &client,
        &base,
        &bob_agent,
        &wallet_id.did,
        &rpc1,
        REQUEST_PROOF_TYP,
    )
    .await?;
    assert_eq!(st1_retry, StatusCode::OK);
    assert_eq!(
        res1_retry["result"]["task"]["id"],
        res1["result"]["task"]["id"]
    );
    assert_eq!(stripe_state.refund_posts.load(Ordering::SeqCst), 1);

    // 3. Mutated retry under SAME request_id must fail closed with 409 Conflict (-32009)!
    let rpc1_mutated = json!({
        "jsonrpc": "2.0",
        "id": "r1-mut",
        "method": "SendMessage",
        "params": {
            "message": {
                "messageId": "m1-mut",
                "role": "ROLE_USER",
                "parts": [{
                    "data": {
                        "wallet_did": wallet_id.did,
                        "request_id": "refund-req-1",
                        "action": "invoke",
                        "op": STRIPE_REFUND,
                        "grant_id": grant.id,
                        "args": { "charge": "ch_3Qx99", "amount_cents": 2000, "currency": "usd", "reason": "duplicate" }
                    }
                }]
            }
        }
    });
    let (st_mut, res_mut) = send_a2a_rpc(
        &client,
        &base,
        &bob_agent,
        &wallet_id.did,
        &rpc1_mutated,
        REQUEST_PROOF_TYP,
    )
    .await?;
    assert_eq!(st_mut, StatusCode::CONFLICT);
    assert_eq!(res_mut["error"]["code"], -32010);

    // 4. Refund #2 ($15.00 on ch_3Qx02 -> cumulative $30.00 <= budget_max $30.00) succeeds.
    let rpc2 = json!({
        "jsonrpc": "2.0",
        "id": "r2",
        "method": "SendMessage",
        "params": {
            "message": {
                "messageId": "m2",
                "role": "ROLE_USER",
                "parts": [{
                    "data": {
                        "wallet_did": wallet_id.did,
                        "request_id": "refund-req-2",
                        "action": "invoke",
                        "op": STRIPE_REFUND,
                        "grant_id": grant.id,
                        "args": { "charge": "ch_3Qx02", "amount_cents": 1500, "currency": "usd" }
                    }
                }]
            }
        }
    });
    let (st2, _) = send_a2a_rpc(
        &client,
        &base,
        &bob_agent,
        &wallet_id.did,
        &rpc2,
        REQUEST_PROOF_TYP,
    )
    .await?;
    assert_eq!(st2, StatusCode::OK);
    assert_eq!(stripe_state.refund_posts.load(Ordering::SeqCst), 2);

    // 5. Refund #3 ($1.00 on ch_3Qx03 -> cumulative $31.00 > budget_max $30.00) fails 403 even though limit_calls=5!
    let rpc3 = json!({
        "jsonrpc": "2.0",
        "id": "r3",
        "method": "SendMessage",
        "params": {
            "message": {
                "messageId": "m3",
                "role": "ROLE_USER",
                "parts": [{
                    "data": {
                        "wallet_did": wallet_id.did,
                        "request_id": "refund-req-3",
                        "action": "invoke",
                        "op": STRIPE_REFUND,
                        "grant_id": grant.id,
                        "args": { "charge": "ch_3Qx03", "amount_cents": 100, "currency": "usd" }
                    }
                }]
            }
        }
    });
    let (st3, _) = send_a2a_rpc(
        &client,
        &base,
        &bob_agent,
        &wallet_id.did,
        &rpc3,
        REQUEST_PROOF_TYP,
    )
    .await?;
    assert_eq!(st3, StatusCode::FORBIDDEN);
    assert_eq!(stripe_state.refund_posts.load(Ordering::SeqCst), 2);
    for (amount, review) in [(8000, false), (3000, true)] {
        if review {
            svc.store
                .publish_policy(
                    "cumulative",
                    Some("1"),
                    r#"@effect("step_up")
                forbid(principal,action,resource) when {
                    resource.budget_spent + context.cost.amount > 5000 &&
                    !context.approved_step_ups.contains("cumulative@1")
                };"#,
                    true,
                )
                .await?;
        }
        let race = svc
            .create_grant(&NewGrant {
                agent_did: bob_agent.did.clone(),
                credential_handle: "alice-stripe".into(),
                op: STRIPE_REFUND.into(),
                target: json!({"max_amount_cents":10000,"currency":"usd"}),
                pinned_kid: None,
                limit_calls: Some(10),
                budget_max: Some(10000),
                expires_at: Some(identity::now() + 3600),
                step_up: false,
                approval_ttl: 300,
                attachments: vec![],
            })
            .await?;
        let frame = |suffix: &str| {
            let mut rpc = rpc1.clone();
            let data = &mut rpc["params"]["message"]["parts"][0]["data"];
            data["grant_id"] = json!(race.id);
            data["request_id"] = json!(format!("race-{amount}-{suffix}"));
            data["args"]["amount_cents"] = json!(amount);
            data["args"]["charge"] = json!("ch_Race");
            rpc
        };
        let a = frame("a");
        let b = frame("b");
        let before = stripe_state.refund_posts.load(Ordering::SeqCst);
        let (a, b) = tokio::join!(
            send_a2a_rpc(
                &client,
                &base,
                &bob_agent,
                &wallet_id.did,
                &a,
                REQUEST_PROOF_TYP
            ),
            send_a2a_rpc(
                &client,
                &base,
                &bob_agent,
                &wallet_id.did,
                &b,
                REQUEST_PROOF_TYP
            )
        );
        let results = [a?, b?];
        assert_eq!(
            results
                .iter()
                .filter(|(_, r)| r["result"]["task"]["status"]["state"] == STATE_COMPLETED)
                .count(),
            1,
            "{results:?}"
        );
        assert_eq!(stripe_state.refund_posts.load(Ordering::SeqCst), before + 1);
        let current = svc
            .list_grants()
            .await?
            .into_iter()
            .find(|g| g.id == race.id)
            .unwrap();
        assert_eq!(
            (
                current.used_calls,
                current.budget_spent,
                current.usage_version
            ),
            (1, amount, 1)
        );
        if review {
            let pending = results
                .iter()
                .find(|(_, r)| r["result"]["task"]["status"]["state"] == STATE_AUTH_REQUIRED)
                .unwrap();
            let id = pending.1["result"]["task"]["id"].as_str().unwrap();
            let confirm = || svc.approve_task(id, Default::default());
            let (a, b) = tokio::join!(confirm(), confirm());
            assert_ne!(a.is_ok(), b.is_ok());
            assert_eq!(a.or(b)?.state, STATE_COMPLETED);
            assert_eq!(stripe_state.refund_posts.load(Ordering::SeqCst), before + 2);
        } else {
            assert!(
                results
                    .iter()
                    .any(|(status, _)| *status == StatusCode::FORBIDDEN)
            );
        }
    }
    Ok(())
}

#[tokio::test]
async fn target_enforced_expired_artifact_redaction() -> Result<()> {
    let dir = tempdir()?;
    let mirror = dir.path().join("mirror");
    std::fs::create_dir_all(&mirror)?;
    let wdir = dir.path().join("wallet");
    let wallet_id = init_wallet_dir(&wdir, "https://alice.example", false).await?;
    let bob_agent = LocalIdentity::create("https://bob.example/agent", false).await?;
    write_mirror(&mirror, &bob_agent.did, &bob_agent.history)?;

    let svc = runtime::open(&wdir, pass(), Some(mirror)).await?;
    svc.connect_account(
        "alice-s3".into(),
        Credential::Sigv4 {
            provider: "s3".into(),
            service: "s3".into(),
            region: "us-east-1".into(),
            endpoint: "https://s3.us-east-1.amazonaws.com".into(),
            access_key: "AKIAALICEDEMO".into(),
            secret_key: zeroize::Zeroizing::new("alice-secret-key-material".into()),
        },
    )
    .await?;
    browser_connect(
        &svc,
        &bob_agent,
        "https://app.bob.example",
        "alice@acme.com",
    )
    .await?;

    // Grant expires in 2 seconds -> minted S3 URL expires in 2 seconds!
    let grant = svc
        .create_grant(&NewGrant {
            attachments: vec![],
            agent_did: bob_agent.did.clone(),
            pinned_kid: None,
            credential_handle: "alice-s3".into(),
            op: PRESIGN_GET.into(),
            target: json!({ "bucket": "alice-vault", "key": "short.txt" }),
            limit_calls: Some(2),
            budget_max: None,
            expires_at: Some(identity::now() + 2),
            step_up: false,
            approval_ttl: 300,
        })
        .await?;

    let a2a_addr = spawn_public_a2a(svc.clone()).await?;
    let base = format!("http://{a2a_addr}");
    let client = reqwest::Client::new();

    let rpc = json!({
        "jsonrpc": "2.0",
        "id": "s3-1",
        "method": "SendMessage",
        "params": {
            "message": {
                "messageId": "m-s3-1",
                "role": "ROLE_USER",
                "parts": [{
                    "data": {
                        "wallet_did": wallet_id.did,
                        "request_id": "req-short-1",
                        "action": "invoke",
                        "op": PRESIGN_GET,
                        "grant_id": grant.id,
                        "args": { "bucket": "alice-vault", "key": "short.txt" }
                    }
                }]
            }
        }
    });
    let (st, res) = send_a2a_rpc(
        &client,
        &base,
        &bob_agent,
        &wallet_id.did,
        &rpc,
        REQUEST_PROOF_TYP,
    )
    .await?;
    assert_eq!(st, StatusCode::OK);
    let task_id = res["result"]["task"]["id"].as_str().unwrap().to_owned();
    assert!(res["result"]["task"]["artifacts"][0]["parts"][0]["data"]["presigned_url"].is_string());

    // Wait past the 2-second TTL.
    tokio::time::sleep(Duration::from_secs(3)).await;

    // GetTask AND identical request_id retry must BOTH omit `presigned_url` and show `expired: true`!
    let get_rpc =
        json!({ "jsonrpc": "2.0", "id": "g1", "method": "GetTask", "params": { "id": task_id } });
    let (_, get_res) = send_a2a_rpc(
        &client,
        &base,
        &bob_agent,
        &wallet_id.did,
        &get_rpc,
        REQUEST_PROOF_TYP,
    )
    .await?;
    let art_get = &get_res["result"]["artifacts"][0]["parts"][0]["data"];
    assert_eq!(art_get["expired"], true);
    assert!(art_get.get("presigned_url").is_none());

    let (_, retry_res) = send_a2a_rpc(
        &client,
        &base,
        &bob_agent,
        &wallet_id.did,
        &rpc,
        REQUEST_PROOF_TYP,
    )
    .await?;
    let art_retry = &retry_res["result"]["task"]["artifacts"][0]["parts"][0]["data"];
    assert_eq!(art_retry["expired"], true);
    assert!(art_retry.get("presigned_url").is_none());
    Ok(())
}

#[tokio::test]
async fn portability_service_move_and_portable_domain_rename() -> Result<()> {
    let dir = tempdir()?;
    let mirror = dir.path().join("mirror");
    std::fs::create_dir_all(&mirror)?;
    let src_dir = dir.path().join("src_wallet");
    let dst_dir = dir.path().join("dst_wallet");
    let backup_restore_dir = dir.path().join("backup_restore");

    let old_wallet = init_wallet_dir(&src_dir, "https://old-host.example", false).await?;
    let old_scid = old_wallet.scid()?;
    let bob_agent = LocalIdentity::create("https://bob.example/agent", false).await?;
    write_mirror(&mirror, &bob_agent.did, &bob_agent.history)?;

    let svc = runtime::open_with_config(
        &src_dir,
        pass(),
        RuntimeConfig {
            history_dir: Some(mirror.clone()),
            otel: Some(signet_core::telemetry::OtelConfig {
                audit_checkpoints: true,
                ..Default::default()
            }),
            ..Default::default()
        },
    )
    .await?;
    svc.connect_account(
        "alice-s3".into(),
        Credential::Sigv4 {
            provider: "s3".into(),
            service: "s3".into(),
            region: "us-east-1".into(),
            endpoint: "https://s3.us-east-1.amazonaws.com".into(),
            access_key: "AKIAALICE".into(),
            secret_key: zeroize::Zeroizing::new("alice-secret".into()),
        },
    )
    .await?;
    browser_connect(
        &svc,
        &bob_agent,
        "https://app.bob.example",
        "alice@acme.com",
    )
    .await?;

    let source = format!(
        r#"forbid(principal,action,resource) when {{ context.wallet_scid != "{old_scid}" }};"#,
    );
    let policy = svc
        .store
        .set_policy("portable-policy", &source, true)
        .await?;

    let attached=svc.store.publish_policy("ttl",Some("v1"),r#"@max_artifact_ttl("37") permit(principal,action == Action::"s3.presign.get.v1",resource);"#,false).await?;
    let pin = signet_core::pdp::Binding {
        policy_id: attached.policy_id,
        policy_revision: attached.policy_revision,
    };
    let active_grant = svc
        .create_grant(&NewGrant {
            attachments: vec![pin.clone()],
            agent_did: bob_agent.did.clone(),
            pinned_kid: None,
            credential_handle: "alice-s3".into(),
            op: PRESIGN_GET.into(),
            target: json!({ "bucket": "alice-vault", "key": "active.txt" }),
            limit_calls: Some(5),
            budget_max: None,
            expires_at: Some(identity::now() + 3600),
            step_up: false,
            approval_ttl: 300,
        })
        .await?;
    let revoked_grant = svc
        .create_grant(&NewGrant {
            attachments: vec![pin.clone()],
            agent_did: bob_agent.did.clone(),
            pinned_kid: None,
            credential_handle: "alice-s3".into(),
            op: PRESIGN_GET.into(),
            target: json!({ "bucket": "alice-vault", "key": "revoked.txt" }),
            limit_calls: Some(5),
            budget_max: None,
            expires_at: Some(identity::now() + 3600),
            step_up: false,
            approval_ttl: 300,
        })
        .await?;
    svc.revoke_grant(&revoked_grant.id).await?;
    let mut standing = Vec::new();
    for key in ["standing.txt", "retired.txt"] {
        let ctx = signet_core::policy::authoring::ContextData {
            registry: &svc.registry(),
            accounts: &svc.custody.accounts().await,
        };
        let change = json!({"grant":{"agent_did":bob_agent.did,"credential_handle":"alice-s3","op":PRESIGN_GET,
            "target":{"bucket":"alice-vault","key":key},"limit_calls":null,"expires_at":null,"budget_max":null,"step_up":false,"attachments":[pin]}});
        let review = svc
            .store
            .prepare(&ctx, &serde_json::from_value(change.clone())?)
            .await?;
        let (committed,result)=svc.store.confirm(&ctx,&serde_json::from_value(json!({
            "change":change,"review_digest":review["review_digest"],"acknowledgements":{"0":["no_call_limit","no_expiry"]}
        }))?).await?;
        assert!(committed, "{result}");
        standing.push(result["issued"]["id"].as_str().unwrap().to_owned());
    }
    svc.revoke_grant(&standing[1]).await?;
    let client = reqwest::Client::new();
    let frame = |id: &str, gid: &str, key: &str| {
        json!({
            "jsonrpc":"2.0","id":id,"method":"SendMessage",
            "params":{"message":{"messageId":id,"role":"ROLE_USER","parts":[{"data":{
                "wallet_did":old_wallet.did,"request_id":id,"action":"invoke","op":PRESIGN_GET,
                "grant_id":gid,"args":{"bucket":"alice-vault","key":key}
            }}]}}
        })
    };
    let base = format!("http://{}", spawn_public_a2a(svc.clone()).await?);
    let (_, first_standing) = send_a2a_rpc(
        &client,
        &base,
        &bob_agent,
        &old_wallet.did,
        &frame("standing-before", &standing[0], "standing.txt"),
        REQUEST_PROOF_TYP,
    )
    .await?;
    assert!(
        first_standing.to_string().contains("X-Amz-Expires=37"),
        "{first_standing}"
    );
    let (_, initial) = send_a2a_rpc(
        &client,
        &base,
        &bob_agent,
        &old_wallet.did,
        &frame("before-move", &active_grant.id, "active.txt"),
        REQUEST_PROOF_TYP,
    )
    .await?;
    assert!(
        initial.to_string().contains("X-Amz-Expires=37"),
        "{initial}"
    );
    svc.store
        .publish_policy(
            "move-review",
            Some("1"),
            r#"@effect("step_up") forbid(principal,action,resource)
        when { !context.approved_step_ups.contains("move-review@1") };"#,
            true,
        )
        .await?;
    let (_, pending) = send_a2a_rpc(
        &client,
        &base,
        &bob_agent,
        &old_wallet.did,
        &frame("pending-move", &active_grant.id, "active.txt"),
        REQUEST_PROOF_TYP,
    )
    .await?;
    assert_eq!(
        pending["result"]["task"]["status"]["state"],
        STATE_AUTH_REQUIRED
    );
    let pending_id = pending["result"]["task"]["id"].as_str().unwrap();
    svc.telemetry.flush().await;
    let old_receipt = svc
        .telemetry
        .recent_events(&signet_core::telemetry::RecentEventsFilter {
            category: Some("audit".into()),
            ..Default::default()
        })
        .into_iter()
        .next()
        .unwrap()
        .audit
        .checkpoint_jws
        .unwrap();
    svc.release_instance_lock();
    drop(svc);

    // Export backup + planned handoff.
    let backup_path = dir.path().join("backup.signet");
    let handoff_path = dir.path().join("handoff.signet");
    transfer::export(&src_dir, &backup_path, &pass(), false).await?;
    transfer::export(&src_dir, &handoff_path, &pass(), true).await?;

    // Source is fenced and can no longer open!
    assert!(runtime::open(&src_dir, pass(), None).await.is_err());

    // Backup restore revokes ALL grants (even active_grant).
    transfer::restore(&backup_restore_dir, &backup_path, &pass(), false).await?;
    let backup_svc = runtime::open(&backup_restore_dir, pass(), None).await?;
    assert!(backup_svc.list_grants().await?.iter().all(|g| g.revoked));
    assert!(
        backup_svc
            .store
            .list_policies()
            .await?
            .iter()
            .any(|p| p.policy_revision == policy.policy_revision)
    );
    backup_svc.release_instance_lock();
    drop(backup_svc);

    // Planned handoff restore preserves active_grant AND revoked_grant.
    transfer::restore(&dst_dir, &handoff_path, &pass(), true).await?;

    // Case 5A: Service host move (same DID, updated service endpoint + rotated key).
    let mut v = Vault::open(&dst_dir.join("wallet.age"), &pass())?;
    let mut key = v.identity.take().unwrap();
    key.update_endpoint_or_domain(None, Some("https://new-box.tailnet/a2a"), true, None)
        .await?;
    assert_eq!(key.did, old_wallet.did);
    v.identity = Some(key.clone());
    v.save(&dst_dir.join("wallet.age"), &pass(), false)?;
    transfer::private_write(&dst_dir.join("did.jsonl"), key.history.as_bytes(), true)?;

    let moved = runtime::open(&dst_dir, pass(), Some(mirror.clone())).await?;
    assert!(
        moved
            .store
            .list_policies()
            .await?
            .iter()
            .any(|p| p.policy_revision == policy.policy_revision)
    );
    assert_eq!(
        moved.store.get_task(pending_id).await?.unwrap().state,
        STATE_CANCELED
    );
    assert!(
        moved
            .approve_task(pending_id, Default::default())
            .await
            .is_err()
    );
    for grant in moved.list_grants().await? {
        assert_eq!(grant.attachments, vec![pin.clone()]);
        assert_eq!(
            grant.revoked,
            grant.id == revoked_grant.id || grant.id == standing[1]
        );
        assert_eq!(
            grant.limit_calls.is_none() && grant.expires_at.is_none(),
            standing.contains(&grant.id)
        );
        if !grant.revoked {
            assert_eq!((grant.used_calls, grant.usage_version), (1, 1));
        }
    }
    moved.store.delete_policy("move-review").await?;
    let moved_base = format!("http://{}", spawn_public_a2a(moved.clone()).await?);
    for (index, key) in ["standing.txt", "retired.txt"].into_iter().enumerate() {
        let (status, body) = send_a2a_rpc(
            &client,
            &moved_base,
            &bob_agent,
            &old_wallet.did,
            &frame(&format!("standing-move-{index}"), &standing[index], key),
            REQUEST_PROOF_TYP,
        )
        .await?;
        assert_eq!(
            status,
            if index == 0 {
                StatusCode::OK
            } else {
                StatusCode::FORBIDDEN
            }
        );
        assert_eq!(body.to_string().contains("X-Amz-Expires=37"), index == 0);
    }
    let (_, used) = send_a2a_rpc(
        &client,
        &moved_base,
        &bob_agent,
        &old_wallet.did,
        &frame("after-move", &active_grant.id, "active.txt"),
        REQUEST_PROOF_TYP,
    )
    .await?;
    assert!(used.to_string().contains("X-Amz-Expires=37"), "{used}");
    let (blocked, _) = send_a2a_rpc(
        &client,
        &moved_base,
        &bob_agent,
        &old_wallet.did,
        &frame("revoked-move", &revoked_grant.id, "revoked.txt"),
        REQUEST_PROOF_TYP,
    )
    .await?;
    assert_eq!(blocked, StatusCode::FORBIDDEN);
    moved.release_instance_lock();
    drop(moved);

    // Case 5B: Full Portable Domain Rename (`old-host.example` -> `new-home.example`, preserving SCID).
    key.update_endpoint_or_domain(
        Some("https://new-home.example"),
        Some("https://new-home.example/a2a"),
        true,
        None,
    )
    .await?;
    assert_ne!(key.did, old_wallet.did);
    assert!(key.did.contains("new-home.example"));
    assert_eq!(key.scid()?, old_scid);
    // Independent continuity verification (even with old-host.example dead!):
    let verified_hist =
        identity::validate_rename_continuity(&old_wallet.did, &old_scid, &key.did, &key.history)?;
    assert_eq!(verified_hist.scid, old_scid);
    let (hdr, claims) = identity::inspect::<Value>(&old_receipt)?;
    assert_eq!(claims["wallet_scid"], verified_hist.scid);
    // Select the matching verified historical DID document from the portable log.
    let mut prefix = String::new();
    let mut verified = false;
    for line in key.history.lines() {
        prefix.push_str(line);
        prefix.push('\n');
        if let Ok(history) = identity::validate_history(&old_wallet.did, &prefix)
            && history.scid == verified_hist.scid
            && identity::verify(&old_receipt, &hdr, "signet-audit-checkpoint+jwt", &history).is_ok()
        {
            verified = true;
            break;
        }
    }
    assert!(
        verified,
        "pre-move checkpoint must verify after rotation and domain rename"
    );

    let new_did = key.did.clone();
    v.identity = Some(key.clone());
    v.save(&dst_dir.join("wallet.age"), &pass(), false)?;
    transfer::private_write(&dst_dir.join("did.jsonl"), key.history.as_bytes(), true)?;

    let dst_svc = runtime::open(&dst_dir, pass(), Some(mirror)).await?;
    assert_eq!(
        dst_svc.store.list_policies().await?[0].policy_revision,
        policy.policy_revision
    );
    let a2a_addr = spawn_public_a2a(dst_svc.clone()).await?;
    let base = format!("http://{a2a_addr}");
    let client = reqwest::Client::new();

    // Signed Agent Card now reflects `new_did` and verifies against `verified_hist`.
    let card: Value = client
        .get(format!("{base}/.well-known/agent-card.json"))
        .send()
        .await?
        .json()
        .await?;
    identity::verify_agent_card(&card, &verified_hist)?;
    assert_eq!(
        card["capabilities"]["extensions"][0]["params"]["wallet_did"],
        new_did
    );

    // Requests still addressed to OLD DID `aud` are REJECTED (401)!
    let old_aud_rpc = json!({
        "jsonrpc": "2.0",
        "id": "m-old",
        "method": "SendMessage",
        "params": {
            "message": {
                "messageId": "m-old",
                "role": "ROLE_USER",
                "parts": [{
                    "data": {
                        "wallet_did": old_wallet.did,
                        "request_id": "req-old-aud",
                        "action": "invoke",
                        "op": PRESIGN_GET,
                        "grant_id": active_grant.id,
                        "args": { "bucket": "alice-vault", "key": "active.txt" }
                    }
                }]
            }
        }
    });
    let (st_old, _) = send_a2a_rpc(
        &client,
        &base,
        &bob_agent,
        &old_wallet.did,
        &old_aud_rpc,
        REQUEST_PROOF_TYP,
    )
    .await?;
    assert_eq!(st_old, StatusCode::UNAUTHORIZED);

    // Active grant succeeds under NEW DID (same wallet_scid!).
    let new_active_rpc = json!({
        "jsonrpc": "2.0",
        "id": "m-new-1",
        "method": "SendMessage",
        "params": {
            "message": {
                "messageId": "m-new-1",
                "role": "ROLE_USER",
                "parts": [{
                    "data": {
                        "wallet_did": new_did,
                        "request_id": "req-new-active",
                        "action": "invoke",
                        "op": PRESIGN_GET,
                        "grant_id": active_grant.id,
                        "args": { "bucket": "alice-vault", "key": "active.txt" }
                    }
                }]
            }
        }
    });
    let (st_ok, res_ok) = send_a2a_rpc(
        &client,
        &base,
        &bob_agent,
        &new_did,
        &new_active_rpc,
        REQUEST_PROOF_TYP,
    )
    .await?;
    assert_eq!(st_ok, StatusCode::OK);
    assert_eq!(res_ok["result"]["task"]["status"]["state"], STATE_COMPLETED);

    assert!(res_ok.to_string().contains("X-Amz-Expires=37"));
    let consumed = dst_svc
        .list_grants()
        .await?
        .into_iter()
        .find(|g| g.id == active_grant.id)
        .unwrap();
    assert_eq!((consumed.used_calls, consumed.usage_version), (3, 3));
    assert_eq!(consumed.attachments, vec![pin]);
    let restored = dst_svc.list_grants().await?;
    for (i, id) in standing.iter().enumerate() {
        let grant = restored.iter().find(|g| g.id == *id).unwrap();
        assert_eq!(
            (
                grant.limit_calls,
                grant.expires_at,
                grant.used_calls,
                grant.revoked
            ),
            (None, None, if i == 0 { 2 } else { 0 }, i == 1)
        );
        let mut message = frame(
            &format!("standing-rename-{i}"),
            id,
            if i == 0 {
                "standing.txt"
            } else {
                "retired.txt"
            },
        );
        message["params"]["message"]["parts"][0]["data"]["wallet_did"] = json!(new_did);
        let (status, body) = send_a2a_rpc(
            &client,
            &base,
            &bob_agent,
            &new_did,
            &message,
            REQUEST_PROOF_TYP,
        )
        .await?;
        assert_eq!(
            status,
            if i == 0 {
                StatusCode::OK
            } else {
                StatusCode::FORBIDDEN
            }
        );
        assert_eq!(body.to_string().contains("X-Amz-Expires=37"), i == 0);
    }
    // Revoked grant stays rejected after rename!
    let new_revoked_rpc = json!({
        "jsonrpc": "2.0",
        "id": "m-new-2",
        "method": "SendMessage",
        "params": {
            "message": {
                "messageId": "m-new-2",
                "role": "ROLE_USER",
                "parts": [{
                    "data": {
                        "wallet_did": new_did,
                        "request_id": "req-new-revoked",
                        "action": "invoke",
                        "op": PRESIGN_GET,
                        "grant_id": revoked_grant.id,
                        "args": { "bucket": "alice-vault", "key": "revoked.txt" }
                    }
                }]
            }
        }
    });
    let (st_rev, _) = send_a2a_rpc(
        &client,
        &base,
        &bob_agent,
        &new_did,
        &new_revoked_rpc,
        REQUEST_PROOF_TYP,
    )
    .await?;
    assert_eq!(st_rev, StatusCode::FORBIDDEN);
    Ok(())
}

#[tokio::test]
async fn multi_owner_alice_and_carol_concurrency_isolation() -> Result<()> {
    let dir = tempdir()?;
    let mirror = dir.path().join("mirror");
    std::fs::create_dir_all(&mirror)?;

    let alice_dir = dir.path().join("alice");
    let carol_dir = dir.path().join("carol");
    let alice_wallet = init_wallet_dir(&alice_dir, "https://alice.example", false).await?;
    let carol_wallet = init_wallet_dir(&carol_dir, "https://carol.example", false).await?;

    // Bob's single shared AGS-style agent DID (`EdDSA`, path-based `/identity/bob-agent`).
    let bob_agent = LocalIdentity::create("https://bob.example/identity/bob-agent", false).await?;
    write_mirror(&mirror, &bob_agent.did, &bob_agent.history)?;

    let alice_svc = runtime::open(&alice_dir, pass(), Some(mirror.clone())).await?;
    let carol_svc = runtime::open(&carol_dir, pass(), Some(mirror)).await?;

    alice_svc
        .connect_account(
            "alice-s3".into(),
            Credential::Sigv4 {
                provider: "s3".into(),
                service: "s3".into(),
                region: "us-east-1".into(),
                endpoint: "https://s3.us-east-1.amazonaws.com".into(),
                access_key: "AKIAALICE".into(),
                secret_key: zeroize::Zeroizing::new("alice-secret".into()),
            },
        )
        .await?;
    carol_svc
        .connect_account(
            "carol-s3".into(),
            Credential::Sigv4 {
                provider: "s3".into(),
                service: "s3".into(),
                region: "us-east-1".into(),
                endpoint: "https://s3.us-east-1.amazonaws.com".into(),
                access_key: "AKIACAROL".into(),
                secret_key: zeroize::Zeroizing::new("carol-secret".into()),
            },
        )
        .await?;

    browser_connect(
        &alice_svc,
        &bob_agent,
        "https://app.bob.example",
        "alice@acme.com",
    )
    .await?;
    browser_connect(
        &carol_svc,
        &bob_agent,
        "https://app.bob.example",
        "carol@beta.com",
    )
    .await?;

    let alice_grant = alice_svc
        .create_grant(&NewGrant {
            attachments: vec![],
            agent_did: bob_agent.did.clone(),
            pinned_kid: None,
            credential_handle: "alice-s3".into(),
            op: PRESIGN_GET.into(),
            target: json!({ "bucket": "alice-vault", "key": "q4.txt" }),
            limit_calls: Some(2),
            budget_max: None,
            expires_at: Some(identity::now() + 3600),
            step_up: false,
            approval_ttl: 300,
        })
        .await?;
    let carol_grant = carol_svc
        .create_grant(&NewGrant {
            attachments: vec![],
            agent_did: bob_agent.did.clone(),
            pinned_kid: None,
            credential_handle: "carol-s3".into(),
            op: PRESIGN_GET.into(),
            target: json!({ "bucket": "carol-vault", "key": "q4.txt" }),
            limit_calls: Some(2),
            budget_max: None,
            expires_at: Some(identity::now() + 3600),
            step_up: false,
            approval_ttl: 300,
        })
        .await?;

    let alice_addr = spawn_public_a2a(alice_svc.clone()).await?;
    let carol_addr = spawn_public_a2a(carol_svc.clone()).await?;
    let client = reqwest::Client::new();

    let alice_rpc = json!({
        "jsonrpc": "2.0",
        "id": "a-1",
        "method": "SendMessage",
        "params": {
            "message": {
                "messageId": "m-a-1",
                "role": "ROLE_USER",
                "parts": [{
                    "data": {
                        "wallet_did": alice_wallet.did,
                        "request_id": "req-alice-1",
                        "action": "invoke",
                        "op": PRESIGN_GET,
                        "grant_id": alice_grant.id,
                        "args": { "bucket": "alice-vault", "key": "q4.txt" }
                    }
                }]
            }
        }
    });
    let carol_rpc = json!({
        "jsonrpc": "2.0",
        "id": "c-1",
        "method": "SendMessage",
        "params": {
            "message": {
                "messageId": "m-c-1",
                "role": "ROLE_USER",
                "parts": [{
                    "data": {
                        "wallet_did": carol_wallet.did,
                        "request_id": "req-carol-1",
                        "action": "invoke",
                        "op": PRESIGN_GET,
                        "grant_id": carol_grant.id,
                        "args": { "bucket": "carol-vault", "key": "q4.txt" }
                    }
                }]
            }
        }
    });

    // Run both jobs concurrently + attempt cross-wallet misrouting (Alice payload sent to Carol's wallet).
    let alice_base = format!("http://{alice_addr}");
    let carol_base = format!("http://{carol_addr}");
    let (res_alice, res_carol, res_cross) = tokio::try_join!(
        send_a2a_rpc(
            &client,
            &alice_base,
            &bob_agent,
            &alice_wallet.did,
            &alice_rpc,
            AGS_REQUEST_PROOF_TYP
        ),
        send_a2a_rpc(
            &client,
            &carol_base,
            &bob_agent,
            &carol_wallet.did,
            &carol_rpc,
            AGS_REQUEST_PROOF_TYP
        ),
        send_a2a_rpc(
            &client,
            &carol_base,
            &bob_agent,
            &alice_wallet.did,
            &alice_rpc,
            AGS_REQUEST_PROOF_TYP
        ),
    )?;

    assert_eq!(res_alice.0, StatusCode::OK);
    assert_eq!(res_carol.0, StatusCode::OK);
    assert_eq!(res_cross.0, StatusCode::UNAUTHORIZED);

    let alice_url =
        res_alice.1["result"]["task"]["artifacts"][0]["parts"][0]["data"]["presigned_url"]
            .as_str()
            .unwrap();
    let carol_url =
        res_carol.1["result"]["task"]["artifacts"][0]["parts"][0]["data"]["presigned_url"]
            .as_str()
            .unwrap();
    assert!(alice_url.contains("alice-vault/q4.txt"));
    assert!(carol_url.contains("carol-vault/q4.txt"));
    assert!(!alice_url.contains("carol-vault"));
    assert!(!carol_url.contains("alice-vault"));
    Ok(())
}

#[tokio::test]
async fn a2a_cli_v1_interoperability() -> Result<()> {
    // Exercise the official external `a2a` CLI (`v0.3.1` / A2A 1.0 JSON-RPC) if installed.
    let a2a_bin = std::env::var("SIGNET_A2A_BIN").unwrap_or_else(|_| "a2a".to_owned());
    if Command::new(&a2a_bin).arg("--version").output().is_err() {
        return Ok(());
    }

    let dir = tempdir()?;
    let mirror = dir.path().join("mirror");
    std::fs::create_dir_all(&mirror)?;
    let wdir = dir.path().join("wallet");
    let wallet_id = init_wallet_dir(&wdir, "https://alice-cli.example", false).await?;
    let bob_agent = LocalIdentity::create("https://bob-cli.example", false).await?;
    write_mirror(&mirror, &bob_agent.did, &bob_agent.history)?;

    let svc = runtime::open(&wdir, pass(), Some(mirror)).await?;
    browser_connect(
        &svc,
        &bob_agent,
        "https://app.bob.example",
        "alice@acme.com",
    )
    .await?;
    let a2a_addr = spawn_public_a2a(svc.clone()).await?;
    svc.update_settings(
        Some(&format!("http://{a2a_addr}")),
        Some(CardVisibility::Full),
    )
    .await?;
    let base = format!("http://{a2a_addr}");

    // 1. `a2a card get` (run blocking subprocess off Tokio's async thread)
    let base_for_card = base.clone();
    let a2a_bin_card = a2a_bin.clone();
    let card_out = tokio::task::spawn_blocking(move || {
        Command::new(&a2a_bin_card)
            .args(["card", "get", &base_for_card, "-o", "json"])
            .output()
    })
    .await??;
    assert!(
        card_out.status.success(),
        "a2a card get failed: {}",
        String::from_utf8_lossy(&card_out.stderr)
    );
    let card: Value = serde_json::from_slice(&card_out.stdout)?;
    assert_eq!(card["supportedInterfaces"][0]["protocolVersion"], "1.0");

    // Note: `a2a send` generates its own random `messageId` and JSON-RPC `id`, so for CLI
    // interop without an outbound signing proxy we verify `GetTask` / `CancelTask`? Wait:
    // `a2a send` also generates random UUIDs on the fly, which aren't known before running `a2a`.
    // Wait: we CAN use `--request-payload` or a tiny local signing proxy, OR test `a2a` with a local
    // signing proxy! Let's run a 15-line in-process forwarder that signs `a2a`'s exact outgoing
    // JSON-RPC POST body with `SignetProof` and forwards to Signet's `/a2a`, proving `a2a` CLI
    // executes real `SendMessage`, `GetTask`, and `CancelTask` end-to-end!
    let proxy_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let proxy_addr = proxy_listener.local_addr()?;
    let target_url = format!("{base}/a2a");
    let wallet_did = wallet_id.did.clone();
    let bob_clone = bob_agent.clone();
    let card_url = format!("{base}/.well-known/agent-card.json");
    let proxy_app = Router::new()
        .route(
            "/.well-known/agent-card.json",
            get(move || {
                let target_url = format!("http://{proxy_addr}/a2a");
                let card_url = card_url.clone();
                async move {
                    let mut c: Value = reqwest::get(card_url).await.unwrap().json().await.unwrap();
                    c["supportedInterfaces"][0]["url"] = json!(target_url);
                    Json(c)
                }
            }),
        )
        .route(
            "/a2a",
            post(move |body: axum::body::Bytes| {
                let target_url = target_url.clone();
                let wallet_did = wallet_did.clone();
                let bob_clone = bob_clone.clone();
                async move {
                    let proof =
                        sign_request_proof(&bob_clone, &wallet_did, &body, REQUEST_PROOF_TYP)
                            .await
                            .unwrap();
                    let resp = reqwest::Client::new()
                        .post(target_url)
                        .header("Content-Type", "application/a2a+json")
                        .header("Authorization", format!("SignetProof {proof}"))
                        .body(body.to_vec())
                        .send()
                        .await
                        .unwrap();
                    let st = resp.status();
                    let bytes = resp.bytes().await.unwrap();
                    (st, [("content-type", "application/json")], bytes)
                }
            }),
        );
    tokio::spawn(async move {
        let _ = axum::serve(proxy_listener, proxy_app).await;
    });

    let proxy_base = format!("http://{proxy_addr}");
    let data_arg = json!({
        "wallet_did": wallet_id.did,
        "request_id": "req-a2a-cli-1",
        "action": "request_grant",
        "op": PRESIGN_GET,
        "args": { "bucket": "alice-vault", "key": "cli-test.txt" },
        "jit_grant": { "reason": "CLI interop test", "requested_budget_max":null,"requested_limit": 1, "requested_ttl_secs": 300 }
    })
    .to_string();

    // 2. `a2a send --data-part ...`
    let a2a_bin_send = a2a_bin.clone();
    let send_out = tokio::task::spawn_blocking(move || {
        Command::new(&a2a_bin_send)
            .args([
                "-a",
                &proxy_base,
                "-o",
                "json",
                "send",
                "--data-part",
                &data_arg,
            ])
            .output()
    })
    .await??;
    assert!(
        send_out.status.success(),
        "a2a send failed: {}",
        String::from_utf8_lossy(&send_out.stderr)
    );
    let send_json: Value = serde_json::from_slice(&send_out.stdout)?;
    let cli_task_id = send_json["task"]["id"].as_str().unwrap().to_owned();
    assert_eq!(send_json["task"]["status"]["state"], STATE_AUTH_REQUIRED);

    // 3. `a2a task get <id>`
    let proxy_base2 = format!("http://{proxy_addr}");
    let tid2 = cli_task_id.clone();
    let a2a_bin_get = a2a_bin.clone();
    let get_out = tokio::task::spawn_blocking(move || {
        Command::new(&a2a_bin_get)
            .args(["-a", &proxy_base2, "-o", "json", "task", "get", &tid2])
            .output()
    })
    .await??;
    assert!(get_out.status.success());
    let get_json: Value = serde_json::from_slice(&get_out.stdout)?;
    assert_eq!(get_json["task"]["id"], cli_task_id);
    assert_eq!(get_json["task"]["status"]["state"], STATE_AUTH_REQUIRED);

    // 4. `a2a task cancel <id>`
    let proxy_base3 = format!("http://{proxy_addr}");
    let tid3 = cli_task_id.clone();
    let get_cancel = a2a_bin;
    let cancel_out = tokio::task::spawn_blocking(move || {
        Command::new(&get_cancel)
            .args(["-a", &proxy_base3, "-o", "json", "task", "cancel", &tid3])
            .output()
    })
    .await??;
    assert!(cancel_out.status.success());
    let cancel_json: Value = serde_json::from_slice(&cancel_out.stdout)?;
    assert_eq!(cancel_json["task"]["status"]["state"], STATE_CANCELED);
    Ok(())
}

#[tokio::test]
async fn a2a_subscribe_to_task_sse_streams_approval_to_completion() -> Result<()> {
    let dir = tempdir()?;
    let mirror = dir.path().join("mirror");
    std::fs::create_dir_all(&mirror)?;
    let wdir = dir.path().join("wallet");
    let wallet_id = init_wallet_dir(&wdir, "https://alice-sse.example", false).await?;
    let bob_agent = LocalIdentity::create("https://bob-sse.example", false).await?;
    let other_agent = LocalIdentity::create("https://other-sse.example", false).await?;
    write_mirror(&mirror, &bob_agent.did, &bob_agent.history)?;
    write_mirror(&mirror, &other_agent.did, &other_agent.history)?;

    let svc = runtime::open(&wdir, pass(), Some(mirror)).await?;
    svc.connect_account(
        "alice-s3".into(),
        Credential::Sigv4 {
            provider: "s3".into(),
            service: "s3".into(),
            region: "us-east-1".into(),
            endpoint: "https://s3.us-east-1.amazonaws.com".into(),
            access_key: "AKIASSE".into(),
            secret_key: zeroize::Zeroizing::new("secret-sse-key".into()),
        },
    )
    .await?;
    browser_connect(
        &svc,
        &bob_agent,
        "https://app.bob.example",
        "alice@acme.com",
    )
    .await?;
    browser_connect(
        &svc,
        &other_agent,
        "https://app.other.example",
        "alice@acme.com",
    )
    .await?;

    let a2a_addr = spawn_public_a2a(svc.clone()).await?;
    let base = format!("http://{a2a_addr}");
    let client = reqwest::Client::new();

    // 1. Bob submits JIT invoke -> pauses at TASK_STATE_AUTH_REQUIRED.
    let jit_rpc = json!({
        "jsonrpc": "2.0",
        "id": "sse-send-1",
        "method": "SendMessage",
        "params": {
            "message": {
                "messageId": "m-sse-1",
                "role": "ROLE_USER",
                "parts": [{
                    "data": {
                        "wallet_did": wallet_id.did,
                        "request_id": "req-sse-1",
                        "action": "invoke",
                        "op": PRESIGN_GET,
                        "args": { "bucket": "alice-vault", "key": "board.txt" },
                        "jit_grant": { "reason": "SSE streaming test", "requested_budget_max":null,"requested_limit": 2, "requested_ttl_secs": 300, "step_up": false }
                    }
                }]
            }
        }
    });
    let (st, res) = send_a2a_rpc(
        &client,
        &base,
        &bob_agent,
        &wallet_id.did,
        &jit_rpc,
        REQUEST_PROOF_TYP,
    )
    .await?;
    assert_eq!(st, StatusCode::OK);
    let task_id = res["result"]["task"]["id"].as_str().unwrap().to_owned();
    assert_eq!(
        res["result"]["task"]["status"]["state"],
        STATE_AUTH_REQUIRED
    );

    // 2. Another connected agent cannot subscribe to Bob's task (403 Forbidden).
    let sub_rpc = json!({
        "jsonrpc": "2.0",
        "id": "sse-sub-1",
        "method": "SubscribeToTask",
        "params": { "id": task_id }
    });
    let sub_raw = serde_json::to_vec(&sub_rpc)?;
    let other_proof =
        sign_request_proof(&other_agent, &wallet_id.did, &sub_raw, REQUEST_PROOF_TYP).await?;
    let other_resp = client
        .post(format!("{base}/a2a"))
        .header("Content-Type", "application/a2a+json")
        .header("Authorization", format!("SignetProof {other_proof}"))
        .body(sub_raw.clone())
        .send()
        .await?;
    assert_eq!(other_resp.status(), StatusCode::FORBIDDEN);

    // 3. Bob opens SubscribeToTask SSE stream.
    let bob_proof =
        sign_request_proof(&bob_agent, &wallet_id.did, &sub_raw, REQUEST_PROOF_TYP).await?;
    let mut sse_resp = client
        .post(format!("{base}/a2a"))
        .header("Content-Type", "application/a2a+json")
        .header("Authorization", format!("SignetProof {bob_proof}"))
        .body(sub_raw.clone())
        .send()
        .await?;
    assert_eq!(sse_resp.status(), StatusCode::OK);
    let ct = sse_resp
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    assert!(
        ct.starts_with("text/event-stream"),
        "unexpected content-type: {ct}"
    );

    // Read initial Task object (`StreamResponse.task` per A2A 1.0 §3.1.6, state = TASK_STATE_AUTH_REQUIRED).
    let first_chunk = tokio::time::timeout(Duration::from_secs(3), sse_resp.chunk())
        .await??
        .unwrap();
    let first_text = String::from_utf8(first_chunk.to_vec())?;
    assert!(
        first_text.contains("\"task\""),
        "expected initial StreamResponse.task, got: {first_text}"
    );
    assert!(
        first_text.contains("TASK_STATE_AUTH_REQUIRED"),
        "got: {first_text}"
    );

    // 4. Alice approves in the background; SSE stream must emit artifactUpdate + COMPLETED statusUpdate and close.
    let svc_clone = svc.clone();
    let tid_clone = task_id.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(50)).await;
        svc_clone
            .approve_task(
                &tid_clone,
                TaskApproval {
                    credential_handle: Some("alice-s3".into()),
                    target: None,
                    limit_calls: Some(1),
                    budget_max: None,
                    expires_in: Some(300),
                    step_up: Some(false),
                    ..Default::default()
                }
                .reviewed(
                    &svc_clone.store.get_task(&tid_clone).await.unwrap().unwrap(),
                    identity::now(),
                    vec![],
                )
                .unwrap(),
            )
            .await
            .unwrap();
    });

    let mut collected = String::new();
    let read_res = tokio::time::timeout(Duration::from_secs(5), async {
        while let Some(chunk) = sse_resp.chunk().await? {
            collected.push_str(&String::from_utf8_lossy(&chunk));
        }
        Ok::<(), anyhow::Error>(())
    })
    .await?;
    read_res?;

    assert!(
        collected.contains("artifactUpdate"),
        "missing artifactUpdate: {collected}"
    );
    assert!(
        collected.contains("presigned_url"),
        "missing presigned_url: {collected}"
    );
    assert!(
        collected.contains("TASK_STATE_COMPLETED"),
        "missing COMPLETED: {collected}"
    );

    // 5. A2A 1.0 §3.1.6 & §9.4.6: Subscribing to a terminal task MUST return UnsupportedOperationError (-32004).
    let bob_proof2 =
        sign_request_proof(&bob_agent, &wallet_id.did, &sub_raw, REQUEST_PROOF_TYP).await?;
    let done_resp = client
        .post(format!("{base}/a2a"))
        .header("Content-Type", "application/a2a+json")
        .header("A2A-Version", "1.0")
        .header("Authorization", format!("SignetProof {bob_proof2}"))
        .body(sub_raw.clone())
        .send()
        .await?;
    assert_eq!(done_resp.status(), StatusCode::BAD_REQUEST);
    let done_err: Value = done_resp.json().await?;
    assert_eq!(done_err["error"]["code"], -32004);

    // 6. SendStreamingMessage on an unsupported A2A-Version returns VersionNotSupportedError (-32009).
    let ver_resp = client
        .post(format!("{base}/a2a"))
        .header("Content-Type", "application/a2a+json")
        .header("A2A-Version", "0.9")
        .header("Authorization", "SignetProof ignored")
        .body(sub_raw)
        .send()
        .await?;
    assert_eq!(ver_resp.status(), StatusCode::BAD_REQUEST);
    let ver_err: Value = ver_resp.json().await?;
    assert_eq!(ver_err["error"]["code"], -32009);

    // 7. SendStreamingMessage on a standing grant streams initial completed Task and closes cleanly.
    let standing = svc
        .create_grant(&NewGrant {
            attachments: vec![],
            agent_did: bob_agent.did.clone(),
            pinned_kid: None,
            credential_handle: "alice-s3".into(),
            op: PRESIGN_GET.into(),
            target: json!({ "bucket": "alice-vault", "key": "stream.txt" }),
            limit_calls: Some(1),
            budget_max: None,
            expires_at: Some(identity::now() + 300),
            step_up: false,
            approval_ttl: 300,
        })
        .await?;
    let stream_rpc = json!({
        "jsonrpc": "2.0",
        "id": "sse-msg-1",
        "method": "SendStreamingMessage",
        "params": {
            "message": {
                "messageId": "m-stream-1",
                "role": "ROLE_USER",
                "parts": [{
                    "data": {
                        "wallet_did": wallet_id.did,
                        "request_id": "req-stream-1",
                        "action": "invoke",
                        "op": PRESIGN_GET,
                        "grant_id": standing.id,
                        "args": { "bucket": "alice-vault", "key": "stream.txt" }
                    }
                }]
            }
        }
    });
    let stream_raw = serde_json::to_vec(&stream_rpc)?;
    let stream_proof =
        sign_request_proof(&bob_agent, &wallet_id.did, &stream_raw, REQUEST_PROOF_TYP).await?;
    let mut stream_resp = client
        .post(format!("{base}/a2a"))
        .header("Content-Type", "application/a2a+json")
        .header("A2A-Version", "1.0")
        .header("Authorization", format!("SignetProof {stream_proof}"))
        .body(stream_raw)
        .send()
        .await?;
    assert_eq!(stream_resp.status(), StatusCode::OK);
    let mut stream_text = String::new();
    while let Some(chunk) =
        tokio::time::timeout(Duration::from_secs(3), stream_resp.chunk()).await??
    {
        stream_text.push_str(&String::from_utf8_lossy(&chunk));
    }
    assert!(stream_text.contains("\"task\"") && stream_text.contains("TASK_STATE_COMPLETED"));
    assert!(stream_text.contains("presigned_url"));
    Ok(())
}

#[tokio::test]
async fn bearer_auth_peer_onboarding_separation_and_message_id_fallback() -> Result<()> {
    let dir = tempdir()?;
    let mirror = dir.path().join("mirror");
    std::fs::create_dir_all(&mirror)?;
    let wdir = dir.path().join("wallet");
    let wallet_id = init_wallet_dir(&wdir, "https://alice-bearer.example", false).await?;
    let bob_agent = LocalIdentity::create("https://bob-bearer.example", false).await?;
    write_mirror(&mirror, &bob_agent.did, &bob_agent.history)?;

    let svc = runtime::open(&wdir, pass(), Some(mirror)).await?;
    svc.connect_account(
        "alice-s3".into(),
        Credential::Sigv4 {
            provider: "s3".into(),
            service: "s3".into(),
            region: "us-east-1".into(),
            endpoint: "https://s3.us-east-1.amazonaws.com".into(),
            access_key: "AKIABEARER".into(),
            secret_key: zeroize::Zeroizing::new("secret-bearer-key".into()),
        },
    )
    .await?;

    // 1. Connect accepts `purpose: "peer-onboarding"`.
    let challenge = identity::nonce();
    let payload = ConnectPayload {
        wallet_did: wallet_id.did.clone(),
        app_origin: "https://app.bob.example".into(),
        account_label: "alice@acme.com".into(),
        account_id_hash: identity::sha256_hex(b"alice@acme.com"),
        challenge: challenge.clone(),
        callback_url: "https://app.bob.example/connect/callback".into(),
    };
    let payload_json = serde_json::to_string(&payload)?;
    let t = identity::now();
    let onboarding_claims = RequestProofClaims {
        iss: bob_agent.did.clone(),
        aud: wallet_id.did.clone(),
        purpose: PEER_ONBOARDING_PURPOSE.to_owned(),
        content_sha256: identity::sha256_hex(payload_json.as_bytes()),
        jti: identity::nonce(),
        iat: t,
        exp: t + 60,
    };
    let onboarding_jws = bob_agent
        .sign(
            AGS_REQUEST_PROOF_TYP,
            &serde_json::to_value(&onboarding_claims)?,
        )
        .await?;
    let connect_req = SignedConnectRequest {
        proof_jws: onboarding_jws,
        payload_json,
    };
    let inspected = svc.inspect_connect_request(&connect_req).await?;
    assert_eq!(inspected.challenge, challenge);
    let confirmed = svc.confirm_connect(&connect_req).await?;
    assert!(!confirmed.connect_proof.is_empty());

    let grant = svc
        .create_grant(&NewGrant {
            attachments: vec![],
            agent_did: bob_agent.did.clone(),
            pinned_kid: None,
            credential_handle: "alice-s3".into(),
            op: PRESIGN_GET.into(),
            target: json!({ "bucket": "alice-vault", "key": "q4.txt" }),
            limit_calls: Some(2),
            budget_max: None,
            expires_at: Some(identity::now() + 300),
            step_up: false,
            approval_ttl: 300,
        })
        .await?;

    let a2a_addr = spawn_public_a2a(svc.clone()).await?;
    let base = format!("http://{a2a_addr}");
    let client = reqwest::Client::new();

    // 2. The Agent Card advertises Bearer as the canonical scheme.
    let card: Value = client
        .get(format!("{base}/.well-known/agent-card.json"))
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(
        card["securitySchemes"]["bearer"]["httpAuthSecurityScheme"]["scheme"],
        "Bearer"
    );

    assert!(card["securitySchemes"].get("signetProof").is_none());

    // 3. `POST /a2a` omits `data.request_id` and falls back to `params.message.messageId`
    //    with `Authorization: Bearer <ags-request-proof+jwt>`.
    let rpc = json!({
        "jsonrpc": "2.0",
        "id": "b-1",
        "method": "SendMessage",
        "params": {
            "message": {
                "messageId": "msg-uuid5-fallback-001",
                "role": "ROLE_USER",
                "parts": [{
                    "data": {
                        "wallet_did": wallet_id.did,
                        "action": "invoke",
                        "op": PRESIGN_GET,
                        "grant_id": grant.id,
                        "args": { "bucket": "alice-vault", "key": "q4.txt" }
                    }
                }]
            }
        }
    });
    let raw = serde_json::to_vec(&rpc)?;

    // 3a. `purpose: "peer-onboarding"` MUST be rejected on `POST /a2a`.
    let bad_claims = RequestProofClaims {
        iss: bob_agent.did.clone(),
        aud: wallet_id.did.clone(),
        purpose: PEER_ONBOARDING_PURPOSE.to_owned(),
        content_sha256: identity::sha256_hex(&raw),
        jti: identity::nonce(),
        iat: t,
        exp: t + 60,
    };
    let bad_jws = bob_agent
        .sign(AGS_REQUEST_PROOF_TYP, &serde_json::to_value(&bad_claims)?)
        .await?;
    let bad_resp = client
        .post(format!("{base}/a2a"))
        .header("Content-Type", "application/a2a+json")
        .header("Authorization", format!("Bearer {bad_jws}"))
        .body(raw.clone())
        .send()
        .await?;
    assert_eq!(bad_resp.status(), StatusCode::UNAUTHORIZED);

    // 3b. Valid `purpose: "request-integrity"` with `Authorization: Bearer` succeeds.
    let good_jws =
        sign_request_proof(&bob_agent, &wallet_id.did, &raw, AGS_REQUEST_PROOF_TYP).await?;
    let ok_resp = client
        .post(format!("{base}/a2a"))
        .header("Content-Type", "application/a2a+json")
        .header("Authorization", format!("Bearer {good_jws}"))
        .body(raw.clone())
        .send()
        .await?;
    assert_eq!(ok_resp.status(), StatusCode::OK);
    let ok_json: Value = ok_resp.json().await?;
    assert_eq!(
        ok_json["result"]["task"]["status"]["state"],
        STATE_COMPLETED
    );
    let task_id = ok_json["result"]["task"]["id"].as_str().unwrap().to_owned();

    // 3c. Retry with identical `messageId` and payload returns same task with 0 extra grant uses.
    let retry_jws =
        sign_request_proof(&bob_agent, &wallet_id.did, &raw, AGS_REQUEST_PROOF_TYP).await?;
    let retry_resp = client
        .post(format!("{base}/a2a"))
        .header("Content-Type", "application/a2a+json")
        .header("Authorization", format!("Bearer {retry_jws}"))
        .body(raw)
        .send()
        .await?;
    assert_eq!(retry_resp.status(), StatusCode::OK);
    let retry_json: Value = retry_resp.json().await?;
    assert_eq!(retry_json["result"]["task"]["id"], task_id);
    let grants = svc.list_grants().await?;
    assert_eq!(
        grants.iter().find(|g| g.id == grant.id).unwrap().used_calls,
        1
    );

    // 3d. Mutating payload under the same `messageId` returns 409 Conflict (-32010).
    let mutated_rpc = json!({
        "jsonrpc": "2.0",
        "id": "b-2",
        "method": "SendMessage",
        "params": {
            "message": {
                "messageId": "msg-uuid5-fallback-001",
                "role": "ROLE_USER",
                "parts": [{
                    "data": {
                        "wallet_did": wallet_id.did,
                        "action": "invoke",
                        "op": PRESIGN_GET,
                        "grant_id": grant.id,
                        "args": { "bucket": "alice-vault", "key": "other.txt" }
                    }
                }]
            }
        }
    });
    let mut_raw = serde_json::to_vec(&mutated_rpc)?;
    let mut_jws =
        sign_request_proof(&bob_agent, &wallet_id.did, &mut_raw, AGS_REQUEST_PROOF_TYP).await?;
    let mut_resp = client
        .post(format!("{base}/a2a"))
        .header("Content-Type", "application/a2a+json")
        .header("Authorization", format!("Bearer {mut_jws}"))
        .body(mut_raw)
        .send()
        .await?;
    assert_eq!(mut_resp.status(), StatusCode::CONFLICT);
    let mut_json: Value = mut_resp.json().await?;
    assert_eq!(mut_json["error"]["code"], -32010);

    Ok(())
}

// Keep unused imports check clean for sigv4 helper test.
#[test]
fn sigv4_presign_url_includes_expected_query_params() -> Result<()> {
    let url = sigv4_presign_get(
        "https://s3.us-east-1.amazonaws.com",
        "us-east-1",
        "AKIAEXAMPLE",
        "secret",
        "s3",
        "/alice-vault/q4.txt",
        60,
        chrono::Utc::now(),
    )?;
    assert!(url.contains("X-Amz-Algorithm=AWS4-HMAC-SHA256"));
    assert!(url.contains("X-Amz-Expires=60"));
    assert!(!B64.encode(b"ok").is_empty());
    assert!(STATE_REJECTED.starts_with("TASK_STATE_"));
    Ok(())
}

#[path = "support/manifests.rs"]
mod manifests;

#[path = "support/policies.rs"]
mod policies;

#[path = "support/packs.rs"]
mod packs;

#[path = "support/playground.rs"]
mod playground;
// ---------------------------------------------------------------------------
// Proposal 34 — one owner, clear signing and vault-backed recovery
// ---------------------------------------------------------------------------
mod owner_protection {
    use super::*;
    use anyhow::Context as _;
    use ed25519_dalek::{Signer, SigningKey};
    use rand::rngs::OsRng;

    const OWNER_ADMIN: &str = "signet.owner.admin.v1";
    const CONFIRM: &str = "signet.authorization.confirm.v1";

    fn owner_key() -> SigningKey {
        let mut secret = [0u8; 32];
        use rand::RngCore;
        OsRng.fill_bytes(&mut secret);
        SigningKey::from_bytes(&secret)
    }

    fn owner_key_input(key: &SigningKey) -> String {
        let x = B64.encode(key.verifying_key().as_bytes());
        let mut doc =
            json!({"profile":"ed25519","public_key_jwk":{"kty":"OKP","crv":"Ed25519","x":x}});
        let typ = "signet.owner.enroll.v1";
        doc["proof"] = json!({"jws": owner_sign(key,typ,&json!({"type":typ,"key":doc}))});
        doc.to_string()
    }

    fn owner_sign(key: &SigningKey, typ: &str, payload: &Value) -> String {
        let header = B64.encode(json!({"alg":"EdDSA","typ":typ,"kid":"owner"}).to_string());
        let body = B64.encode(serde_json::to_string(payload).unwrap());
        let sig = key.sign(format!("{header}.{body}").as_bytes());
        format!("{header}.{body}.{}", B64.encode(sig.to_bytes()))
    }

    async fn admin_envelope(
        client: &reqwest::Client,
        base: &str,
        bearer: &str,
        action: &str,
        input: &Value,
    ) -> Result<Value> {
        let response: Value = client
            .post(format!("{base}/owner/challenge"))
            .header("Authorization", bearer)
            .json(&json!({"action":action,"input":input}))
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;
        let mut e = response["challenge"].clone();
        e["jti"] = json!(identity::nonce());
        e["approver_id"] = json!("owner");
        Ok(e)
    }

    fn consent_header(key: &SigningKey, envelope: &Value) -> String {
        serde_json::to_string(&json!({"jws": owner_sign(key, OWNER_ADMIN, envelope)})).unwrap()
    }

    struct Protected {
        dir: tempfile::TempDir,
        service: Arc<WalletService>,
        generation: i64,
    }

    async fn protected_wallet(key: &SigningKey) -> Result<Protected> {
        let dir = tempdir()?;
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700))?;
        }
        let id = init_empty_wallet_dir(dir.path(), "https://wallet.example", false).await?;
        install_examples(dir.path(), &id, &["s3"]).await?;
        let enrolled =
            signet_core::runtime::enroll_initial_owner(dir.path(), pass(), &owner_key_input(key))
                .await?;
        let service = runtime::open(dir.path(), pass(), None).await?;
        let generation = enrolled["generation"].as_i64().context("generation")?;
        Ok(Protected {
            dir,
            service,
            generation,
        })
    }

    /// Start the Owner API on an ephemeral port with an explicit shutdown so a
    /// test can release the single-writer lock before offline recovery.
    async fn spawn_closable(
        service: Arc<WalletService>,
    ) -> Result<(
        String,
        reqwest::Client,
        String,
        tokio::sync::oneshot::Sender<()>,
        tokio::task::JoinHandle<()>,
    )> {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let router = owner::router(service.clone(), addr);
        let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
        let server = tokio::spawn(async move {
            let _ = axum::serve(
                listener,
                router.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .with_graceful_shutdown(async {
                let _ = shutdown_rx.await;
            })
            .await;
        });
        Ok((
            format!("http://{addr}/api/v1"),
            reqwest::Client::new(),
            String::new(),
            shutdown_tx,
            server,
        ))
    }

    // Seed only the state needed before authorization. No provider or signer is
    // available to the HTTP client. Recovery must also handle persisted tasks.
    async fn pending_authority(p: &Protected) -> Result<sqlx::SqlitePool> {
        let db = sqlx::SqlitePool::connect_with(
            sqlx::sqlite::SqliteConnectOptions::new().filename(p.dir.path().join("policy.sqlite")),
        )
        .await?;
        sqlx::query("INSERT INTO grants(id,wallet_scid,agent_did,credential_handle,op,target_json,budget_unit,permit_source,permit_digest,created_at,updated_at)
            VALUES('standing',?,'agent','test','op','{}','calls','','',unixepoch(),unixepoch())")
            .bind(p.service.store.wallet_scid()).execute(&db).await?;
        for (id, grant) in [("jit", None), ("step", Some("standing"))] {
            sqlx::query("INSERT INTO tasks(id,context_id,iss,request_id,canonical_request_digest,wallet_scid,state,action,payload_json,grant_id,agent_version,expires_at,created_at,updated_at)
                VALUES(?,'ctx','agent',?,'digest',?,?,'invoke','{}',?,'1',unixepoch()+3600,unixepoch(),unixepoch())")
                .bind(id).bind(id).bind(p.service.store.wallet_scid()).bind(STATE_AUTH_REQUIRED).bind(grant).execute(&db).await?;
        }
        Ok(db)
    }

    #[tokio::test]
    async fn session_cannot_expand_authority_or_approve_pending_tasks() -> Result<()> {
        use reqwest::Method;
        let p = protected_wallet(&owner_key()).await?;
        let db = pending_authority(&p).await?;
        let (base, client, _, _shutdown, _server) = spawn_closable(p.service.clone()).await?;
        let session = &p.service.owner_token;
        let status = || {
            client
                .get(format!("{base}/owner"))
                .bearer_auth(session)
                .send()
        };
        let before: Value = status().await?.error_for_status()?.json().await?;
        assert!(before["state_digest"].is_string());
        let unknown = client
            .post(format!("{base}/tasks/unknown/approve"))
            .bearer_auth(session)
            .json(&json!({}))
            .send()
            .await?;
        assert_eq!(unknown.status(), StatusCode::BAD_REQUEST);
        let delegate = owner_key();
        for (method, path, body) in [
            (
                Method::POST,
                "/approvers",
                json!({"approver_id":"delegate","profile":"ed25519","public_key_jwk":{"kty":"OKP","crv":"Ed25519","x":B64.encode(delegate.verifying_key().as_bytes())},"allowed_actions":["approve"]}),
            ),
            (
                Method::POST,
                "/connect/confirm",
                json!({"proof_jws":"caller","payload_json":"{}"}),
            ),
            (Method::PUT, "/settings", json!({"pdp_mode":"cedar"})),
            (
                Method::PUT,
                "/agents/agent/operation-listings",
                json!({"operations":[]}),
            ),
            (
                Method::POST,
                "/accounts",
                json!({"handle":"test","credential":{"type":"sigv4","provider":"s3","service":"s3","region":"us-east-1","endpoint":"https://example.org","access_key":"test","secret_key":"dummy"}}),
            ),
            (
                Method::POST,
                "/accounts/test/network",
                json!({"review_id":"test"}),
            ),
            (Method::DELETE, "/accounts/test", json!({})),
            (Method::POST, "/tasks/jit/approve", json!({})),
            (Method::POST, "/tasks/step/approve", json!({})),
        ] {
            let response = client
                .request(method, format!("{base}{path}"))
                .bearer_auth(session)
                .json(&body)
                .send()
                .await?;
            assert_eq!(
                response.status(),
                StatusCode::UNAUTHORIZED,
                "{path}: {}",
                response.text().await?
            );
        }
        let after: Value = status().await?.error_for_status()?.json().await?;
        assert_eq!(before["state_digest"], after["state_digest"]);
        assert!(p.service.custody.accounts().await.is_empty());
        let usage: (i64, i64) =
            sqlx::query_as("SELECT used_calls,budget_spent FROM grants WHERE id='standing'")
                .fetch_one(&db)
                .await?;
        assert_eq!(usage, (0, 0));
        // Make the ownership store unavailable while the service is running.
        sqlx::query("ALTER TABLE ownership RENAME TO unavailable")
            .execute(&db)
            .await?;
        for (path, body) in [
            ("/tasks/step/approve", json!({})),
            ("/tasks/jit/approve", json!({})),
            ("/bridge-tokens", json!({"label":"test"})),
        ] {
            let response = client
                .post(format!("{base}{path}"))
                .bearer_auth(session)
                .json(&body)
                .send()
                .await?;
            assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE, "{path}");
        }
        for id in ["jit", "step"] {
            assert_eq!(
                p.service.store.get_task(id).await?.unwrap().state,
                STATE_AUTH_REQUIRED
            );
        }
        db.close().await;
        Ok(())
    }

    #[tokio::test]
    async fn interrupted_connect_requires_reset() -> Result<()> {
        interrupted_account_change("account.connect").await
    }

    #[tokio::test]
    async fn interrupted_network_change_requires_reset() -> Result<()> {
        interrupted_account_change("account.network").await
    }

    #[tokio::test]
    async fn interrupted_disconnect_requires_reset() -> Result<()> {
        interrupted_account_change("account.disconnect").await
    }

    async fn interrupted_account_change(action: &str) -> Result<()> {
        let key = owner_key();
        let p = protected_wallet(&key).await?;
        let marker = p.dir.path().join("account-change.pending");
        let bearer = format!("Bearer {}", p.service.owner_token);
        let (base, client, _, shutdown, server) = spawn_closable(p.service.clone()).await?;
        let account = json!({"handle":"test","credential":{
            "type":"http_auth","provider":"s3","origin":"https://localhost",
            "auth":{"scheme":"bearer","token":"fixture-only"},
            "network":{"access":"loopback","allowed_addresses":["127.0.0.1"],"ca_pem":null,"state":null}
        }});
        let account = json!({"handle":"test","credential":serde_json::from_value::<Credential>(account["credential"].clone())?});
        let db = pending_authority(&p).await?;
        let mut requests = [
            (
                "account.connect",
                reqwest::Method::POST,
                "/accounts",
                account,
            ),
            (
                "account.network",
                reqwest::Method::DELETE,
                "/accounts/test/network",
                json!({"handle":"test","review_id":null}),
            ),
            (
                "account.disconnect",
                reqwest::Method::DELETE,
                "/accounts/test",
                json!({"handle":"test"}),
            ),
        ]
        .into_iter();
        let (request, jti) = loop {
            let (name, method, path, input) = requests.next().unwrap();
            let envelope = admin_envelope(&client, &base, &bearer, name, &input).await?;
            let request = client
                .request(method, format!("{base}{path}"))
                .header("Authorization", &bearer)
                .header("x-signet-owner-proof", consent_header(&key, &envelope))
                .json(&input);
            if name == action {
                break (request, envelope["jti"].as_str().unwrap().to_owned());
            }
            let first: Value = request
                .try_clone()
                .unwrap()
                .send()
                .await?
                .error_for_status()?
                .json()
                .await?;
            let replay: Value = request.send().await?.error_for_status()?.json().await?;
            assert!(first["receipt"].is_string());
            assert_eq!(first["receipt"], replay["receipt"]);
            assert!(!marker.try_exists()?);
        };
        let path = p.dir.path().join("wallet.age");
        let before = std::fs::read(&path)?;
        // A deferred constraint fails COMMIT only after the vault was persisted.
        sqlx::raw_sql("CREATE TABLE fault_parent(id INTEGER PRIMARY KEY);
            CREATE TABLE fault_child(id INTEGER REFERENCES fault_parent(id) DEFERRABLE INITIALLY DEFERRED);
            CREATE TRIGGER fail_disconnect AFTER INSERT ON decision_receipts
            BEGIN INSERT INTO fault_child VALUES(1); END;").execute(&db).await?;
        let result = request.send().await?;
        assert_eq!(result.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert!(result.text().await?.contains("reset-owner"));
        assert!(marker.try_exists()?);
        assert_ne!(before, std::fs::read(&path)?);
        let receipts: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM decision_receipts WHERE jti=?")
                .bind(jti)
                .fetch_one(&db)
                .await?;
        assert_eq!(receipts, 0);
        let revoked: i64 = sqlx::query_scalar("SELECT revoked FROM grants WHERE id='standing'")
            .fetch_one(&db)
            .await?;
        assert_eq!(revoked, 0);
        assert!(
            p.service
                .store
                .verify_dispatch("step", "test")
                .await
                .unwrap_err()
                .to_string()
                .contains("interrupted account change")
        );
        sqlx::query("DROP TRIGGER fail_disconnect")
            .execute(&db)
            .await?;
        db.close().await;
        drop(client);
        let _ = shutdown.send(());
        server.await?;
        drop(p.service);
        let dir = p.dir.path();
        assert!(
            runtime::open(dir, pass(), None)
                .await
                .err()
                .unwrap()
                .to_string()
                .contains("reset-owner")
        );
        assert!(
            transfer::export(dir, &dir.join("backup"), &pass(), false)
                .await
                .is_err()
        );
        assert!(runtime::reset_owner(dir, pass(), "{}").await.is_err());
        assert!(marker.try_exists()?);
        let report = runtime::reset_owner(dir, pass(), &owner_key_input(&owner_key())).await?;
        assert_eq!(report["interrupted_account_change"], true);
        assert_eq!(report["invalidated"]["revoked_grants"], 1);
        assert!(!marker.try_exists()?);
        let reopened = runtime::open(dir, pass(), None).await?;
        assert!(reopened.is_protected().await?);
        assert_eq!(
            reopened.list_accounts().await.is_empty(),
            action == "account.disconnect"
        );
        Ok(())
    }

    #[tokio::test]
    async fn class_c_mutations_require_owner_signature() -> Result<()> {
        let key = owner_key();
        let p = protected_wallet(&key).await?;
        let generation = p.generation;
        let bearer = format!("Bearer {}", p.service.owner_token);
        let (base, client, _, _shutdown, _server) = spawn_closable(p.service.clone()).await?;

        // Class A reads stay available to the local session.
        let status = client
            .get(format!("{base}/wallet"))
            .header("Authorization", &bearer)
            .send()
            .await?
            .status();
        assert_eq!(status, StatusCode::OK);

        // Class C without any consent proof fails closed.
        let body = json!({"label":"edge"});
        let denied = client
            .post(format!("{base}/bridge-tokens"))
            .header("Authorization", &bearer)
            .json(&body)
            .send()
            .await?;
        assert_eq!(denied.status(), StatusCode::UNAUTHORIZED);

        // Consent binds the semantic action and canonical input.
        let envelope = admin_envelope(&client, &base, &bearer, "bridge_token.issue", &body).await?;
        let consent = consent_header(&key, &envelope);
        let issued: Value = client
            .post(format!("{base}/bridge-tokens"))
            .header("Authorization", &bearer)
            .header("x-signet-owner-proof", consent.clone())
            .json(&body)
            .send()
            .await?
            .json()
            .await?;
        assert!(issued["token_id"].is_string(), "{issued}");

        // A different body under the same proof fails the digest binding.
        let other = client
            .post(format!("{base}/bridge-tokens"))
            .header("Authorization", &bearer)
            .header("x-signet-owner-proof", consent.clone())
            .json(&json!({"label":"other"}))
            .send()
            .await?;
        assert_eq!(other.status(), StatusCode::UNAUTHORIZED);

        // Identical retry recovers the original receipt.
        let replay = client
            .post(format!("{base}/bridge-tokens"))
            .header("Authorization", &bearer)
            .header("x-signet-owner-proof", consent.clone())
            .json(&body)
            .send()
            .await?;
        let recovered: Value = replay.json().await?;
        assert_eq!(recovered["receipt"], issued["receipt"]);
        assert!(recovered.get("token").is_none());
        let claims = B64.decode(
            issued["receipt"]
                .as_str()
                .unwrap()
                .split('.')
                .nth(1)
                .unwrap(),
        )?;
        assert!(!String::from_utf8(claims)?.contains(issued["token"].as_str().unwrap()));
        assert!(issued["receipt"].is_string());

        // Pack installation (Class C) is blocked without consent.
        let pack = client
            .post(format!("{base}/packs"))
            .header("Authorization", &bearer)
            .json(&json!({"bundle":{"index":{},"operations":[]}}))
            .send()
            .await?;
        assert_eq!(pack.status(), StatusCode::UNAUTHORIZED);

        // Status surface confirms protection.
        let status: Value = client
            .get(format!("{base}/owner"))
            .header("Authorization", &bearer)
            .send()
            .await?
            .json()
            .await?;
        assert_eq!(status["protected"], json!(true));
        assert_eq!(status["generation"], json!(generation));
        Ok(())
    }

    #[tokio::test]
    async fn protected_confirmation_requires_owner_signature() -> Result<()> {
        let key = owner_key();
        let p = protected_wallet(&key).await?;
        let bearer = format!("Bearer {}", p.service.owner_token);
        let (base, client, _, _shutdown, _server) = spawn_closable(p.service.clone()).await?;
        let change = json!({"policy":{"policy_id":"p34","source":"forbid(principal,action,resource) when { context.cost.amount > 5000 };","enabled":true}});

        let prepared: Value = client
            .post(format!("{base}/authorization/prepare"))
            .header("Authorization", &bearer)
            .json(&change)
            .send()
            .await?
            .json()
            .await?;
        let review_digest = prepared["review_digest"].as_str().unwrap().to_owned();
        let challenge = prepared["authorization_challenge"]
            .as_object()
            .unwrap()
            .clone();

        // Confirmation without independent consent fails closed.
        let rejected = client
            .post(format!("{base}/authorization/confirm"))
            .header("Authorization", &bearer)
            .json(&json!({"change":change,"review_digest":review_digest,"acknowledgements":{}}))
            .send()
            .await?;
        assert_eq!(rejected.status(), StatusCode::UNAUTHORIZED);
        let confirm = |body: &Value| {
            client
                .post(format!("{base}/authorization/confirm"))
                .header("Authorization", &bearer)
                .json(body)
                .send()
        };
        let mut envelope = Value::Object(challenge.into_iter().collect());
        envelope["approver_id"] = json!("owner");
        envelope["jti"] = json!(identity::nonce());
        let mut request =
            json!({"change":change,"review_digest":review_digest,"acknowledgements":{}});
        // Signing with a different key or for a different audience cannot
        // consume the real owner's challenge.
        for (field, value) in [
            ("wallet_scid", json!("other")),
            ("generation", json!(p.generation + 1)),
            ("type", json!(OWNER_ADMIN)),
            ("acknowledgements", json!({"0":["budget_max"]})),
            ("exp", json!(identity::now() - 1)),
            ("challenge", json!(identity::nonce())),
        ] {
            let mut changed = envelope.clone();
            changed[field] = value;
            request["proof"] = json!({"jws":owner_sign(&key,CONFIRM,&changed)});
            let status = confirm(&request).await?.status();
            assert!(
                matches!(status, StatusCode::UNAUTHORIZED | StatusCode::CONFLICT),
                "{field}: {status}"
            );
        }
        request["proof"] = json!({"jws":owner_sign(&owner_key(),CONFIRM,&envelope)});
        assert_eq!(confirm(&request).await?.status(), StatusCode::UNAUTHORIZED);
        request["proof"] = json!({"jws":owner_sign(&key,CONFIRM,&envelope)});
        let confirmed: Value = confirm(&request).await?.error_for_status()?.json().await?;
        assert!(confirmed["receipt"].is_string(), "{confirmed}");
        let retry: Value = confirm(&request).await?.error_for_status()?.json().await?;
        assert_eq!(retry["recovered"], true);
        assert_eq!(retry["receipt"], confirmed["receipt"]);
        request["change"]["policy"]["enabled"] = json!(false);
        assert_eq!(confirm(&request).await?.status(), StatusCode::CONFLICT);

        // Prepare a real deletion and supply the exact typed confirmation.
        // Only the independent owner proof is missing.
        let change = json!({"delete":"p34"});
        let review: Value = client
            .post(format!("{base}/authorization/prepare"))
            .header("Authorization", &bearer)
            .json(&change)
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;
        let unsigned = json!({"change":change,"review_digest":review["review_digest"],
                "confirm_delete":change["delete"],"acknowledgements":review["required_acknowledgements"]});
        assert_eq!(
            confirm(&unsigned).await?.status(),
            StatusCode::UNAUTHORIZED,
            "{review}"
        );
        let policies: Value = client
            .get(format!("{base}/policies"))
            .header("Authorization", &bearer)
            .send()
            .await?
            .json()
            .await?;
        assert_eq!(policies["policies"][0]["enabled"], true, "{policies}");
        Ok(())
    }

    #[tokio::test]
    async fn offline_recovery_invalidates_derived_authority() -> Result<()> {
        let first = owner_key();
        let p = protected_wallet(&first).await?;
        let generation = p.generation;
        let bearer = format!("Bearer {}", p.service.owner_token);
        let (base, client, _, shutdown, server) = spawn_closable(p.service.clone()).await?;

        // Enroll a delegated approver with owner consent.
        let approver = owner_key();
        let approver_body = json!({
            "approver_id":"duty-approver","profile":"ed25519",
            "public_key_jwk":{"kty":"OKP","crv":"Ed25519",
                "x":B64.encode(approver.verifying_key().as_bytes())},
            "allowed_actions":["approve","deny","revoke"]
        });
        let approver_envelope =
            admin_envelope(&client, &base, &bearer, "approver.enroll", &approver_body).await?;
        let status = client
            .post(format!("{base}/approvers"))
            .header("Authorization", &bearer)
            .header(
                "x-signet-owner-proof",
                consent_header(&first, &approver_envelope),
            )
            .json(&approver_body)
            .send()
            .await?;
        assert_eq!(status.status(), StatusCode::CREATED);

        // Issue a bridge token with owner consent.
        let token_body = json!({"label":"ops"});
        let token_envelope =
            admin_envelope(&client, &base, &bearer, "bridge_token.issue", &token_body).await?;
        let status = client
            .post(format!("{base}/bridge-tokens"))
            .header("Authorization", &bearer)
            .header(
                "x-signet-owner-proof",
                consent_header(&first, &token_envelope),
            )
            .json(&token_body)
            .send()
            .await?;
        assert_eq!(status.status(), StatusCode::CREATED);

        let db = pending_authority(&p).await?;
        let expiry = identity::now() + 3600;
        sqlx::query("INSERT INTO tasks(id,context_id,iss,request_id,canonical_request_digest,wallet_scid,state,action,payload_json,grant_id,agent_version,expires_at,created_at,updated_at,artifact_expires_at)
            VALUES('issued','ctx','agent','issued','digest',?,?,'invoke','{}','standing','1',?,unixepoch(),unixepoch(),?)")
            .bind(p.service.store.wallet_scid()).bind(STATE_COMPLETED).bind(expiry).bind(expiry).execute(&db).await?;
        db.close().await;
        let old_session = bearer;
        // Stop the API server and release the single-writer lock.
        drop(client);
        let _ = shutdown.send(());
        let _ = server.await;
        drop(p.service);
        let dir = p.dir;

        // Offline recovery with a replacement key.
        let second = owner_key();
        let status =
            signet_core::runtime::reset_owner(dir.path(), pass(), &owner_key_input(&second))
                .await?;
        assert_eq!(status["generation"], json!(generation + 1));

        let service = runtime::open(dir.path(), pass(), None).await?;
        let (base, client, _, shutdown, _server) = spawn_closable(service.clone()).await?;
        let bearer = format!("Bearer {}", service.owner_token);

        assert_eq!(
            client
                .get(format!("{base}/wallet"))
                .header("Authorization", old_session)
                .send()
                .await?
                .status(),
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            status["residual_exposure"]["artifact_exposure_until"],
            expiry
        );
        assert_eq!(
            service.store.get_task("issued").await?.unwrap().state,
            STATE_COMPLETED
        );
        assert_eq!(status["invalidated"]["revoked_grants"], 1);
        assert_eq!(status["invalidated"]["canceled_pending_tasks"], 2);
        for id in ["jit", "step"] {
            assert_eq!(
                service.store.get_task(id).await?.unwrap().state,
                STATE_CANCELED
            );
        }
        // Delegated authority did not survive recovery.
        let approvers: Value = client
            .get(format!("{base}/approvers"))
            .header("Authorization", &bearer)
            .send()
            .await?
            .json()
            .await?;
        assert_eq!(approvers["approvers"].as_array().unwrap().len(), 1);
        assert!(
            approvers["approvers"]
                .as_array()
                .unwrap()
                .iter()
                .all(|a| a["revoked_at"].is_i64())
        );
        let tokens: Value = client
            .get(format!("{base}/bridge-tokens"))
            .header("Authorization", &bearer)
            .send()
            .await?
            .json()
            .await?;
        assert_eq!(tokens["bridge_tokens"].as_array().unwrap().len(), 1);
        assert!(
            tokens["bridge_tokens"]
                .as_array()
                .unwrap()
                .iter()
                .all(|t| t["revoked_at"].is_i64())
        );

        let new_body = json!({"label":"new"});
        let new_envelope =
            admin_envelope(&client, &base, &bearer, "bridge_token.issue", &new_body).await?;
        for (key, env, body) in [
            (&first, &token_envelope, &token_body),
            (&first, &new_envelope, &new_body),
        ] {
            let rejected = client
                .post(format!("{base}/bridge-tokens"))
                .header("Authorization", &bearer)
                .header("x-signet-owner-proof", consent_header(key, env))
                .json(body)
                .send()
                .await?;
            assert!(rejected.status().is_client_error());
        }
        let issued = client
            .post(format!("{base}/bridge-tokens"))
            .header("Authorization", &bearer)
            .header(
                "x-signet-owner-proof",
                consent_header(&second, &new_envelope),
            )
            .json(&new_body)
            .send()
            .await?;
        assert_eq!(issued.status(), StatusCode::CREATED);
        let _ = shutdown.send(());
        Ok(())
    }

    #[tokio::test]
    async fn vault_binding_fails_closed_on_tampering() -> Result<()> {
        let key = owner_key();
        let p = protected_wallet(&key).await?;
        // Strip protection directly in the unencrypted policy database.
        let pool = sqlx::SqlitePool::connect(&format!(
            "sqlite://{}?mode=rw",
            p.dir.path().join("policy.sqlite").display()
        ))
        .await?;
        sqlx::query("UPDATE ownership SET value='0' WHERE key='protected'")
            .execute(&pool)
            .await?;
        pool.close().await;
        assert!(p.service.is_protected().await.is_err());
        drop(p.service);
        let result = runtime::open(p.dir.path(), pass(), None).await;
        assert!(result.is_err(), "tampered ownership must fail closed");
        Ok(())
    }

    #[tokio::test]
    async fn passkey_owner_checks_origin_and_user_verification() -> Result<()> {
        use p256::ecdsa::{Signature, SigningKey as P256};
        let signing = P256::from_slice(&[4; 32])?;
        let point = signing.verifying_key().to_sec1_point(false);
        let public = point.as_bytes();
        let cose = format!(
            "a5010203262001215820{}225820{}",
            hex::encode(&public[1..33]),
            hex::encode(&public[33..])
        );
        let origin = "http://localhost:8092";
        let mut doc = json!({"profile":"webauthn","public_key_cose":B64.encode(hex::decode(cose)?),
            "rp_id":"localhost","origins":[origin],"require_uv":true});
        let assertion = |env: &Value, origin: &str, flags: u8| -> Result<Value> {
            let client = json!({"challenge":B64.encode(identity::sha256_bytes(&identity::canonical_json_bytes(env)?)),
                "type":"webauthn.get","origin":origin,"crossOrigin":false}).to_string();
            let mut bytes = identity::sha256_bytes(b"localhost").to_vec();
            bytes.extend([flags, 0, 0, 0, 0]);
            let auth = B64.encode(&bytes);
            bytes.extend(identity::sha256_bytes(client.as_bytes()));
            let sig: Signature = signing.sign(&bytes);
            Ok(
                json!({"envelope":env,"client_data_json":B64.encode(client),"authenticator_data":auth,
                "signature":B64.encode(sig.to_der().as_bytes())}),
            )
        };
        doc["proof"] = assertion(
            &json!({"type":"signet.owner.enroll.v1","key":doc}),
            origin,
            5,
        )?;
        let home = tempdir()?;
        let dir = home.path().join("wallet");
        init_empty_wallet_dir(&dir, "https://wallet.example", false).await?;
        runtime::enroll_initial_owner(&dir, pass(), &doc.to_string()).await?;
        let service = runtime::open(&dir, pass(), None).await?;
        let bearer = format!("Bearer {}", service.owner_token);
        let (base, client, _, _shutdown, _server) = spawn_closable(service).await?;
        let body = json!({"label":"passkey"});
        let env = admin_envelope(&client, &base, &bearer, "bridge_token.issue", &body).await?;
        for (host, flags, expected) in [
            ("http://127.0.0.1:8092", 5, false),
            ("http://localhost:8093", 5, false),
            (origin, 1, false),
            (origin, 4, false),
            (origin, 5, true),
        ] {
            let result = client
                .post(format!("{base}/bridge-tokens"))
                .header("Authorization", &bearer)
                .header(
                    "x-signet-owner-proof",
                    assertion(&env, host, flags)?.to_string(),
                )
                .json(&body)
                .send()
                .await?;
            assert_eq!(result.status().is_success(), expected);
        }
        Ok(())
    }

    #[tokio::test]
    async fn protected_transfer_preserves_owner_and_forgets_pending_consent() -> Result<()> {
        let signer = owner_key();
        let p = protected_wallet(&signer).await?;
        let bearer = format!("Bearer {}", p.service.owner_token);
        let (base, client, _, shutdown, server) = spawn_closable(p.service.clone()).await?;
        let body = json!({"label":"source"});
        let old = admin_envelope(&client, &base, &bearer, "bridge_token.issue", &body).await?;
        drop(client);
        let _ = shutdown.send(());
        server.await?;
        drop(p.service);
        let home = tempdir()?;
        for handoff in [false, true] {
            let archive = home.path().join(format!("{handoff}.signet"));
            let target = home.path().join(format!("restored-{handoff}"));
            transfer::export(p.dir.path(), &archive, &pass(), handoff).await?;
            transfer::restore(&target, &archive, &pass(), handoff).await?;
            let mut vault = Vault::open(&target.join("wallet.age"), &pass())?;
            let key = vault.identity.as_mut().unwrap();
            let scid = key.scid()?;
            if handoff {
                key.update_endpoint_or_domain(
                    None,
                    Some("https://new-box.example/a2a"),
                    true,
                    None,
                )
                .await?;
                key.update_endpoint_or_domain(
                    Some("https://new-home.example"),
                    Some("https://new-home.example/a2a"),
                    true,
                    None,
                )
                .await?;
                assert_eq!(key.scid()?, scid);
                transfer::private_write(&target.join("did.jsonl"), key.history.as_bytes(), true)?;
                vault.save(&target.join("wallet.age"), &pass(), false)?;
            }
            let service = runtime::open(&target, pass(), None).await?;
            assert!(service.is_protected().await?);
            let token = format!("Bearer {}", service.owner_token);
            let (base, client, _, _shutdown, _server) = spawn_closable(service).await?;
            let fresh = admin_envelope(&client, &base, &token, "bridge_token.issue", &body).await?;
            for (envelope, ok) in [(&old, false), (&fresh, true)] {
                let res = client
                    .post(format!("{base}/bridge-tokens"))
                    .header("Authorization", &token)
                    .header("x-signet-owner-proof", consent_header(&signer, envelope))
                    .json(&body)
                    .send()
                    .await?;
                assert_eq!(res.status().is_success(), ok);
            }
        }
        assert!(runtime::open(p.dir.path(), pass(), None).await.is_err());
        Ok(())
    }
}

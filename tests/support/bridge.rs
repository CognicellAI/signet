use super::*;
use reqwest::Method;

async fn token(w: &PolicyWallet) -> Result<Value> {
    Ok(w.owner_request(Method::POST, "/bridge-tokens")
        .json(&json!({"label":"test bridge"}))
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?)
}

fn request(w: &PolicyWallet, key: &str, method: Method, path: &str) -> reqwest::RequestBuilder {
    w.client
        .request(method, format!("{}{path}", w.owner))
        .bearer_auth(key)
}

#[tokio::test]
async fn bridge_is_revocable_and_never_gets_admin_or_an_artifact() -> Result<()> {
    let w = PolicyWallet::open(EgressClient::hardened()?).await?;
    let issued = token(&w).await?;
    let key = issued["token"].as_str().unwrap();
    let metadata = w
        .owner_request(Method::GET, "/bridge-tokens")
        .send()
        .await?
        .error_for_status()?
        .text()
        .await?;
    assert!(!metadata.contains(key) && metadata.contains("test bridge"));
    for (method, path) in [
        (Method::GET, "/accounts"),
        (Method::POST, "/oauth/start"),
        (Method::GET, "/policies"),
        (Method::GET, "/packs"),
        (Method::POST, "/packs"),
        (Method::GET, "/operations/id/inspection"),
        (Method::PUT, "/agents/id/operation-listings"),
        (Method::POST, "/policies/simulate"),
        (Method::POST, "/authorization/describe"),
        (Method::POST, "/authorization/validate"),
        (Method::POST, "/authorization/prepare"),
        (Method::PUT, "/settings"),
        (Method::POST, "/connect/inspect"),
        (Method::POST, "/authorization/confirm"),
        (Method::POST, "/agents/id/disconnect"),
        (Method::GET, "/agents/id/operation-listings"),
        (Method::GET, "/bridge-tokens"),
        (Method::GET, "/metrics"),
        (Method::GET, "/grants/id/revisions"),
    ] {
        assert_eq!(
            request(&w, key, method, path).send().await?.status(),
            StatusCode::FORBIDDEN,
            "{path}"
        );
    }
    let g = w.grant("report", false).await?;
    let (_, response) = w.invoke("bounded", &g, "report").await?;
    let task = &response["result"]["task"];
    assert!(task.to_string().contains("X-Amz-Signature"), "{task}");
    let task_path = format!("/tasks/{}", task["id"].as_str().unwrap());
    for path in [
        "/wallet",
        "/agents",
        "/tasks",
        &task_path,
        "/grants",
        "/events/recent",
        "/events/decisions",
    ] {
        let body = request(&w, key, Method::GET, path)
            .send()
            .await?
            .error_for_status()?
            .text()
            .await?;
        for forbidden in [
            "credential_handle",
            "payload",
            "X-Amz-",
            "\"artifact\"",
            "private-test-signing-key",
            "AKIAEXAMPLE",
            "public_base_url",
        ] {
            assert!(!body.contains(forbidden), "{path} disclosed {forbidden}");
        }
    }
    let recent = request(&w, key, Method::GET, "/events/decisions")
        .send()
        .await?
        .error_for_status()?
        .json::<Value>()
        .await?;
    let d = &recent["decisions"][0];
    assert_eq!(d["grant_id"], g);
    assert_eq!(d["grant_revision"], 1);
    assert_eq!(d["verdict"], "allow");
    assert_eq!(d.as_object().unwrap().len(), 10);
    for field in ["request_ref", "decision_ref"] {
        assert_eq!(d[field].as_str().unwrap().len(), 64);
    }
    assert!(!recent.to_string().contains("bounded"));
    let path = format!("/bridge-tokens/{}", issued["token_id"].as_str().unwrap());
    w.owner_request(Method::DELETE, &path)
        .send()
        .await?
        .error_for_status()?;
    assert_eq!(
        request(&w, key, Method::GET, "/wallet")
            .send()
            .await?
            .status(),
        StatusCode::UNAUTHORIZED
    );
    Ok(())
}

fn verify(w: &PolicyWallet, compact: &str, typ: &str) -> Result<Value> {
    let (header, body) = identity::inspect::<Value>(compact)?;
    let history =
        identity::validate_history(&w.service.store.wallet_did(), &w.service.current_history())?;
    identity::verify(compact, &header, typ, &history)?;
    assert_eq!(body["type"], typ);
    assert_eq!(body["wallet_scid"], w.service.store.wallet_scid());
    assert_eq!(
        body["wallet_version_id"],
        history.projection(identity::now())?.version_id
    );
    Ok(body)
}
async fn view(w: &PolicyWallet, key: &str, path: &str) -> Result<Value> {
    Ok(request(w, key, Method::GET, path)
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?)
}
async fn pending(w: &PolicyWallet, key: &str, g: &str, rid: &str) -> Result<(String, Value)> {
    let (_, response) = w.invoke(rid, g, "report").await?;
    let task = &response["result"]["task"];
    assert_eq!(task["status"]["state"], STATE_AUTH_REQUIRED, "{task}");
    let path = format!("/tasks/{}", task["id"].as_str().unwrap());
    let row = view(w, key, &path).await?;
    assert_eq!(row["approval_current"], true, "{row}");
    let compact = row["approval_request_jws"].as_str().unwrap();
    let review = verify(w, compact, "signet.approval.request.v1")?;
    assert_eq!(review["approval_summary"]["key"], "report");
    assert_eq!(review["grant_id"], g);
    assert_eq!(review["task_id"], task["id"]);
    assert_eq!(B64.decode(review["challenge"].as_str().unwrap())?.len(), 32);
    assert_eq!(
        view(w, &w.service.owner_token, &path).await?["approval_request_jws"],
        compact
    );
    Ok((path, review))
}
#[tokio::test]
async fn bridge_review_is_wallet_signed_and_tracks_policy() -> Result<()> {
    let w = PolicyWallet::open(EgressClient::hardened()?).await?;
    let issued = token(&w).await?;
    let key = issued["token"].as_str().unwrap();
    let g = w.grant("report", true).await?;
    let (path, review) = pending(&w, key, &g, "pending").await?;
    let (_, next) = pending(&w, key, &g, "pending-again").await?;
    assert_ne!(review["challenge"], next["challenge"]);
    w.save("maintenance", DENY).await?.error_for_status()?;
    let stale = view(&w, key, &path).await?;
    assert_eq!(stale["approval_current"], false);
    assert!(stale["approval_request_jws"].is_null());
    Ok(())
}

use ed25519_dalek::{Signer, SigningKey};
fn approver(signing: &SigningKey) -> Value {
    json!({"approver_id":"finance","profile":"ed25519",
      "public_key_jwk":{"kty":"OKP","crv":"Ed25519","x":B64.encode(signing.verifying_key().to_bytes())},
      "allowed_actions":["approve","deny","revoke"],"scope":null})
}
fn sign(signing: &SigningKey, claims: &Value, alg: &str) -> Value {
    let protected = json!({"alg":alg,"kid":claims["approver_id"],"typ":claims["type"]});
    let input = format!(
        "{}.{}",
        B64.encode(protected.to_string()),
        B64.encode(claims.to_string())
    );
    let signature = signing.sign(input.as_bytes());
    json!({"jws":format!("{input}.{}",B64.encode(signature.to_bytes()))})
}
async fn enroll(w: &PolicyWallet, profile: Value) -> Result<()> {
    w.owner_request(Method::POST, "/approvers")
        .json(&profile)
        .send()
        .await?
        .error_for_status()?;
    Ok(())
}
#[tokio::test]
async fn bridge_approver_enrollment_is_local_and_scope_is_closed() -> Result<()> {
    let w = PolicyWallet::open(EgressClient::hardened()?).await?;
    let issued = token(&w).await?;
    let key = issued["token"].as_str().unwrap();
    let profile = approver(&SigningKey::from_bytes(&[19; 32]));
    assert_eq!(
        request(&w, key, Method::POST, "/approvers")
            .json(&profile)
            .send()
            .await?
            .status(),
        StatusCode::FORBIDDEN
    );
    for (field, value) in [
        ("scope", json!({"op":"test"})),
        ("allowed_actions", json!(["create"])),
        ("profile", json!("none")),
    ] {
        let mut bad = profile.clone();
        bad[field] = value;
        assert!(enroll(&w, bad).await.is_err());
    }
    enroll(&w, profile.clone()).await?;
    assert_eq!(
        view(&w, &w.service.owner_token, "/approvers").await?["approvers"][0]["approver_id"],
        "finance"
    );
    w.owner_request(Method::DELETE, "/approvers/finance")
        .send()
        .await?
        .error_for_status()?;
    assert!(enroll(&w, profile).await.is_err());
    Ok(())
}

fn decision(r: &Value, action: &str) -> Value {
    json!({"type":"signet.task.decision.v1","wallet_scid":r["wallet_scid"],"wallet_did":r["wallet_did"],
       "task_id":r["task_id"],"grant_id":r["grant_id"],"review_id":r["review_id"],
       "challenge":r["challenge"],"request_digest":r["request_digest"],"summary_sha256":r["summary_sha256"],
       "decision":action,"approver_id":"finance","jti":identity::nonce(),"iat":r["iat"],"exp":r["exp"]})
}
async fn submit(
    w: &PolicyWallet,
    key: &str,
    path: &str,
    proof: &Value,
) -> Result<reqwest::Response> {
    Ok(request(w, key, Method::POST, path)
        .json(proof)
        .send()
        .await?)
}
#[tokio::test]
async fn bridge_signed_step_up_binds_task_scope_and_receipt() -> Result<()> {
    let w = PolicyWallet::open(EgressClient::hardened()?).await?;
    let issued = token(&w).await?;
    let key = issued["token"].as_str().unwrap();
    let signing = SigningKey::from_bytes(&[28; 32]);
    let mut profile = approver(&signing);
    profile["allowed_actions"] = json!(["approve"]);
    enroll(&w, profile).await?;
    let g = w.grant("report", true).await?;
    let (task, r) = pending(&w, key, &g, "step-up").await?;
    let approval = decision(&r, "approve");
    let path = format!("{task}/approve");
    let signed = sign(&signing, &approval, "EdDSA");
    for bad in [
        json!({}),
        sign(&signing, &approval, "none"),
        sign(&SigningKey::from_bytes(&[31; 32]), &approval, "EdDSA"),
    ] {
        assert_eq!(
            submit(&w, key, &path, &bad).await?.status(),
            StatusCode::FORBIDDEN
        );
    }
    for (name, value) in [
        ("task_id", json!("different")),
        ("grant_id", json!("different")),
        ("challenge", json!("stale")),
        ("wallet_scid", json!("other")),
        ("wallet_did", json!("other")),
        ("summary_sha256", json!("00")),
        ("request_digest", json!("wrong")),
        ("review_id", json!("other")),
        ("decision", json!("deny")),
        ("exp", json!(identity::now() - 1)),
        ("iat", json!(identity::now() + 301)),
        ("limit_calls", json!(90)),
        ("jit_grant", json!({})),
    ] {
        let mut bad = approval.clone();
        bad[name] = value;
        assert_eq!(
            submit(&w, key, &path, &sign(&signing, &bad, "EdDSA"))
                .await?
                .status(),
            StatusCode::FORBIDDEN,
            "{name}"
        );
    }
    let deny = sign(&signing, &decision(&r, "deny"), "EdDSA");
    assert_eq!(
        submit(&w, key, &format!("{task}/deny"), &deny)
            .await?
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(w.counts(&g).await?, 0);
    let response = submit(&w, key, &path, &signed)
        .await?
        .error_for_status()?
        .json::<Value>()
        .await?;
    assert_eq!(response["task_state"], STATE_COMPLETED);
    assert!(!response.to_string().contains("X-Amz-"));
    let receipt = verify(
        &w,
        response["receipt"].as_str().unwrap(),
        "signet.decision.receipt.v1",
    )?;
    assert_eq!(receipt["decision_jti"], approval["jti"]);
    assert_eq!(receipt["action"], "task.approved");
    assert_eq!(receipt["review_id"], r["review_id"]);
    assert_eq!(receipt["task_id"], r["task_id"]);
    assert_eq!(receipt["outcome_unknown"], false);
    assert_eq!(
        submit(&w, key, &path, &signed)
            .await?
            .json::<Value>()
            .await?,
        response
    );
    let mut changed = approval.clone();
    changed["challenge"] = json!("different");
    assert_eq!(
        submit(&w, key, &path, &sign(&signing, &changed, "EdDSA"))
            .await?
            .status(),
        StatusCode::CONFLICT
    );
    assert_eq!(w.counts(&g).await?, 1);
    w.owner_request(Method::DELETE, "/approvers/finance")
        .send()
        .await?
        .error_for_status()?;
    assert_eq!(
        submit(&w, key, &path, &signed).await?.status(),
        StatusCode::FORBIDDEN
    );
    Ok(())
}

async fn revocation(w: &PolicyWallet, key: &str, g: &str) -> Result<Value> {
    let info = view(w, key, "/wallet").await?;
    let now = identity::now();
    Ok(
        json!({"type":"signet.grant.revoke.v1","grant_id":g,"wallet_did":info["wallet_did"],
        "wallet_scid":info["wallet_scid"],"wallet_epoch":info["wallet_epoch"],"approver_id":"finance",
        "iat":now,"exp":now+300,"jti":identity::nonce()}),
    )
}

async fn restart(w: &mut PolicyWallet, dir: &Path) -> Result<()> {
    w.service.release_instance_lock();
    w.service = runtime::open_with_config(
        dir,
        pass(),
        RuntimeConfig {
            history_dir: Some(w._dir.path().into()),
            ..Default::default()
        },
    )
    .await?;
    w.owner = format!(
        "http://{}/api/v1",
        spawn_owner_api(w.service.clone()).await?
    );
    w.peer = format!("http://{}", spawn_public_a2a(w.service.clone()).await?);
    Ok(())
}

#[tokio::test]
async fn bridge_revocation_exposure_and_restart_recovery() -> Result<()> {
    let mut w = PolicyWallet::open(EgressClient::hardened()?).await?;
    let wd = w._dir.path().join("wallet");
    let issued = token(&w).await?;
    let key = issued["token"].as_str().unwrap();
    let signing = SigningKey::from_bytes(&[7; 32]);
    enroll(&w, approver(&signing)).await?;
    let g = w.grant("report", true).await?;
    let (path, r) = pending(&w, key, &g, "first").await?;
    let approval = sign(&signing, &decision(&r, "approve"), "EdDSA");
    let url = format!("{path}/approve");
    let response = submit(&w, key, &url, &approval)
        .await?
        .error_for_status()?
        .json::<Value>()
        .await?;
    let revoke_url = format!("/grants/{g}/revoke");
    let revoke = sign(&signing, &revocation(&w, key, &g).await?, "EdDSA");
    let revoked = submit(&w, key, &revoke_url, &revoke)
        .await?
        .error_for_status()?
        .json::<Value>()
        .await?;
    assert_eq!(revoked["status"], "revoked");
    let claims = verify(
        &w,
        revoked["receipt"].as_str().unwrap(),
        "signet.decision.receipt.v1",
    )?;
    assert_eq!(claims["action"], "grant.revoked");
    assert_eq!(
        claims["artifact_exposure_until"],
        revoked["artifact_exposure_until"]
    );
    assert!(claims["artifact_exposure_until"].as_i64().unwrap() > identity::now());
    restart(&mut w, &wd).await?;
    assert_eq!(
        submit(&w, key, &url, &approval)
            .await?
            .error_for_status()?
            .json::<Value>()
            .await?,
        response
    );
    assert_eq!(
        submit(&w, key, &revoke_url, &revoke)
            .await?
            .error_for_status()?
            .json::<Value>()
            .await?,
        revoked
    );
    let again = sign(&signing, &revocation(&w, key, &g).await?, "EdDSA");
    let already = submit(&w, key, &revoke_url, &again)
        .await?
        .error_for_status()?
        .json::<Value>()
        .await?;
    assert_eq!(already["status"], "already_revoked");
    assert_eq!(already["revoked_at"], revoked["revoked_at"]);
    let missing = sign(&signing, &revocation(&w, key, "absent").await?, "EdDSA");
    assert_eq!(
        submit(&w, key, "/grants/absent/revoke", &missing)
            .await?
            .status(),
        StatusCode::NOT_FOUND
    );
    assert_eq!(w.counts(&g).await?, 1);
    assert_eq!(
        w.invoke("after", &g, "report").await?.0,
        StatusCode::FORBIDDEN
    );
    Ok(())
}

#[tokio::test]
async fn bridge_passkey_verifies_the_exact_ceremony_before_denial() -> Result<()> {
    use p256::ecdsa::signature::Signer as _;
    use p256::ecdsa::{Signature, SigningKey as P256};
    let w = PolicyWallet::open(EgressClient::hardened()?).await?;
    let issued = token(&w).await?;
    let key = issued["token"].as_str().unwrap();
    let g = w.grant("report", true).await?;
    let (task, r) = pending(&w, key, &g, "passkey").await?;
    let path = format!("{task}/deny");
    let signing = P256::from_slice(&[4; 32])?;
    let point = signing.verifying_key().to_sec1_point(false);
    let public = point.as_bytes();
    let cose = format!(
        "a5010203262001215820{}225820{}",
        hex::encode(&public[1..33]),
        hex::encode(&public[33..])
    );
    enroll(&w,json!({"approver_id":"finance","profile":"webauthn","public_key_cose":B64.encode(hex::decode(cose)?),
        "rp_id":"merchant.example","origins":["https://merchant.example"],"require_uv":true,
        "allowed_actions":["deny"],"scope":null})).await?;
    let envelope = decision(&r, "deny");
    let assertion = |origin: &str, rp: &str, flags: u8, kind: &str| -> Result<Value> {
        let client=json!({"challenge":B64.encode(identity::sha256_bytes(&identity::canonical_json_bytes(&envelope)?)),
            "type":kind,"origin":origin,"crossOrigin":false}).to_string();
        let mut data = identity::sha256_bytes(rp.as_bytes()).to_vec();
        data.extend([flags, 0, 0, 0, 0]);
        let auth = B64.encode(&data);
        data.extend(identity::sha256_bytes(client.as_bytes()));
        let sig: Signature = signing.sign(&data);
        Ok(
            json!({"envelope":envelope,"client_data_json":B64.encode(client),"authenticator_data":auth,
            "signature":B64.encode(sig.to_der().as_bytes())}),
        )
    };
    let origin = "https://merchant.example";
    let rp = "merchant.example";
    let kind = "webauthn.get";
    let good = assertion(origin, rp, 5, kind)?;
    let mut tampered = good.clone();
    tampered["envelope"]["jti"] = json!(identity::nonce());
    for bad in [
        tampered,
        assertion("https://elsewhere.example", rp, 5, kind)?,
        assertion(origin, "another.example", 5, kind)?,
        assertion(origin, rp, 1, kind)?,
        assertion(origin, rp, 4, kind)?,
        assertion(origin, rp, 5, "webauthn.create")?,
    ] {
        assert_eq!(
            submit(&w, key, &path, &bad).await?.status(),
            StatusCode::FORBIDDEN
        );
    }
    let denied = submit(&w, key, &path, &good)
        .await?
        .error_for_status()?
        .json::<Value>()
        .await?;
    assert_eq!(denied["task_state"], STATE_REJECTED);
    assert_eq!(
        verify(
            &w,
            denied["receipt"].as_str().unwrap(),
            "signet.decision.receipt.v1"
        )?["action"],
        "task.denied"
    );
    assert_eq!(w.counts(&g).await?, 0);
    Ok(())
}

async fn move_identity(dir: &Path, domain: Option<&str>) -> Result<()> {
    let path = dir.join("wallet.age");
    let mut vault = Vault::open(&path, &pass())?;
    let identity = vault.identity.as_mut().unwrap();
    identity
        .update_endpoint_or_domain(domain, Some("https://new-host.example/a2a"), true, None)
        .await?;
    transfer::private_write(&dir.join("did.jsonl"), identity.history.as_bytes(), true)?;
    vault.save(&path, &pass(), false)?;
    Ok(())
}

#[tokio::test]
async fn bridge_move_keeps_evidence_but_fences_transport_and_queued_consent() -> Result<()> {
    let mut w = PolicyWallet::open(EgressClient::hardened()?).await?;
    let root = w._dir.path().to_path_buf();
    let wd = root.join("wallet");
    let issued = token(&w).await?;
    let key = issued["token"].as_str().unwrap();
    let signing = SigningKey::from_bytes(&[44; 32]);
    enroll(&w, approver(&signing)).await?;
    let g = w.grant("report", true).await?;
    let (first, r) = pending(&w, key, &g, "before").await?;
    let approve = format!("{first}/approve");
    let proof = sign(&signing, &decision(&r, "approve"), "EdDSA");
    let response = submit(&w, key, &approve, &proof)
        .await?
        .error_for_status()?
        .json::<Value>()
        .await?;
    let (second, queued) = pending(&w, key, &g, "queued").await?;
    let pending_proof = sign(&signing, &decision(&queued, "approve"), "EdDSA");
    let stale = sign(&signing, &revocation(&w, key, &g).await?, "EdDSA");
    let revoke = format!("/grants/{g}/revoke");
    let backup = root.join("backup.signet");
    let handoff = root.join("handoff.signet");
    let moved = root.join("moved");
    let restored = root.join("restored");
    let old_did = w.service.store.wallet_did();
    let old_scid = w.service.store.wallet_scid();
    w.service.release_instance_lock();
    transfer::export(&wd, &backup, &pass(), false).await?;
    transfer::export(&wd, &handoff, &pass(), true).await?;
    assert!(runtime::open(&wd, pass(), None).await.is_err());
    assert_eq!(
        request(&w, key, Method::GET, "/wallet")
            .send()
            .await?
            .status(),
        StatusCode::UNAUTHORIZED
    );
    transfer::restore(&restored, &backup, &pass(), false).await?;
    restart(&mut w, &restored).await?;
    assert!(w.service.list_grants().await?.iter().all(|g| g.revoked));
    assert_eq!(
        request(&w, key, Method::GET, "/wallet")
            .send()
            .await?
            .status(),
        StatusCode::UNAUTHORIZED
    );
    let temporary = token(&w).await?;
    assert_eq!(
        submit(&w, temporary["token"].as_str().unwrap(), &approve, &proof)
            .await?
            .error_for_status()?
            .json::<Value>()
            .await?,
        response
    );
    transfer::restore(&moved, &handoff, &pass(), true).await?;
    let mut previous = key.to_owned();
    for domain in [None, Some("https://renamed.example")] {
        w.service.release_instance_lock();
        move_identity(&moved, domain).await?;
        restart(&mut w, &moved).await?;
        assert_eq!(w.service.store.wallet_scid(), old_scid);
        assert_eq!(w.service.store.wallet_did() == old_did, domain.is_none());
        assert_eq!(
            request(&w, &previous, Method::GET, "/wallet")
                .send()
                .await?
                .status(),
            StatusCode::UNAUTHORIZED
        );
        let new = token(&w).await?;
        let current = new["token"].as_str().unwrap();
        assert_eq!(
            submit(&w, current, &approve, &proof)
                .await?
                .error_for_status()?
                .json::<Value>()
                .await?,
            response
        );
        assert_eq!(
            submit(&w, current, &revoke, &stale).await?.status(),
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            submit(&w, current, &format!("{second}/approve"), &pending_proof)
                .await?
                .status(),
            StatusCode::FORBIDDEN
        );
        assert_eq!(w.counts(&g).await?, 1);
        assert!(!w.service.list_grants().await?[0].revoked);
        previous = current.into();
    }
    let fresh = sign(&signing, &revocation(&w, &previous, &g).await?, "EdDSA");
    submit(&w, &previous, &revoke, &fresh)
        .await?
        .error_for_status()?;
    Ok(())
}

// Stop the entire serving runtime after the provider received the write,
// before it can reply. Recover through normal wallet startup and HTTP only.
#[test]
fn bridge_interrupted_write_recovers_unknown_once() -> Result<()> {
    interrupted_write(false)
}

#[test]
fn owner_interrupted_write_recovers_without_relay() -> Result<()> {
    interrupted_write(true)
}

fn interrupted_write(owner: bool) -> Result<()> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let writes = Arc::new(AtomicUsize::new(0));
    let (mut w,token,url,proof,grant)=runtime.block_on(async {
        let listener=tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let egress=EgressClient::loopback_for_test(&format!("http://{}",listener.local_addr()?))?;
        let dispatched=Arc::new(Notify::new());
        let app=Router::new()
            .route("/v1/charges/{id}",get(||async {Json(json!({"id":"ch_test","amount":10000,"currency":"usd","amount_refunded":0}))}))
            .route("/v1/refunds",post({
                let writes=writes.clone();
                let wake=dispatched.clone();
                move ||async move{
                    writes.fetch_add(1,Ordering::SeqCst);
                    wake.notify_one();
                    std::future::pending::<StatusCode>().await
                }
            }));
        tokio::spawn(async move{axum::serve(listener,app).await});
        let w=PolicyWallet::open(egress).await?;
        w.service.connect_account("payments".into(),Credential::HttpAuth {provider:"stripe".into(),origin:"https://api.stripe.com".into(),network:None,auth:Box::new(signet_core::http_auth::HttpAuthScheme::Bearer { token:zeroize::Zeroizing::new("sk_test_mock_key_12345".into())
         })}).await?;
        let grant=w.service.create_grant(&NewGrant{agent_did:w.agent.did.clone(),op:STRIPE_REFUND.into(),
            target:json!({"charge":"ch_test","currency":"usd","max_amount_cents":10000}),
            credential_handle:"payments".into(),pinned_kid:None,limit_calls:Some(2),
            budget_max:Some(5000),step_up:true,approval_ttl:300,expires_at:Some(identity::now()+600),attachments:vec![]}).await?;
        let issued=token(&w).await?;
        let key=issued["token"].as_str().unwrap();
        let signing=SigningKey::from_bytes(&[81;32]);
        enroll(&w,approver(&signing)).await?;
        let (_,rpc)=w.rpc("SendMessage","payment",json!({"message":{"messageId":"payment","role":"ROLE_USER",
            "parts":[{"data":{"wallet_did":w.service.store.wallet_did(),"request_id":"payment","action":"invoke",
              "op":STRIPE_REFUND,"grant_id":grant.id,"args":{"charge":"ch_test","amount_cents":4000,"currency":"usd"}}}]}})).await?;
        let path=format!("/tasks/{}",rpc["result"]["task"]["id"].as_str().unwrap());
        let row=view(&w,key,&path).await?;
        let review=verify(&w,row["approval_request_jws"].as_str().unwrap(),"signet.approval.request.v1")?;
        assert_eq!(review["approval_summary"]["amount_cents"],4000);
        let proof=sign(&signing,&decision(&review,"approve"),"EdDSA");
        let url=format!("{path}/approve");
        let attempt=if owner {
            request(&w,&w.service.owner_token,Method::POST,&url).json(&json!({}))
        } else {
            request(&w,key,Method::POST,&url).json(&proof)
        };
        tokio::spawn(attempt.send());
        tokio::time::timeout(std::time::Duration::from_secs(10),dispatched.notified()).await?;
        Ok::<_,anyhow::Error>((w,key.to_owned(),url,proof,grant.id))
    })?;
    drop(runtime);
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(async {
            let dir = w._dir.path().join("wallet");
            w.client = reqwest::Client::new();
            restart(&mut w, &dir).await?;
            // A local owner must be able to retrieve evidence before any relay retry.
            let local = view(
                &w,
                &w.service.owner_token,
                url.strip_suffix("/approve").unwrap(),
            )
            .await?;
            let receipt = verify(
                &w,
                local["receipt"].as_str().unwrap(),
                "signet.decision.receipt.v1",
            )?;
            assert_eq!(receipt["task_state"], "TASK_STATE_FAILED");
            assert_eq!(receipt["outcome_unknown"], true);
            assert_eq!(w.counts(&grant).await?, 1);
            assert_eq!(w.service.list_grants().await?[0].budget_spent, 4000);
            if owner {
                assert_eq!(receipt["approver_id"], "local");
            } else {
                let first = submit(&w, &token, &url, &proof)
                    .await?
                    .error_for_status()?
                    .json::<Value>()
                    .await?;
                assert_eq!(local["receipt"], first["receipt"]);
                assert_eq!(
                    submit(&w, &token, &url, &proof)
                        .await?
                        .error_for_status()?
                        .json::<Value>()
                        .await?,
                    first
                );
            }
            assert_eq!(writes.load(Ordering::SeqCst), 1);
            Ok(())
        })
}

#[tokio::test]
async fn bridge_stream_stops_on_revocation() -> Result<()> {
    let w = PolicyWallet::open(EgressClient::hardened()?).await?;
    let issued = token(&w).await?;
    let key = issued["token"].as_str().unwrap();
    let mut stream = request(&w, key, Method::GET, "/events")
        .send()
        .await?
        .error_for_status()?;
    let grant = w.grant("private-object", true).await?;
    let (_, task) = w.invoke("event-one", &grant, "private-object").await?;
    let wait = std::time::Duration::from_secs(5);
    let bytes = tokio::time::timeout(wait, stream.chunk()).await??.unwrap();
    let event = std::str::from_utf8(&bytes)?;
    assert!(event.contains(task["result"]["task"]["id"].as_str().unwrap()));
    assert!(!event.contains("private-object") && !event.contains("summary"));
    w.owner_request(
        Method::DELETE,
        &format!("/bridge-tokens/{}", issued["token_id"].as_str().unwrap()),
    )
    .send()
    .await?
    .error_for_status()?;
    let (_, second) = w.invoke("event-two", &grant, "private-object").await?;
    assert_eq!(
        second["result"]["task"]["status"]["state"],
        STATE_AUTH_REQUIRED
    );
    assert!(tokio::time::timeout(wait, stream.chunk()).await??.is_none());
    let replacement = token(&w).await?;
    view(&w, replacement["token"].as_str().unwrap(), "/wallet").await?;
    Ok(())
}

#[tokio::test]
async fn authorization_confirmation_requires_its_own_scope_and_recovers_once() -> Result<()> {
    let mut w = PolicyWallet::open(EgressClient::hardened()?).await?;
    let signing = SigningKey::from_bytes(&[97; 32]);
    // Delegated approvers cannot enroll owner-only actions or the reserved "owner" id.
    for (id, actions) in [
        ("finance", json!(["authorization.confirm"])),
        ("finance", json!(["owner.admin"])),
        ("finance", json!(["owner.replace"])),
        ("owner", json!(["approve"])),
    ] {
        let mut bad = approver(&signing);
        bad["approver_id"] = json!(id);
        bad["allowed_actions"] = actions;
        assert_eq!(
            w.owner_request(Method::POST, "/approvers")
                .json(&bad)
                .send()
                .await?
                .status(),
            StatusCode::BAD_REQUEST
        );
    }
    // Enroll the task approver after recovery so the scope test uses a live key.
    let task_signer = SigningKey::from_bytes(&[98; 32]);
    let wallet_dir = w._dir.path().join("wallet");
    w.service.release_instance_lock();
    let x = B64.encode(signing.verifying_key().as_bytes());
    let mut doc = json!({"profile":"ed25519","public_key_jwk":{"kty":"OKP","crv":"Ed25519","x":x}});
    let typ = "signet.owner.enroll.v1";
    let header = B64.encode(json!({"alg":"EdDSA","typ":typ,"kid":"owner"}).to_string());
    let body = B64.encode(json!({"type":typ,"key":doc}).to_string());
    let sig = signing.sign(format!("{header}.{body}").as_bytes());
    doc["proof"] = json!({"jws":format!("{header}.{body}.{}",B64.encode(sig.to_bytes()))});
    let owner_doc = doc.to_string();
    let status = signet_core::runtime::reset_owner(&wallet_dir, pass(), &owner_doc).await?;
    assert_eq!(status["protected"], json!(true));
    w.service = runtime::open_with_config(
        &wallet_dir,
        pass(),
        RuntimeConfig {
            egress: EgressClient::hardened()?,
            visibility: Some(signet_core::policy::CardVisibility::Minimal),
            history_dir: Some(w._dir.path().into()),
            ..Default::default()
        },
    )
    .await?;
    w.peer = format!("http://{}", spawn_public_a2a(w.service.clone()).await?);
    w.owner = format!(
        "http://{}/api/v1",
        spawn_owner_api(w.service.clone()).await?
    );

    let delegated = approver(&task_signer);
    let challenge: Value = w
        .owner_request(Method::POST, "/owner/challenge")
        .json(&json!({"action":"approver.enroll","input":delegated}))
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    let mut enrollment = challenge["challenge"].clone();
    enrollment["approver_id"] = json!("owner");
    enrollment["jti"] = json!("enroll-finance");
    w.owner_request(Method::POST, "/approvers")
        .header(
            "x-signet-owner-proof",
            sign(&signing, &enrollment, "EdDSA").to_string(),
        )
        .json(&delegated)
        .send()
        .await?
        .error_for_status()?;
    let draft = json!({"kind":"grant","agent_did":w.agent.did,"credential_handle":"s3","operation":PRESIGN_GET,"target":{"bucket":"test-bucket","key":"weekly.pdf"},"calls":3,"seconds":600,"step_up":true,"attachments":[]});
    let draft: Value = w
        .owner_request(Method::POST, "/authorization/draft")
        .json(&draft)
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    // Issue a bridge token with Owner Key consent; bridge still cannot touch authorization routes.
    let challenge_res: Value = w
        .owner_request(Method::POST, "/owner/challenge")
        .json(&json!({"action":"bridge_token.issue","input":{"label":"test bridge"}}))
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    let mut b_env = challenge_res["challenge"].clone();
    b_env["approver_id"] = json!("owner");
    b_env["jti"] = json!("bridge-issue-1");
    let b_header = serde_json::to_string(&sign(&signing, &b_env, "EdDSA"))?;
    let bridge: Value = w
        .owner_request(Method::POST, "/bridge-tokens")
        .header("x-signet-owner-proof", b_header)
        .json(&json!({"label":"test bridge"}))
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    for path in [
        "/authorization/draft",
        "/authorization/prepare",
        "/authorization/confirm",
    ] {
        assert_eq!(
            request(&w, bridge["token"].as_str().unwrap(), Method::POST, path)
                .json(&json!({}))
                .send()
                .await?
                .status(),
            StatusCode::FORBIDDEN
        );
    }
    let change = &draft["change"];
    let plan: Value = w
        .owner_request(Method::POST, "/authorization/prepare")
        .json(change)
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    let mut envelope = plan["authorization_challenge"].clone();
    envelope["approver_id"] = json!("owner");
    envelope["jti"] = json!("authorization-33");
    let mut confirm = json!({"change":change,"review_digest":plan["review_digest"],"acknowledgements":plan["required_acknowledgements"]});
    let post = |input: &Value| {
        w.owner_request(Method::POST, "/authorization/confirm")
            .json(input)
    };
    // Unsigned confirmation fails closed (401).
    assert_eq!(
        post(&confirm).send().await?.status(),
        StatusCode::UNAUTHORIZED
    );
    // Delegated task approver cannot confirm authorization.
    let mut task_env = envelope.clone();
    task_env["approver_id"] = json!("finance");
    confirm["proof"] = sign(&task_signer, &task_env, "EdDSA");
    assert_eq!(
        post(&confirm).send().await?.status(),
        StatusCode::UNAUTHORIZED
    );
    for (field, value) in [
        ("type", json!("signet.task.decision.v1")),
        ("wallet_scid", json!("other")),
        ("prior_snapshot_digest", json!("wrong")),
        ("exp", json!(1)),
        ("acknowledgements", json!({"0":["no_expiry"]})),
    ] {
        let mut bad = envelope.clone();
        bad[field] = value;
        confirm["proof"] = sign(&signing, &bad, "EdDSA");
        assert!(!post(&confirm).send().await?.status().is_success());
    }
    confirm["proof"] = sign(&signing, &envelope, "EdDSA");
    let first: Value = post(&confirm)
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    let second: Value = post(&confirm)
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    assert!(first["receipt"].is_string());
    assert_eq!(first["receipt"], second["receipt"]);
    assert_eq!(second["recovered"], true);
    confirm["change"]["grant"]["limit_calls"] = json!(4);
    assert!(!post(&confirm).send().await?.status().is_success());
    let grants = w.service.list_grants().await?;
    assert_eq!(grants.len(), 1);
    let replacement = json!({"handle":"s3","credential":{"type":"sigv4","provider":"s3","service":"s3","region":"us-east-1","endpoint":"https://s3.us-east-1.amazonaws.com","access_key":"test","secret_key":"replacement"}});
    assert_eq!(
        w.owner_request(Method::POST, "/accounts")
            .json(&replacement)
            .send()
            .await?
            .status(),
        StatusCode::UNAUTHORIZED
    );
    protected_step_up(
        &w,
        &grants[0].id,
        bridge["token"].as_str().unwrap(),
        &task_signer,
    )
    .await?;
    protected_grant_request(&w, &signing, &task_signer).await
}

async fn protected_grant_request(
    w: &PolicyWallet,
    owner: &SigningKey,
    delegate: &SigningKey,
) -> Result<()> {
    let result = w.proposed("protected-request", "request_grant").await?;
    let task = &result["result"]["task"];
    assert_eq!(task["status"]["state"], STATE_AUTH_REQUIRED, "{result}");
    let id = task["id"].as_str().unwrap();
    let pending = w.service.store.get_task(id).await?.unwrap();
    let approval = TaskApproval {
        credential_handle: Some("s3".into()),
        limit_calls: Some(1),
        ..Default::default()
    }
    .reviewed(&pending, identity::now(), vec![])?;
    let path = format!("/tasks/{id}/approve");
    let request = || w.owner_request(Method::POST, &path).json(&approval);
    assert_eq!(request().send().await?.status(), StatusCode::UNAUTHORIZED);
    let challenge: Value = w
        .owner_request(Method::POST, "/owner/challenge")
        .json(&json!({"action":"task.approve_jit","input":{"task_id":id,"approval":approval}}))
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    let mut envelope = challenge["challenge"].clone();
    envelope["jti"] = json!(identity::nonce());
    envelope["approver_id"] = json!("finance");
    let proof = sign(delegate, &envelope, "EdDSA").to_string();
    assert_eq!(
        request()
            .header("x-signet-owner-proof", proof)
            .send()
            .await?
            .status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(w.service.list_grants().await?.len(), 1);
    envelope["approver_id"] = json!("owner");
    let proof = sign(owner, &envelope, "EdDSA").to_string();
    let signed = || request().header("x-signet-owner-proof", &proof).send();
    let first: Value = signed().await?.error_for_status()?.json().await?;
    assert_eq!(first["state"], STATE_COMPLETED);
    assert!(first["receipt"].is_string());
    let retry: Value = signed().await?.error_for_status()?.json().await?;
    assert_eq!(first["receipt"], retry["receipt"]);
    let mut altered = json!(approval);
    altered["limit_calls"] = json!(2);
    assert_eq!(
        w.owner_request(Method::POST, &path)
            .header("x-signet-owner-proof", &proof)
            .json(&altered)
            .send()
            .await?
            .status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(w.service.list_grants().await?.len(), 2);
    Ok(())
}

async fn protected_step_up(
    w: &PolicyWallet,
    grant: &str,
    token: &str,
    task_signer: &SigningKey,
) -> Result<()> {
    // The caller can request execution, but possession of the owner session
    // cannot satisfy a real standing-grant step-up, even with a delegate enrolled.
    let (_, result) = w.invoke("protected-step", grant, "weekly.pdf").await?;
    let task = &result["result"]["task"];
    assert_eq!(task["status"]["state"], STATE_AUTH_REQUIRED, "{result}");
    let id = task["id"].as_str().unwrap();
    let approve = format!("/tasks/{id}/approve");
    assert_eq!(
        w.owner_request(Method::POST, &approve)
            .json(&json!({}))
            .send()
            .await?
            .status(),
        StatusCode::UNAUTHORIZED
    );
    assert!(
        w.service
            .approve_task(id, Default::default())
            .await
            .is_err()
    );
    assert_eq!(
        w.service.store.get_task(id).await?.unwrap().state,
        STATE_AUTH_REQUIRED
    );
    assert_eq!(w.service.list_grants().await?[0].used_calls, 0);
    let row = view(w, token, &format!("/tasks/{id}")).await?;
    let review = verify(
        w,
        row["approval_request_jws"].as_str().unwrap(),
        "signet.approval.request.v1",
    )?;
    let proof = sign(task_signer, &decision(&review, "approve"), "EdDSA").to_string();
    let signed = |body: Value| {
        w.owner_request(Method::POST, &approve)
            .header("x-signet-owner-proof", &proof)
            .json(&body)
            .send()
    };
    assert_eq!(
        signed(json!({"limit_calls":2})).await?.status(),
        StatusCode::BAD_REQUEST
    );
    let completed: Value = signed(json!({})).await?.error_for_status()?.json().await?;
    assert_eq!(completed["state"], STATE_COMPLETED, "{completed}");
    assert!(completed["receipt"].is_string());
    let retry: Value = signed(json!({})).await?.error_for_status()?.json().await?;
    assert_eq!(retry["receipt"], completed["receipt"]);
    assert_eq!(
        signed(json!({"limit_calls":2})).await?.status(),
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        w.owner_request(Method::POST, &approve)
            .json(&json!({}))
            .send()
            .await?
            .status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(w.service.list_grants().await?[0].used_calls, 1);
    Ok(())
}

#[tokio::test]
async fn guided_refund_matrix() -> Result<()> {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let writes = Arc::new(AtomicUsize::new(0));
    let spent = Arc::new(AtomicUsize::new(0));
    let total = spent.clone();
    let sum = spent.clone();
    let posts = writes.clone();
    let server=Router::new().route("/v1/charges/{id}",get(move ||async move{
    Json(json!({"id":"ch_guided","amount_refunded":total.load(Ordering::SeqCst),"currency":"usd","amount":10000}))
 })).route("/v1/refunds",post(move |axum::Form(form):axum::Form<std::collections::HashMap<String,String>>|async move{
    let n=posts.fetch_add(1,Ordering::SeqCst)+1;
    sum.fetch_add(form["amount"].parse::<usize>().unwrap(),Ordering::SeqCst);
    Json(json!({"id":format!("re_guided{n}"),"status":"succeeded","currency":"usd","amount":form["amount"].parse::<usize>().unwrap(),"charge":"ch_guided"}))
 }));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let w = PolicyWallet::open(EgressClient::loopback_for_test(&format!(
        "http://{}",
        listener.local_addr()?
    ))?)
    .await?;
    let serving = tokio::spawn(async move { axum::serve(listener, server).await });
    let account = json!({"handle":"sandbox","credential":{"type":"http_auth","provider":"stripe","origin":"https://api.stripe.com","auth":{"scheme":"bearer","token":"fixture_only"}}});
    w.owner_request(Method::POST, "/accounts")
        .json(&account)
        .send()
        .await?
        .error_for_status()?;
    let accounts: Value = w
        .owner_request(Method::GET, "/accounts")
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    assert!(
        accounts["accounts"]
            .as_array()
            .unwrap()
            .iter()
            .all(|a| a.get("verification").is_none())
    );
    assert_eq!(
        w.owner_request(Method::POST, "/accounts/sandbox/verify")
            .json(&json!({}))
            .send()
            .await?
            .status(),
        StatusCode::NOT_FOUND
    );
    let target = json!({"currency":"usd","max_amount_cents":7500,"charge":"ch_guided"});
    let mut pins = vec![];
    for (name, review, value) in [("ask", true, "25.00"), ("cap", false, "50.00")] {
        let draft:Value=w.owner_request(Method::POST,"/authorization/draft").json(&json!({"kind":"threshold","operation":STRIPE_REFUND,"target":target,"value":value,"policy_id":name,"revision":"1","review":review})).send().await?.error_for_status()?.json().await?;
        w.reviewed(draft["change"].clone())
            .await?
            .error_for_status()?;
        pins.push(json!({"policy_id":name,"policy_revision":"1"}));
    }
    let draft:Value=w.owner_request(Method::POST,"/authorization/draft").json(&json!({"kind":"grant","operation":STRIPE_REFUND,"target":target,"credential_handle":"sandbox","agent_did":w.agent.did,"calls":3,"seconds":1800,"budget":"75.00","step_up":false,"attachments":pins})).send().await?.error_for_status()?.json().await?;
    let issued: Value = w
        .reviewed(draft["change"].clone())
        .await?
        .error_for_status()?
        .json()
        .await?;
    let id = &issued["issued"]["id"];
    // Owner denial at both inclusive step-up boundaries must leave all limits intact.
    for (amount, charge, currency, pending) in [
        (2501, "ch_guided", "usd", true),
        (5000, "ch_guided", "usd", true),
        (5001, "ch_guided", "usd", false),
        (100, "ch_other", "usd", false),
        (100, "ch_guided", "eur", false),
    ] {
        let req = identity::nonce();
        let message = json!({"message":{"messageId":req,"role":"ROLE_USER","parts":[{"data":{
            "wallet_did":w.service.store.wallet_did(),"request_id":req,"action":"invoke",
            "op":STRIPE_REFUND,"grant_id":id,"args":{"charge":charge,"currency":currency,"amount_cents":amount}
        }}]}});
        let (status, r) = w.rpc("SendMessage", &req, message).await?;
        if pending {
            let task = &r["result"]["task"];
            assert_eq!(task["status"]["state"], STATE_AUTH_REQUIRED, "{r}");
            w.service.deny_task(task["id"].as_str().unwrap()).await?;
        } else {
            assert_eq!(status, StatusCode::FORBIDDEN, "{r}");
        }
        assert_eq!(writes.load(Ordering::SeqCst), 0);
    }
    for (amount, expected, calls, cents) in [
        (5100, "deny", 0, 0),
        (2500, "auto", 1, 2500),
        (3000, "ask", 2, 5500),
        (2100, "deny", 2, 5500),
        (2000, "auto", 3, 7500),
    ] {
        let req = identity::nonce();
        let (status,r)=w.rpc("SendMessage",&req,json!({"message":{"messageId":req,"role":"ROLE_USER","parts":[{"data":{"wallet_did":w.service.store.wallet_did(),"request_id":req,"action":"invoke","op":STRIPE_REFUND,"grant_id":id,"args":{"charge":"ch_guided","currency":"usd","amount_cents":amount}}}]}})).await?;
        let t = &r["result"]["task"];
        match expected {
            "deny" => assert_eq!(status, StatusCode::FORBIDDEN, "{r}"),
            "ask" => {
                assert_eq!(t["status"]["state"], STATE_AUTH_REQUIRED, "{r}");
                assert_eq!(writes.load(Ordering::SeqCst), 1);
                w.service
                    .approve_task(t["id"].as_str().unwrap(), TaskApproval::default())
                    .await?;
            }
            _ => assert_eq!(t["status"]["state"], STATE_COMPLETED, "{r}"),
        }
        assert_eq!(writes.load(Ordering::SeqCst), calls, "{r}");
        assert_eq!(spent.load(Ordering::SeqCst), cents);
        let stored = w
            .service
            .list_grants()
            .await?
            .into_iter()
            .find(|g| g.id == id.as_str().unwrap())
            .unwrap();
        assert_eq!(
            (stored.used_calls, stored.budget_spent),
            (calls as i64, cents as i64)
        );
    }
    serving.abort();
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn bridge_listener_denies_owner_and_admin_even_with_valid_credentials() -> Result<()> {
    let w = PolicyWallet::open(EgressClient::hardened()?).await?;
    let issued = token(&w).await?;
    let key = issued["token"].as_str().unwrap();
    let dir = tempfile::tempdir_in("/tmp")?;
    let path = dir.path().join("bridge.sock");
    let listener = tokio::net::UnixListener::bind(&path)?;
    let router = signet_core::owner::bridge_router(w.service.clone(), "127.0.0.1:8091".parse()?);
    let server = tokio::spawn(async move { axum::serve(listener, router).await });
    let client = reqwest::Client::builder()
        .no_proxy()
        .unix_socket(path)
        .build()?;
    for (path, token, expected) in [
        ("wallet", key, 200),
        ("wallet", w.service.owner_token.as_str(), 403),
        ("wallet", "brg_unknown", 401),
        ("bridge-tokens", key, 403),
        ("accounts", key, 403),
        ("policies", key, 403),
    ] {
        let response = client
            .get(format!("http://127.0.0.1:8091/api/v1/{path}"))
            .bearer_auth(token)
            .send()
            .await?;
        assert_eq!(response.status().as_u16(), expected, "{path}");
    }
    let revoke = format!("/bridge-tokens/{}", issued["token_id"].as_str().unwrap());
    w.owner_request(Method::DELETE, &revoke)
        .send()
        .await?
        .error_for_status()?;
    let response = client
        .get("http://127.0.0.1:8091/api/v1/wallet")
        .bearer_auth(key)
        .send()
        .await?;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    server.abort();
    Ok(())
}

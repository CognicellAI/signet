use super::*;
use axum::{http::HeaderMap, response::IntoResponse};
use signet_core::telemetry::RecentEventsFilter;
use tokio::sync::Notify;

const ALLOW: &str = r#"forbid(principal,action,resource) when { context.phase == "never" };"#;
const DENY: &str = r#"@reason("maintenance") forbid(principal,action,resource);"#;

struct PolicyWallet {
    _dir: tempfile::TempDir,
    service: Arc<WalletService>,
    agent: LocalIdentity,
    client: reqwest::Client,
    peer: String,
    owner: String,
}

impl PolicyWallet {
    async fn open(egress: EgressClient) -> Result<Self> {
        let dir = tempdir()?;
        let wallet_dir = dir.path().join("wallet");
        init_wallet_dir(&wallet_dir, "https://policy-wallet.example", false).await?;
        let agent = LocalIdentity::create("https://policy-agent.example", false).await?;
        write_mirror(dir.path(), &agent.did, &agent.history)?;
        let service = runtime::open_with_config(
            &wallet_dir,
            pass(),
            RuntimeConfig {
                egress,
                visibility: Some(signet_core::policy::CardVisibility::Minimal),
                history_dir: Some(dir.path().into()),
                ..Default::default()
            },
        )
        .await?;
        browser_connect(&service, &agent, "https://app.policy.example", "fixture").await?;
        service
            .connect_account(
                "s3".into(),
                Credential::Sigv4 {
                    provider: "s3".into(),
                    service: "s3".into(),
                    region: "us-east-1".into(),
                    endpoint: "https://s3.us-east-1.amazonaws.com".into(),
                    access_key: "AKIAEXAMPLE".into(),
                    secret_key: zeroize::Zeroizing::new("private-test-signing-key".into()),
                },
            )
            .await?;
        let peer = format!("http://{}", spawn_public_a2a(service.clone()).await?);
        let owner = format!("http://{}/api/v1", spawn_owner_api(service.clone()).await?);
        Ok(Self {
            _dir: dir,
            service,
            agent,
            client: reqwest::Client::new(),
            peer,
            owner,
        })
    }

    async fn grant(&self, key: &str, step_up: bool) -> Result<String> {
        let grant = self
            .service
            .create_grant(&NewGrant {
                attachments: vec![],
                agent_did: self.agent.did.clone(),
                pinned_kid: None,
                credential_handle: "s3".into(),
                op: PRESIGN_GET.into(),
                target: json!({"bucket":"test-bucket","key":key}),
                limit_calls: Some(20),
                budget_max: None,
                expires_at: Some(identity::now() + 600),
                step_up,
                approval_ttl: 300,
            })
            .await?;
        Ok(grant.id)
    }

    async fn rpc(&self, method: &str, id: &str, params: Value) -> Result<(StatusCode, Value)> {
        let raw = serde_json::to_vec(&json!({
            "jsonrpc":"2.0","id":id,"method":method,"params":params,
        }))?;
        let proof = sign_request_proof(
            &self.agent,
            &self.service.store.wallet_did(),
            &raw,
            REQUEST_PROOF_TYP,
        )
        .await?;
        let response = self
            .client
            .post(format!("{}/a2a", self.peer))
            .bearer_auth(proof)
            .header("content-type", "application/json")
            .body(raw)
            .send()
            .await?;
        Ok((response.status(), response.json().await?))
    }

    async fn invoke(&self, id: &str, grant_id: &str, key: &str) -> Result<(StatusCode, Value)> {
        self.rpc(
            "SendMessage",
            id,
            json!({"message":{
                "messageId":id,"role":"ROLE_USER","parts":[{"data":{
                    "wallet_did":self.service.store.wallet_did(),"request_id":id,"action":"invoke",
                    "op":PRESIGN_GET,"grant_id":grant_id,"args":{"bucket":"test-bucket","key":key},
                }}],
            }}),
        )
        .await
    }

    fn owner_request(&self, method: reqwest::Method, path: &str) -> reqwest::RequestBuilder {
        self.client
            .request(method, format!("{}{path}", self.owner))
            .bearer_auth(&self.service.owner_token)
    }

    async fn reviewed(&self, change: Value) -> Result<reqwest::Response> {
        let response = self
            .owner_request(reqwest::Method::POST, "/authorization/prepare")
            .json(&change)
            .send()
            .await?;
        if !response.status().is_success() {
            return Ok(response);
        }
        let review = response.json::<Value>().await?;
        Ok(self.owner_request(reqwest::Method::POST,"/authorization/confirm").json(&json!({"change":change,"review_digest":review["review_digest"],"confirm_delete":change["delete"]})).send().await?)
    }
    async fn save(&self, id: &str, source: &str) -> Result<reqwest::Response> {
        self.reviewed(json!({"policy":{"policy_id":id,"source":source,"enabled":true}}))
            .await
    }
    async fn publish(&self, id: &str, source: &str) -> Result<()> {
        self.reviewed(
            json!({"policy":{"policy_id":id,"policy_revision":"1","source":source,"enabled":true}}),
        )
        .await?
        .error_for_status()?;
        Ok(())
    }
    fn sample(&self, op: &str) -> Result<Value> {
        policy_cli_json(
            &self._dir.path().join("wallet"),
            &["policy", "sample", "--op", op],
        )
    }

    async fn settings(&self, settings: Value) -> Result<reqwest::Response> {
        Ok(self
            .owner_request(reqwest::Method::PUT, "/settings")
            .json(&settings)
            .send()
            .await?)
    }

    async fn counts(&self, grant_id: &str) -> Result<i64> {
        Ok(self
            .service
            .list_grants()
            .await?
            .into_iter()
            .find(|g| g.id == grant_id)
            .unwrap()
            .used_calls)
    }
}

#[tokio::test]
async fn cedar_decides_with_verified_context_and_reevaluates_owner_approval() -> Result<()> {
    let wallet = PolicyWallet::open(EgressClient::hardened()?).await?;
    let grant = wallet.grant("status", false).await?;
    let mandatory_grant = wallet.grant("approval", true).await?;
    assert_eq!(
        wallet
            .client
            .get(format!("{}/policies", wallet.owner))
            .send()
            .await?
            .status(),
        StatusCode::UNAUTHORIZED
    );
    for invalid in [
        "permit(principal,action,resource);",
        r#"@unknown("17") forbid(principal,action,resource);"#,
        r#"@effect("step_up") forbid(principal,action,resource);"#,
        r#"@effect("step_up") forbid(principal,action,resource) when { !context.approved_step_ups.contains("bad@1") || true };"#,
        r#"forbid(principal,action == Action::"s3.presign.get.v1",resource) when { context.args.buket == "x" };"#,
        r#"@max_artifact_ttl("0") permit(principal,action,resource);"#,
    ] {
        assert_eq!(
            wallet.save("bad", invalid).await?.status(),
            StatusCode::BAD_REQUEST,
            "{invalid}"
        );
    }
    let source = r#"forbid(principal,action,resource) unless {
        context.app_origin == "https://app.policy.example" &&
        context.wallet_labels.contains("environment=production") &&
        context.agent_labels.contains("role=reader") &&
        context.weekday_utc < 7 && context.hour_utc < 24
    };"#;
    wallet
        .publish(
            "review",
            r#"@effect("step_up") forbid(principal,action,resource)
        when { !context.approved_step_ups.contains("review@1") };"#,
        )
        .await?;
    wallet.publish("ttl",r#"@max_artifact_ttl("17") permit(principal,action == Action::"s3.presign.get.v1",resource);"#).await?;
    let saved = wallet
        .save("guardrail", source)
        .await?
        .error_for_status()?
        .json::<Value>()
        .await?;
    assert_eq!(
        saved["published"]["policy_revision"],
        identity::sha256_hex(source.as_bytes())
    );
    assert_eq!(
        wallet.invoke("context-denied", &grant, "status").await?.0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(wallet.counts(&grant).await?, 0);

    wallet
        .settings(json!({
            "wallet_labels":{"environment":"production"},
            "agent_labels":{(wallet.agent.did.clone()):{"role":"reader"}},
        }))
        .await?
        .error_for_status()?;
    let (status, pending) = wallet.invoke("policy-step-up", &grant, "status").await?;
    assert_eq!(status, StatusCode::OK, "{pending}");
    let task = &pending["result"]["task"];
    assert_eq!(task["status"]["state"], STATE_AUTH_REQUIRED);
    let task_id = task["id"].as_str().unwrap();
    let stored = wallet.service.store.get_task(task_id).await?.unwrap();
    assert!(stored.expires_at > stored.created_at);
    assert_eq!(wallet.counts(&grant).await?, 0);

    wallet.save("guardrail", DENY).await?.error_for_status()?;
    assert!(
        wallet
            .service
            .approve_task(task_id, serde_json::from_value(json!({}))?)
            .await
            .is_err()
    );
    assert_eq!(wallet.counts(&grant).await?, 0);
    wallet.save("guardrail", source).await?.error_for_status()?;
    assert_eq!(
        wallet.service.store.get_task(task_id).await?.unwrap().state,
        STATE_CANCELED
    );
    let (_, pending) = wallet.invoke("fresh", &grant, "status").await?;
    let task_id = pending["result"]["task"]["id"].as_str().unwrap();
    let confirm = || wallet.service.approve_task(task_id, Default::default());
    let (a, b) = tokio::join!(confirm(), confirm());
    assert_ne!(a.is_ok(), b.is_ok());
    assert_eq!(a.or(b)?.state, STATE_COMPLETED);
    let res = wallet
        .rpc("GetTask", "completed", json!({"id":task_id}))
        .await?
        .1;
    let url = res["result"]["artifacts"][0]["parts"][0]["data"]["presigned_url"]
        .as_str()
        .unwrap();
    assert!(url.contains("X-Amz-Expires=17"), "{url}");
    assert_eq!(wallet.counts(&grant).await?, 1);
    assert_eq!(
        wallet.invoke("fresh", &grant, "status").await?.1["result"]["task"]["id"],
        task_id
    );
    assert_eq!(wallet.counts(&grant).await?, 1);

    wallet.save("guardrail", ALLOW).await?.error_for_status()?;
    let (_, pending) = wallet
        .invoke("owner-step-up", &mandatory_grant, "approval")
        .await?;
    assert_eq!(
        pending["result"]["task"]["status"]["state"],
        STATE_AUTH_REQUIRED
    );
    let events = wallet.service.telemetry.recent_events(&RecentEventsFilter {
        category: Some("policy".into()),
        ..Default::default()
    });
    assert!(events.iter().any(|event| {
        event.audit.pdp_engine.as_deref() == Some("cedar")
            && event.audit.decision_id.is_some()
            && event
                .audit
                .obligations_applied
                .as_deref()
                .is_some_and(|values| values.contains("max_artifact_ttl"))
    }));
    let listed = wallet
        .owner_request(reqwest::Method::GET, "/policies")
        .send()
        .await?
        .error_for_status()?
        .json::<Value>()
        .await?;
    assert!(listed["policies"].as_array().unwrap().len() >= 3);
    wallet
        .reviewed(json!({"delete":"guardrail"}))
        .await?
        .error_for_status()?;
    assert!(
        wallet
            .service
            .store
            .list_policies()
            .await?
            .iter()
            .all(|p| p.policy_id != "guardrail")
    );
    Ok(())
}

#[derive(Default)]
struct AuthZenFixture {
    mode: AtomicUsize,
    evaluations: AtomicUsize,
    observed: Mutex<Vec<Value>>,
    waiting: Notify,
    release: Notify,
}

async fn evaluate_authzen(
    State(fixture): State<Arc<AuthZenFixture>>,
    headers: HeaderMap,
    Json(input): Json<Value>,
) -> impl IntoResponse {
    assert_eq!(headers["authorization"], "Bearer pdp-test-bearer");
    fixture.evaluations.fetch_add(1, Ordering::SeqCst);
    fixture.observed.lock().await.push(input.clone());
    let response = match fixture.mode.load(Ordering::SeqCst) {
        1 => json!({"decision":false}),
        2 if input["context"]["owner_approved"] != true => {
            json!({"decision":false,"context":{"signet_verdict":"step_up"}})
        }
        3 => {
            json!({"decision":true,"context":{"obligations":{"max_ttl_secs":23,"max_limit_calls":1}}})
        }
        4 => json!({"decision":true,"context":{"obligations":{"unknown":true}}}),
        9 => {
            tokio::time::sleep(Duration::from_millis(1100)).await;
            json!({"decision":true})
        }
        5 => {
            tokio::time::sleep(Duration::from_secs(3)).await;
            json!({"decision":true})
        }
        6 => {
            fixture.waiting.notify_one();
            fixture.release.notified().await;
            json!({"decision":true})
        }
        7 => return (HeaderMap::new(), Json(json!({"decision":true}))),
        8 => json!({"decision":true,"context":{"obligations":{"max_budget_amount":0}}}),
        _ => json!({"decision":true}),
    };
    let mut response_headers = HeaderMap::new();
    response_headers.insert("X-Request-ID", headers["X-Request-ID"].clone());
    (response_headers, Json(response))
}

async fn authzen_wallet() -> Result<(PolicyWallet, Arc<AuthZenFixture>)> {
    let fixture = Arc::new(AuthZenFixture::default());
    let router = Router::new()
        .route(
            "/.well-known/authzen-configuration",
            get(|| async {
                Json(json!({"policy_decision_point":"https://pdp.example",
                "access_evaluation_endpoint":"https://pdp.example/access/v1/evaluation"}))
            }),
        )
        .route("/access/v1/evaluation", post(evaluate_authzen))
        .with_state(fixture.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let base = format!("http://{}", listener.local_addr()?);
    tokio::spawn(async move {
        axum::serve(listener, router).await.unwrap();
    });
    let wallet = PolicyWallet::open(EgressClient::loopback_for_test(&base)?).await?;
    wallet
        .service
        .connect_account(
            "enterprise".into(),
            serde_json::from_value(json!({
                "type":"http_auth","provider":"authzen","origin":"https://pdp.example",
                "auth":{"scheme":"bearer","token":"pdp-test-bearer"},
            }))?,
        )
        .await?;
    wallet
        .settings(json!({
            "pdp_mode":"authzen","pdp_url":"https://pdp.example","pdp_discover":true,
            "pdp_credential_handle":"enterprise",
        }))
        .await?
        .error_for_status()?;
    Ok((wallet, fixture))
}

#[tokio::test]
async fn authzen_v1_conformance_fail_closed_narrowing_and_concurrent_reservation() -> Result<()> {
    let (wallet, fixture) = authzen_wallet().await?;
    let grant = wallet.grant("status", false).await?;
    let concurrent_grant = wallet.grant("concurrent", false).await?;

    let listing = format!("/agents/{}/operation-listings", wallet.agent.did);
    wallet
        .owner_request(reqwest::Method::PUT, &listing)
        .json(&json!({"operations":[PRESIGN_GET]}))
        .send()
        .await?
        .error_for_status()?;
    let (status, card) = wallet
        .rpc("GetExtendedAgentCard", "discover", json!({}))
        .await?;
    assert_eq!(status, StatusCode::OK, "{card}");
    assert_eq!(fixture.evaluations.load(Ordering::SeqCst), 0);

    for mode in [1, 2, 3, 4, 5, 7] {
        fixture.mode.store(mode, Ordering::SeqCst);
        let (status, result) = wallet
            .invoke(&format!("deny-{mode}"), &grant, "status")
            .await?;
        assert_eq!(status, StatusCode::FORBIDDEN, "{result}");
        assert_eq!(result["error"]["message"], "policy_denied");
    }
    assert_eq!(wallet.counts(&grant).await?, 0);
    fixture.mode.store(0, Ordering::SeqCst);
    let checks = fixture.evaluations.load(Ordering::SeqCst);
    assert_eq!(
        wallet.invoke("wrong-target", &grant, "other").await?.0,
        StatusCode::FORBIDDEN
    );
    let review = wallet.grant("pending", true).await?;
    let (_, pending) = wallet.invoke("local-review", &review, "pending").await?;
    assert_eq!(
        pending["result"]["task"]["status"]["state"],
        STATE_AUTH_REQUIRED
    );
    assert_eq!(fixture.evaluations.load(Ordering::SeqCst), checks);
    let task_id = pending["result"]["task"]["id"].as_str().unwrap();
    assert_eq!(
        wallet
            .service
            .approve_task(task_id, Default::default())
            .await?
            .state,
        STATE_COMPLETED
    );
    assert_eq!(wallet.counts(&review).await?, 1);
    wallet
        .publish(
            "once",
            "forbid(principal,action,resource) when { resource.used_calls >= 1 };",
        )
        .await?;
    wallet.publish("ttl",r#"@max_artifact_ttl("23") permit(principal,action == Action::"s3.presign.get.v1",resource);"#).await?;
    let (first, second) = tokio::join!(
        wallet.invoke("concurrent-a", &concurrent_grant, "concurrent"),
        wallet.invoke("concurrent-b", &concurrent_grant, "concurrent")
    );
    let results = [first?, second?];
    assert_eq!(
        results
            .iter()
            .filter(|r| r.0 == StatusCode::FORBIDDEN)
            .count(),
        1
    );
    let (_, allowed) = results.iter().find(|r| r.0 == StatusCode::OK).unwrap();
    let url = allowed["result"]["task"]["artifacts"][0]["parts"][0]["data"]["presigned_url"]
        .as_str()
        .unwrap();
    assert!(url.contains("X-Amz-Expires=23"));
    assert_eq!(wallet.counts(&concurrent_grant).await?, 1);
    wallet
        .service
        .connect_account(
            "stripe".into(),
            Credential::HttpAuth {
                provider: "stripe".into(),
                origin: "https://api.stripe.com".into(),
                network: None,
                auth: Box::new(signet_core::http_auth::HttpAuthScheme::Bearer {
                    token: zeroize::Zeroizing::new("sk_fixture_test_policy".into()),
                }),
            },
        )
        .await?;
    let budget_grant = wallet
        .service
        .create_grant(&NewGrant {
            attachments: vec![],
            agent_did: wallet.agent.did.clone(),
            pinned_kid: None,
            credential_handle: "stripe".into(),
            op: STRIPE_REFUND.into(),
            target: json!({"charge":"ch_fixture","currency":"usd","max_amount_cents":1000}),
            limit_calls: Some(2),
            budget_max: Some(1000),
            expires_at: Some(identity::now() + 600),
            step_up: false,
            approval_ttl: 300,
        })
        .await?;
    fixture.mode.store(8, Ordering::SeqCst);
    let (status, denied) = wallet.rpc("SendMessage", "budget", json!({"message":{
        "messageId":"budget","role":"ROLE_USER","parts":[{"data":{
            "wallet_did":wallet.service.store.wallet_did(),"request_id":"budget","action":"invoke",
            "op":STRIPE_REFUND,"grant_id":budget_grant.id,
            "args":{"charge":"ch_fixture","currency":"usd","amount_cents":500,"reason":"duplicate"},
        }}],
    }})).await?;
    assert_eq!(status, StatusCode::FORBIDDEN, "{denied}");
    assert_eq!(denied["error"]["message"], "policy_denied");
    let after = wallet
        .service
        .list_grants()
        .await?
        .into_iter()
        .find(|g| g.id == budget_grant.id)
        .unwrap();
    assert_eq!((after.used_calls, after.budget_spent), (0, 0));

    let observations = fixture.observed.lock().await;
    assert!(
        observations
            .iter()
            .any(|input| input["context"]["owner_approved"] == true)
    );
    for input in observations.iter() {
        assert_eq!(input["subject"]["type"], "agent");
        assert!(matches!(
            input["action"]["name"].as_str(),
            Some(PRESIGN_GET | STRIPE_REFUND)
        ));
        assert!(input["resource"]["properties"].get("args").is_none());
        assert!(!input.to_string().contains("pdp-test-bearer"));
        assert!(!input.to_string().contains("private-test-signing-key"));
    }
    let counts = wallet
        .service
        .telemetry
        .metrics
        .render_openmetrics(&wallet.service.store.wallet_scid());
    assert!(
        counts
            .lines()
            .any(|line| line.starts_with("signet_pdp_evaluations_total{")
                && line.contains("authzen_http")
                && line.contains("deny"))
    );
    Ok(())
}

#[tokio::test]
async fn slow_authzen_releases_sqlite_locks_and_rejects_stale_policy_decisions() -> Result<()> {
    let (wallet, fixture) = authzen_wallet().await?;
    let grant = wallet.grant("status", false).await?;
    fixture.mode.store(6, Ordering::SeqCst);
    let in_flight = wallet.invoke("stale", &grant, "status");
    let policy_change = async {
        tokio::time::timeout(Duration::from_secs(1), fixture.waiting.notified()).await?;
        let saved =
            tokio::time::timeout(Duration::from_secs(1), wallet.save("maintenance", DENY)).await;
        fixture.release.notify_one();
        saved??.error_for_status()?;
        Ok::<_, anyhow::Error>(())
    };
    let (response, updated) = tokio::join!(in_flight, policy_change);
    updated?;
    let (status, result) = response?;
    assert_eq!(status, StatusCode::FORBIDDEN, "{result}");
    assert_eq!(result["error"]["message"], "policy_denied");
    assert_eq!(wallet.counts(&grant).await?, 0);
    assert_eq!(fixture.evaluations.load(Ordering::SeqCst), 1);
    Ok(())
}

#[tokio::test]
async fn installed_cedar_tampering_fails_closed() -> Result<()> {
    let wallet = PolicyWallet::open(EgressClient::hardened()?).await?;
    let grant = wallet.grant("status", false).await?;
    assert_eq!(
        wallet.save("invalid", "invalid").await?.status(),
        StatusCode::BAD_REQUEST
    );
    wallet
        .save("invalid-decision", ALLOW)
        .await?
        .error_for_status()?;

    let path = wallet._dir.path().join("wallet/policy.sqlite");
    let options = sqlx::sqlite::SqliteConnectOptions::new().filename(path);
    let pool = sqlx::SqlitePool::connect_with(options).await?;
    sqlx::query("UPDATE policies SET source=?1")
        .bind(format!("{ALLOW}\n# tampered"))
        .execute(&pool)
        .await?;
    pool.close().await;
    let (status, denied) = wallet.invoke("tampered", &grant, "status").await?;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(denied["error"]["message"], "policy_denied");
    assert_eq!(wallet.counts(&grant).await?, 0);
    Ok(())
}

#[tokio::test]
async fn approval_deadline_is_exclusive() -> Result<()> {
    let wallet = PolicyWallet::open(EgressClient::hardened()?).await?;
    let grant = wallet.grant("status", true).await?;

    let (_, late) = wallet.invoke("late-approval", &grant, "status").await?;
    let (_, timely) = wallet.invoke("timely-approval", &grant, "status").await?;
    assert_eq!(
        late["result"]["task"]["status"]["state"],
        STATE_AUTH_REQUIRED
    );
    assert_eq!(
        timely["result"]["task"]["status"]["state"],
        STATE_AUTH_REQUIRED
    );
    let late_id = late["result"]["task"]["id"].as_str().unwrap();
    let timely_id = timely["result"]["task"]["id"].as_str().unwrap();

    let options = sqlx::sqlite::SqliteConnectOptions::new()
        .filename(wallet._dir.path().join("wallet/policy.sqlite"));
    let db = sqlx::SqlitePool::connect_with(options).await?;
    sqlx::query("UPDATE tasks SET expires_at = ? WHERE id = ?")
        .bind(identity::now())
        .bind(late_id)
        .execute(&db)
        .await?;
    assert!(
        wallet
            .service
            .approve_task(late_id, Default::default())
            .await
            .is_err()
    );
    let canceled = wallet.service.store.get_task(late_id).await?.unwrap();
    assert_eq!(canceled.state, STATE_CANCELED);
    assert_eq!(canceled.error.as_deref(), Some("approval_expired"));

    assert!(canceled.artifact.is_none());
    assert_eq!(wallet.counts(&grant).await?, 0);

    let completed = wallet
        .service
        .approve_task(timely_id, serde_json::from_value(json!({}))?)
        .await?;
    assert_eq!(completed.state, STATE_COMPLETED);
    assert_eq!(wallet.counts(&grant).await?, 1);
    Ok(())
}

#[tokio::test]
async fn plain_grant_denials_return_while_a_sqlite_writer_is_open() -> Result<()> {
    use signet_core::pdp::PolicyEvaluation;
    use signet_core::policy::{CreateTaskInput, IdempotentTaskResult, PolicyDenied};
    use signet_core::telemetry::TraceContext;

    let wallet = PolicyWallet::open(EgressClient::hardened()?).await?;
    let grant = wallet.grant("status", false).await?;
    let agent = wallet
        .service
        .store
        .get_agent(&wallet.agent.did)
        .await?
        .unwrap();
    let caller_kid = agent.projection.auth_keys.keys().next().unwrap().clone();
    let trace = TraceContext::from_traceparent(None);
    let evaluator = PolicyEvaluation {
        egress: &wallet.service.egress,
        custody: wallet.service.custody.as_ref(),
        telemetry: &wallet.service.telemetry,
        trace: &trace,
    };

    let make_input = |request_id: &str, grant_id: Option<String>| -> Result<CreateTaskInput> {
        let payload = json!({
            "wallet_did":wallet.service.store.wallet_did(),"request_id":request_id,"action":"invoke",
            "op":PRESIGN_GET,"grant_id":grant_id,"args":{"bucket":"test-bucket","key":"status"},
        });
        Ok(CreateTaskInput {
            iss: wallet.agent.did.clone(),
            caller_kid: caller_kid.clone(),
            request_id: request_id.into(),
            canonical_request_digest: identity::sha256_hex(&identity::canonical_json_bytes(
                &payload,
            )?),
            action: "invoke".into(),
            op: Some(PRESIGN_GET.into()),
            grant_id,
            payload,
            jit_grant: None,
        })
    };
    let original = make_input("accepted-before-revocation", Some(grant.clone()))?;
    let IdempotentTaskResult::ExecuteNow(record) = wallet
        .service
        .store
        .create_or_get_task(&original, &wallet.service.registry(), &evaluator)
        .await?
    else {
        anyhow::bail!("initial request did not create a task");
    };
    wallet.service.revoke_grant(&grant).await?;

    // Test past proof verification. The HTTP path still writes its replay nonce.
    let db = sqlx::SqlitePool::connect_with(
        sqlx::sqlite::SqliteConnectOptions::new()
            .filename(wallet._dir.path().join("wallet/policy.sqlite")),
    )
    .await?;
    let writer = db.begin_with("BEGIN IMMEDIATE").await?;
    let result = tokio::time::timeout(Duration::from_secs(2), async {
        for (grant_id, reason) in [
            (Some(grant.clone()), "grant_revoked"),
            (None, "no_matching_grant"),
        ] {
            let input = make_input("denied-after-revocation", grant_id)?;
            let error = wallet
                .service
                .store
                .create_or_get_task(&input, &wallet.service.registry(), &evaluator)
                .await
                .unwrap_err();
            assert_eq!(error.downcast_ref::<PolicyDenied>().unwrap().0, reason);
        }
        let retried = wallet
            .service
            .store
            .create_or_get_task(&original, &wallet.service.registry(), &evaluator)
            .await?;
        assert!(matches!(retried, IdempotentTaskResult::Existing(task) if task.id == record.id));
        Ok::<_, anyhow::Error>(())
    })
    .await;
    writer.rollback().await?;
    result??;
    assert_eq!(
        wallet
            .service
            .store
            .list_tasks(TaskFilter::default())
            .await?
            .len(),
        1
    );
    assert_eq!(wallet.counts(&grant).await?, 1);
    Ok(())
}

#[tokio::test]
async fn starter_policy_fixtures() -> Result<()> {
    let library = Path::new(env!("CARGO_MANIFEST_DIR")).join("policies/library");
    let fixtures: std::collections::BTreeMap<String, Vec<Value>> =
        serde_json::from_str(include_str!("../../policies/library/fixtures/library.json"))?;
    assert_eq!(fixtures.len(), 9);
    let wallet = PolicyWallet::open(EgressClient::hardened()?).await?;
    let s3 = wallet.sample(PRESIGN_GET)?;
    let stripe = wallet.sample(STRIPE_REFUND)?;
    for (template, cases) in fixtures {
        let source = std::fs::read_to_string(library.join(format!("{template}.cedar")))?;
        for case in cases {
            let mut input = if case["s3"] == true {
                s3.clone()
            } else {
                stripe.clone()
            };
            input["draft"] = json!({"policy_id":template,"policy_revision":"1","enabled":true});
            if let Some(amount) = case["amount"].as_i64() {
                input["resource"]["args"]["amount_cents"] = json!(amount);
                input["resource"]["grant_target"]["max_amount_cents"] = json!(amount);
            }
            for k in ["wallet_labels", "agent_labels"] {
                if !case[k].is_null() {
                    input["context"][k] = case[k].clone();
                }
            }
            if !case["origin"].is_null() {
                input["subject"]["app_origin"] = case["origin"].clone();
            }
            set_time(
                &mut input,
                case["day"].as_i64().unwrap_or(0),
                case["hour"].as_i64().unwrap_or(12),
            );
            let result = serde_json::to_value(
                signet_core::pdp::simulate(
                    &wallet.service.registry(),
                    &Default::default(),
                    &[],
                    &input,
                    Some(source.clone()),
                )
                .await?,
            )?;
            assert_eq!(
                result["verdict"], case["verdict"],
                "{template}: {case}; {result}"
            );
            assert_eq!(result["mandatory_bounds"]["max_artifact_ttl"], case["ttl"]);
            assert_ne!(result["reason_code"], "policy_evaluation_error");
        }
    }
    Ok(())
}

fn set_time(input: &mut Value, day: i64, hour: i64) {
    // Monday 2026-12-14 UTC
    let time = 1797206400 + day * 86400 + hour * 3600;
    input["context"]["occurred_at"] = json!(time);
    input["grant"]["expires_at"] = json!(time + 3600);
}

fn policy_cli(wallet_dir: &Path, args: &[&str]) -> Result<std::process::Output> {
    Ok(Command::new(env!("CARGO_BIN_EXE_signet"))
        .arg("--dir")
        .arg(wallet_dir)
        .arg("--passphrase-file")
        .arg(wallet_dir.join("nonexistent-passphrase"))
        .args(args)
        .output()?)
}

fn policy_cli_json(wallet_dir: &Path, args: &[&str]) -> Result<Value> {
    let mut cmd = args.to_vec();
    let file = tempfile::NamedTempFile::new()?;
    if let ["policy", "sample", "--op", op] = args {
        let sample = match *op {
            COMMENT => Some(json!({"owner":"example","repo":"demo","issue":7,"body":"Reviewed"})),
            _ => None,
        };
        if let Some(value) = sample {
            serde_json::to_writer(&file, &value)?;
            cmd.extend(["--args", file.path().to_str().unwrap()]);
        }
    }
    let output = policy_cli(wallet_dir, &cmd)?;
    anyhow::ensure!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(serde_json::from_slice(&output.stdout)?)
}

#[tokio::test]
async fn policy_cli_round_trip_never_unlocks_wallet() -> Result<()> {
    let wallet = PolicyWallet::open(EgressClient::hardened()?).await?;
    let wallet_dir = wallet._dir.path().join("wallet");
    let office = include_str!("../../policies/library/office-hours.cedar");
    wallet.publish("office-hours", office).await?;
    let run = |args: &[&str]| policy_cli_json(&wallet_dir, args);
    let stripe_sample = run(&["policy", "sample", "--op", STRIPE_REFUND])?;
    assert_eq!(stripe_sample["resource"]["budget_amount"], 500);
    let s3_sample = run(&["policy", "sample", "--op", PRESIGN_GET])?;
    assert_eq!(
        s3_sample["action"]["enforcement_boundary"]["type"],
        "target_enforced"
    );
    let mut input = run(&["policy", "sample", "--op", COMMENT])?;
    assert_eq!(input["action"]["op"], COMMENT);
    assert_eq!(
        input["context"]["wallet_scid"],
        wallet.service.store.wallet_scid()
    );

    let input_path = wallet._dir.path().join("input.json");
    let draft_path = wallet._dir.path().join("draft.cedar");
    let input_arg = input_path.to_str().unwrap();
    let draft_arg = draft_path.to_str().unwrap();
    let test = ["policy", "test", "--input", input_arg];

    set_time(&mut input, 0, 18);
    std::fs::write(&input_path, serde_json::to_vec(&input)?)?;
    let result = run(&test)?;
    assert_eq!(result["verdict"], "step_up");
    assert_eq!(result["step_up_policy_ids"], json!(["office-hours@1"]));
    std::fs::write(&draft_path, ALLOW)?;
    let result = run(&[
        "policy", "test", "--input", input_arg, "--policy", draft_arg,
    ])?;
    assert_eq!(result["verdict"], "step_up");
    assert_eq!(
        result["evaluated_policy_revisions"],
        json!(["draft@1", "office-hours@1"])
    );
    set_time(&mut input, 0, 10);
    std::fs::write(&input_path, serde_json::to_vec(&input)?)?;
    assert_eq!(run(&test)?["verdict"], "allow");
    assert_eq!(
        wallet.service.store.list_policies().await?[0].source,
        office
    );
    Ok(())
}

#[tokio::test]
async fn policy_samples_use_the_installed_manifest_and_validate_example_args() -> Result<()> {
    use signet_core::policy::SqlitePolicyStore;

    let root = tempdir()?;
    let directory = root.path().join("wallet");
    let wallet = init_empty_wallet_dir(&directory, "https://samples.example", false).await?;
    let store = SqlitePolicyStore::open(
        &directory.join("policy.sqlite"),
        wallet.did.clone(),
        wallet.scid()?,
        None,
    )
    .await?;
    let linear = store
        .install_manifest(include_bytes!(
            "../../packs/linear/linear.issue.read.v3.json"
        ))
        .await?;
    let stripe = store
        .install_manifest(include_bytes!(
            "../../tests/fixtures/packs/stripe/stripe.refund.create.v1.json"
        ))
        .await?;
    store.pool.close().await;

    let sample = ["policy", "sample", "--op", "linear.issue.read.v3"];
    let missing_args = policy_cli(&directory, &sample)?;
    assert!(!missing_args.status.success());
    assert!(String::from_utf8_lossy(&missing_args.stderr).contains("--args FILE"));
    let unknown = policy_cli(
        &directory,
        &["policy", "sample", "--op", "absent.operation.v1"],
    )?;
    assert!(!unknown.status.success());
    assert!(String::from_utf8_lossy(&unknown.stderr).contains("unsupported operation"));

    let args_path = root.path().join("args.json");
    let mut with_args = sample.to_vec();
    with_args.extend(["--args", args_path.to_str().unwrap()]);
    std::fs::write(&args_path, b"{}")?;
    let invalid = policy_cli(&directory, &with_args)?;
    assert!(!invalid.status.success());
    assert!(String::from_utf8_lossy(&invalid.stderr).contains("invalid sample arguments"));
    std::fs::write(&args_path, br#"{"id":"ENG-42"}"#)?;
    let input = policy_cli_json(&directory, &with_args)?;
    assert_eq!(input["action"]["manifest_sha256"], linear);
    assert_eq!(input["action"]["provider"], "linear");
    assert_eq!(input["resource"]["target_ref"], "linear:issue:ENG-42");
    assert_eq!(input["resource"]["grant_target"], json!({"id":"ENG-42"}));

    let input = policy_cli_json(&directory, &["policy", "sample", "--op", STRIPE_REFUND])?;
    assert_eq!(input["action"]["manifest_sha256"], stripe);
    assert_eq!(input["resource"]["grant_target"]["max_amount_cents"], 500);
    assert_eq!(input["resource"]["budget_amount"], 500);
    Ok(())
}

#[tokio::test]
async fn policy_named_simulate_can_be_evaluated_and_deleted() -> Result<()> {
    let wallet = PolicyWallet::open(EgressClient::hardened()?).await?;
    wallet.save("simulate", DENY).await?.error_for_status()?;
    let input = wallet.sample(PRESIGN_GET)?;
    let path = "/policies/simulate";
    let run = || {
        wallet
            .owner_request(reqwest::Method::POST, path)
            .json(&json!({"input":input}))
            .send()
    };
    assert_eq!(
        run().await?.error_for_status()?.json::<Value>().await?["verdict"],
        "deny"
    );
    let delete = || wallet.reviewed(json!({"delete":"simulate"}));
    assert_eq!(delete().await?.status(), StatusCode::OK);
    assert_eq!(delete().await?.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        run().await?.error_for_status()?.json::<Value>().await?["verdict"],
        "allow"
    );
    Ok(())
}

#[tokio::test]
async fn cli_and_owner_simulate_accept_full_sized_fields_together() -> Result<()> {
    use signet_core::pdp::{MAX_POLICY_BYTES, MAX_SIMULATION_INPUT_BYTES};

    let wallet = PolicyWallet::open(EgressClient::hardened()?).await?;
    let root = wallet._dir.path();
    let mut input = wallet.sample(PRESIGN_GET)?;
    input["example"] = json!("");
    let content_bytes = MAX_SIMULATION_INPUT_BYTES - serde_json::to_vec(&input)?.len();
    input["example"] = json!("x".repeat(content_bytes));
    let draft = format!(
        "{ALLOW}//{}",
        "\\".repeat(MAX_POLICY_BYTES - ALLOW.len() - 2)
    );
    let input_path = root.join("input.json");
    let draft_path = root.join("candidate.cedar");
    std::fs::write(&input_path, serde_json::to_vec(&input)?)?;
    std::fs::write(&draft_path, &draft)?;
    let cli = policy_cli_json(
        &root.join("wallet"),
        &[
            "policy",
            "test",
            "--input",
            input_path.to_str().unwrap(),
            "--policy",
            draft_path.to_str().unwrap(),
        ],
    )?;
    assert_eq!(cli["verdict"], "allow");
    let route = || wallet.owner_request(reqwest::Method::POST, "/policies/simulate");
    let reply = route()
        .json(&json!({"input":input, "policy_source":draft}))
        .send()
        .await?
        .error_for_status()?
        .json::<Value>()
        .await?;
    assert_eq!(reply, cli);
    let cases = [
        json!({"input":{"example":"x".repeat(content_bytes + 1)}}),
        json!({"input":{}, "policy_source":format!("{draft}x")}),
    ];
    for invalid in cases {
        assert_eq!(
            route().json(&invalid).send().await?.status(),
            StatusCode::BAD_REQUEST
        );
    }
    let oversized = json!({"input":{"example": "x".repeat(1024 * 1024)}});
    assert_eq!(
        route().json(&oversized).send().await?.status(),
        StatusCode::PAYLOAD_TOO_LARGE
    );
    Ok(())
}

#[tokio::test]
async fn owner_simulation_is_guarded_read_only_and_skips_authzen() -> Result<()> {
    let (wallet, remote) = authzen_wallet().await?;
    wallet.save("maintenance", DENY).await?.error_for_status()?;
    let db = sqlx::SqlitePool::connect_with(
        sqlx::sqlite::SqliteConnectOptions::new()
            .filename(wallet._dir.path().join("wallet/policy.sqlite"))
            .read_only(true),
    )
    .await?;
    let revision = || async {
        sqlx::query_scalar::<_, String>(
            "SELECT value FROM settings WHERE key='authorization_revision'",
        )
        .fetch_one(&db)
        .await
    };
    let before = revision().await?;
    let metrics = || {
        wallet
            .service
            .telemetry
            .metrics
            .render_openmetrics(&wallet.service.store.wallet_scid())
            .lines()
            .filter(|line| line.starts_with("signet_pdp_evaluations_total{"))
            .map(str::to_owned)
            .collect::<Vec<_>>()
    };
    let before_metrics = metrics();
    let route = || wallet.owner_request(reqwest::Method::POST, "/policies/simulate");
    assert_eq!(
        wallet
            .client
            .post(format!("{}/policies/simulate", wallet.owner))
            .json(&json!({"input":{}}))
            .send()
            .await?
            .status(),
        StatusCode::UNAUTHORIZED,
    );
    assert_eq!(
        route()
            .header("host", "untrusted.example")
            .json(&json!({"input":{}}))
            .send()
            .await?
            .status(),
        StatusCode::FORBIDDEN,
    );
    let input = wallet.sample(PRESIGN_GET)?;
    for source in [None, Some(ALLOW)] {
        let installed = route()
            .json(&json!({"input":input,"policy_source":source}))
            .send()
            .await?
            .error_for_status()?
            .json::<Value>()
            .await?;
        assert_eq!(installed["reason_code"], "maintenance");
        assert_eq!(installed["authzen_skipped"], true);
        assert!(
            installed["firing_policy_ids"][0]
                .as_str()
                .unwrap()
                .starts_with("maintenance@")
        );
    }
    let invalid = route()
        .json(&json!({"input":input,"policy_source":"permit(principal,action,resource);"}))
        .send()
        .await?;
    assert_eq!(invalid.status(), StatusCode::BAD_REQUEST);
    assert_eq!(remote.evaluations.load(Ordering::SeqCst), 0);
    assert_eq!(revision().await?, before);
    assert_eq!(wallet.service.store.list_policies().await?[0].source, DENY);
    assert!(
        wallet
            .service
            .store
            .list_tasks(TaskFilter::default())
            .await?
            .is_empty()
    );
    assert!(wallet.service.list_grants().await?.is_empty());
    assert_eq!(metrics(), before_metrics);
    assert!(
        !wallet
            .service
            .telemetry
            .recent_events(&RecentEventsFilter {
                category: Some("policy".into()),
                ..Default::default()
            })
            .iter()
            .any(|event| event.event_type == "pdp.evaluated")
    );
    Ok(())
}

#[tokio::test]
async fn tuned_amount_policy_simulation_matches_live_decision() -> Result<()> {
    let wallet = PolicyWallet::open(EgressClient::hardened()?).await?;
    wallet
        .service
        .connect_account(
            "stripe".into(),
            Credential::HttpAuth {
                provider: "stripe".into(),
                origin: "https://api.stripe.com".into(),
                network: None,
                auth: Box::new(signet_core::http_auth::HttpAuthScheme::Bearer {
                    token: zeroize::Zeroizing::new("sk_fixture_test_policy".into()),
                }),
            },
        )
        .await?;
    let grant = wallet
        .service
        .create_grant(&NewGrant {
            attachments: vec![],
            agent_did: wallet.agent.did.clone(),
            pinned_kid: None,
            credential_handle: "stripe".into(),
            op: STRIPE_REFUND.into(),
            target: json!({"charge":"ch_fixture","currency":"usd","max_amount_cents":1000}),
            limit_calls: Some(2),
            budget_max: Some(1000),
            expires_at: Some(identity::now() + 600),
            step_up: false,
            approval_ttl: 300,
        })
        .await?;
    let source =
        include_str!("../../policies/library/amount-step-up.cedar").replace("> 1000", "> 400");
    let ceiling =
        include_str!("../../policies/library/amount-ceiling.cedar").replace("> 10000", "> 600");
    wallet.publish("amount-ceiling", &ceiling).await?;
    let mut input = wallet.sample(STRIPE_REFUND)?;
    input["draft"] = json!({"policy_id":"amount-step-up","policy_revision":"1","enabled":true});
    input["resource"]["grant_target"]["max_amount_cents"] = json!(1000);
    let mut simulated = vec![];
    for amount in [500, 601] {
        input["resource"]["args"]["amount_cents"] = json!(amount);
        let result = wallet
            .owner_request(reqwest::Method::POST, "/policies/simulate")
            .json(&json!({"input":input, "policy_source":source}))
            .send()
            .await?
            .error_for_status()?
            .json::<Value>()
            .await?;
        simulated.push(result);
    }
    assert_eq!(simulated[0]["verdict"], "step_up");
    assert_eq!(simulated[1]["verdict"], "deny");
    wallet.publish("amount-step-up", &source).await?;
    for (index, amount) in [500, 601].into_iter().enumerate() {
        let (status, response) = wallet.rpc("SendMessage", &format!("refund-{amount}"), json!({"message":{
            "messageId":format!("refund-{amount}"),"role":"ROLE_USER","parts":[{"data":{
                "wallet_did":wallet.service.store.wallet_did(),"request_id":format!("refund-{amount}"),
                "action":"invoke","op":STRIPE_REFUND,"grant_id":grant.id,
                "args":{"charge":"ch_fixture","currency":"usd","amount_cents":amount,"reason":"duplicate"},
            }}],
        }})).await?;
        if index == 0 {
            assert_eq!(status, StatusCode::OK, "{response}");
            assert_eq!(
                response["result"]["task"]["status"]["state"],
                STATE_AUTH_REQUIRED
            );
        } else {
            assert_eq!(status, StatusCode::FORBIDDEN, "{response}");
            assert_eq!(response["error"]["message"], "policy_denied");
        }
    }

    let events = wallet.service.telemetry.recent_events(&RecentEventsFilter {
        category: Some("policy".into()),
        ..Default::default()
    });
    for result in simulated {
        assert!(
            events.iter().any(|event| {
                event.event_type == "pdp.evaluated"
                    && matches!(
                        event.audit.policy_id.as_deref(),
                        Some("amount-step-up" | "amount-ceiling")
                    )
                    && event.decision.as_deref() == result["verdict"].as_str()
                    && event.reason_code.as_deref() == result["reason_code"].as_str()
            }),
            "{result}; {events:?}"
        );
    }
    Ok(())
}

#[tokio::test]
async fn binding_changes_are_atomic_and_do_not_reset_usage_or_reuse_consent() -> Result<()> {
    let wallet = PolicyWallet::open(EgressClient::hardened()?).await?;
    let first = wallet.grant("status", false).await?;
    let second = wallet.grant("other", false).await?;
    let publish = |revision: &str, source: &str| {
        wallet.reviewed(json!({"policy":{"policy_id":"review","policy_revision":revision,"source":source,"enabled":false}}))
    };
    let review = r#"@effect("step_up") forbid(principal,action,resource) when { !context.approved_step_ups.contains("review@1") };"#;
    publish("1", review).await?.error_for_status()?;
    assert!(!publish("1", DENY).await?.status().is_success());
    assert_eq!(
        wallet.invoke("before", &first, "status").await?.0,
        StatusCode::OK
    );
    let rebind = |version: i64, other: i64, rule: &str| {
        wallet.reviewed(json!({"rebind":[
            {"grant_id":first,"grant_revision":version,"attachments":[{"policy_id":"review","policy_revision":rule}]},
            {"grant_id":second,"grant_revision":other,"attachments":[{"policy_id":"review","policy_revision":rule}]}
        ]}))
    };
    assert_eq!(
        rebind(1, 1, "missing").await?.status(),
        StatusCode::BAD_REQUEST
    );
    assert_eq!(rebind(1, 2, "1").await?.status(), StatusCode::CONFLICT);
    rebind(1, 1, "1").await?.error_for_status()?;
    publish("2", DENY).await?.error_for_status()?;
    let (_, pending) = wallet.invoke("pinned", &first, "status").await?;
    let task = &pending["result"]["task"];
    assert_eq!(task["status"]["state"], STATE_AUTH_REQUIRED);
    assert!(!task.to_string().contains("review@"));
    let id = task["id"].as_str().unwrap();
    assert!(
        !wallet
            .reviewed(json!({"delete":"review"}))
            .await?
            .status()
            .is_success()
    );
    rebind(2, 2, "2").await?.error_for_status()?;
    assert!(
        wallet
            .service
            .approve_task(id, Default::default())
            .await
            .is_err()
    );
    assert_eq!(
        wallet.invoke("rebound", &first, "status").await?.0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(wallet.counts(&first).await?, 1);
    assert_eq!(wallet.counts(&second).await?, 0);
    let revisions = wallet.service.store.grant_revisions(&first).await?;
    assert_eq!(revisions.len(), 3);
    assert!(revisions[0].attachments.is_empty());
    assert_eq!(revisions[1].attachments[0].policy_revision, "1");
    assert_eq!(revisions[2].attachments[0].policy_revision, "2");
    assert!(revisions.iter().all(|r| r.used_calls == 1));
    Ok(())
}

#[tokio::test]
async fn veto_wait_invalidates_settings_candidate_and_caller_snapshots() -> Result<()> {
    let (wallet, fixture) = authzen_wallet().await?;
    let id = wallet.grant("status", false).await?;
    let db = sqlx::SqlitePool::connect_with(
        sqlx::sqlite::SqliteConnectOptions::new()
            .filename(wallet._dir.path().join("wallet/policy.sqlite")),
    )
    .await?;
    for change in ["settings", "candidate", "rotation", "disconnect"] {
        fixture.mode.store(6, Ordering::SeqCst);
        let before = fixture.evaluations.load(Ordering::SeqCst);
        let in_flight = wallet.invoke(change, &id, "status");
        let edit = async {
            tokio::time::timeout(Duration::from_secs(2), fixture.waiting.notified()).await?;
            match change {
                "settings" => {
                    wallet
                        .settings(json!({"wallet_labels":{"environment":"production"}}))
                        .await?
                        .error_for_status()?;
                }
                "candidate" => {
                    wallet.grant("second", false).await?;
                }
                "rotation" => {
                    sqlx::query("UPDATE agents SET projection_json=json_set(projection_json,'$.version_id','rotated') WHERE did=?")
                        .bind(&wallet.agent.did).execute(&db).await?;
                }
                _ => wallet.service.disconnect_agent(&wallet.agent.did).await?,
            }
            // Any retry receives a veto. Committing the stale allow would dispatch.
            fixture.mode.store(1, Ordering::SeqCst);
            fixture.release.notify_one();
            Ok::<_, anyhow::Error>(())
        };
        let (response, updated) = tokio::join!(in_flight, edit);
        updated?;
        let (status, result) = response?;
        assert_eq!(status, StatusCode::FORBIDDEN, "{change} {result}");
        assert_eq!(wallet.counts(&id).await?, 0);
        assert_eq!(
            fixture.evaluations.load(Ordering::SeqCst) - before,
            if change == "disconnect" { 1 } else { 2 },
            "{change}"
        );
    }
    Ok(())
}

#[tokio::test]
async fn incompatible_schema_preserves_existing_rows() -> Result<()> {
    let dir = tempdir()?;
    let path = dir.path().join("policy.sqlite");
    let db = sqlx::SqlitePool::connect_with(
        sqlx::sqlite::SqliteConnectOptions::new()
            .filename(&path)
            .create_if_missing(true),
    )
    .await?;
    sqlx::raw_sql("CREATE TABLE grants(id TEXT); INSERT INTO grants VALUES('keep-me');")
        .execute(&db)
        .await?;
    for (version, statement) in [
        (0, "PRAGMA user_version = 0"),
        (20, "PRAGMA user_version = 20"),
        (21, "PRAGMA user_version = 21"),
    ] {
        sqlx::query(statement).execute(&db).await?;
        let untouched = std::fs::read(&path)?;
        let result = signet_core::policy::SqlitePolicyStore::open(
            &path,
            "wallet".into(),
            "scid".into(),
            None,
        )
        .await;
        assert!(
            result
                .err()
                .unwrap()
                .to_string()
                .contains("incompatible policy database")
        );
        assert!(
            signet_core::policy::SqlitePolicyStore::read_registry(&path)
                .await
                .is_err()
        );
        assert_eq!(std::fs::read(&path)?, untouched);
        assert_eq!(
            sqlx::query_scalar::<_, String>("SELECT id FROM grants")
                .fetch_one(&db)
                .await?,
            "keep-me"
        );
        assert_eq!(
            sqlx::query_scalar::<_, i64>("PRAGMA user_version")
                .fetch_one(&db)
                .await?,
            version
        );
    }
    Ok(())
}

impl PolicyWallet {
    async fn proposed(&self, id: &str, action: &str) -> Result<Value> {
        self.propose_limits(id,action,json!({"reason":"review","requested_budget_max":null,"requested_limit":3,"requested_ttl_secs":600})).await
    }
    async fn propose_limits(&self, id: &str, action: &str, limits: Value) -> Result<Value> {
        let (_, body)=self.rpc("SendMessage",id,json!({"message":{
            "messageId":id,"role":"ROLE_USER","parts":[{"data":{
                "wallet_did":self.service.store.wallet_did(),"request_id":id,"action":action,
                "op":PRESIGN_GET,"args":{"bucket":"test-bucket","key":"status"},
                "jit_grant":limits
            }}]
        }})).await?;
        Ok(body)
    }
}

#[tokio::test]
async fn jit_reviews_matching_invocation_rules_before_consent() -> Result<()> {
    let w = PolicyWallet::open(EgressClient::hardened()?).await?;
    w.publish("review",r#"@effect("step_up") forbid(principal,action,resource)
        when { context.phase == "invoke" && resource has limit_calls && resource.limit_calls > 1 && !context.approved_step_ups.contains("review@1") };"#).await?;
    let body = w.proposed("jit-review", "invoke").await?;
    let task = &body["result"]["task"];
    assert_eq!(task["status"]["state"], STATE_AUTH_REQUIRED, "{body}");
    assert!(!task.to_string().contains("review@1"));
    let id = task["id"].as_str().unwrap();
    let listing = w
        .owner_request(reqwest::Method::GET, "/tasks")
        .send()
        .await?
        .json::<Value>()
        .await?;
    assert_eq!(
        listing["tasks"][0]["decision"]["step_up_policy_ids"],
        json!(["mandatory@1", "review@1"])
    );
    assert!(w.service.list_grants().await?.is_empty());
    let approved = w
        .service
        .approve_task(
            id,
            TaskApproval {
                credential_handle: Some("s3".into()),
                ..Default::default()
            }
            .reviewed(
                &w.service.store.get_task(id).await?.unwrap(),
                identity::now(),
                vec![],
            )?,
        )
        .await?;
    assert_eq!(approved.state, STATE_COMPLETED);
    assert_eq!(w.counts(approved.grant_id.as_ref().unwrap()).await?, 1);
    Ok(())
}

#[tokio::test]
async fn issuance_checks_requested_and_owner_selected_grant_entities() -> Result<()> {
    let w = PolicyWallet::open(EgressClient::hardened()?).await?;
    w.publish(
        "limits",
        r#"@reason("invalid_limit") forbid(principal,action,resource)
        when {resource has limit_calls && (resource.limit_calls == 2 || resource.limit_calls > 3)};"#,
    )
    .await?;
    w.publish(
        "each_use",
        r#"@effect("step_up") forbid(principal,action,resource)
        when { !context.approved_step_ups.contains("each_use@1") };"#,
    )
    .await?;
    let body = w.proposed("issue", "request_grant").await?;
    let task = &body["result"]["task"];
    assert_eq!(task["status"]["state"], STATE_AUTH_REQUIRED, "{body}");
    let approval = |calls| TaskApproval {
        credential_handle: Some("s3".into()),
        limit_calls: Some(calls),
        ..Default::default()
    };
    let id = task["id"].as_str().unwrap();
    let err = w
        .service
        .approve_task(
            id,
            approval(2).reviewed(
                &w.service.store.get_task(id).await?.unwrap(),
                identity::now(),
                vec![],
            )?,
        )
        .await
        .unwrap_err();
    assert!(err.to_string().contains("invalid_limit"), "{err}");
    assert!(w.service.list_grants().await?.is_empty());
    let stored = w.service.store.get_task(id).await?.unwrap();
    assert_eq!(stored.state, STATE_CANCELED);
    assert!(
        !stored
            .to_a2a_task(identity::now())
            .to_string()
            .contains("invalid_limit")
    );
    let body = w.proposed("narrow", "request_grant").await?;
    let approved = w
        .service
        .approve_task(
            body["result"]["task"]["id"].as_str().unwrap(),
            approval(1).reviewed(
                &w.service
                    .store
                    .get_task(body["result"]["task"]["id"].as_str().unwrap())
                    .await?
                    .unwrap(),
                identity::now(),
                vec![],
            )?,
        )
        .await?;
    assert_eq!(approved.state, STATE_COMPLETED);
    let grant = approved.grant_id.as_ref().unwrap();
    assert_eq!(w.counts(grant).await?, 0);
    let (_, next) = w.invoke("after-issue", grant, "status").await?;
    assert_eq!(
        next["result"]["task"]["status"]["state"], STATE_AUTH_REQUIRED,
        "{next}"
    );
    assert_eq!(w.counts(grant).await?, 0);
    Ok(())
}

#[tokio::test]
async fn new_step_up_on_narrowing_requires_fresh_consent() -> Result<()> {
    let w = PolicyWallet::open(EgressClient::hardened()?).await?;
    w.publish(
        "narrow",
        r#"@effect("step_up") forbid(principal,action,resource)
        when {resource has limit_calls && resource.limit_calls == 1 && !context.approved_step_ups.contains("narrow@1")};"#,
    )
    .await?;
    let body = w.proposed("before-narrow", "invoke").await?;
    let id = body["result"]["task"]["id"].as_str().unwrap();
    let result = w
        .service
        .approve_task(
            id,
            TaskApproval {
                credential_handle: Some("s3".into()),
                limit_calls: Some(1),
                ..Default::default()
            }
            .reviewed(
                &w.service.store.get_task(id).await?.unwrap(),
                identity::now(),
                vec![],
            )?,
        )
        .await;
    assert!(result.is_err());
    assert_eq!(
        w.service.store.get_task(id).await?.unwrap().state,
        STATE_CANCELED
    );
    assert!(w.service.list_grants().await?.is_empty());
    Ok(())
}

#[tokio::test]
async fn transient_veto_failure_preserves_pending_consent_request() -> Result<()> {
    let (w, fixture) = authzen_wallet().await?;
    let grant = w.grant("status", true).await?;
    let (_, body) = w.invoke("retry-confirm", &grant, "status").await?;
    let id = body["result"]["task"]["id"].as_str().unwrap();
    fixture.mode.store(5, Ordering::SeqCst);
    let response = w
        .owner_request(reqwest::Method::POST, &format!("/tasks/{id}/approve"))
        .json(&json!({}))
        .send()
        .await?;
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert!(response.text().await?.contains("authzen_evaluation_failed"));
    assert_eq!(
        w.service.store.get_task(id).await?.unwrap().state,
        STATE_AUTH_REQUIRED
    );
    assert_eq!(w.counts(&grant).await?, 0);
    fixture.mode.store(0, Ordering::SeqCst);
    assert_eq!(
        w.service.approve_task(id, Default::default()).await?.state,
        STATE_COMPLETED
    );
    assert_eq!(w.counts(&grant).await?, 1);
    assert_eq!(fixture.evaluations.load(Ordering::SeqCst), 2);
    Ok(())
}

#[tokio::test]
async fn revision_history_and_active_rules_have_no_fixed_count_limit() -> Result<()> {
    use signet_core::{pdp::Binding, policy::GrantRebind};
    let w = PolicyWallet::open(EgressClient::hardened()?).await?;
    let id = w.grant("status", false).await?;
    let store = &w.service.store;
    for n in 1..=20 {
        let rev = n.to_string();
        store
            .publish_policy("history", Some(&rev), ALLOW, false)
            .await?;
        store
            .rebind_grants(
                &[GrantRebind {
                    grant_id: id.clone(),
                    grant_revision: n,
                    attachments: vec![Binding {
                        policy_id: "history".into(),
                        policy_revision: rev,
                    }],
                }],
                &w.service.registry(),
            )
            .await?;
    }
    assert_eq!(store.grant_revisions(&id).await?.len(), 21);
    assert!(store.delete_policy("history").await.is_err());
    store
        .publish_policy("history", Some("unused"), ALLOW, false)
        .await?;
    assert_eq!(
        w.reviewed(json!({"delete":"history"})).await?.status(),
        StatusCode::CONFLICT
    );
    assert!(store.delete_policy_revision("history", "1").await.is_err());
    assert!(store.delete_policy_revision("history", "unused").await?);
    assert!(!store.delete_policy_revision("history", "unused").await?);
    assert_eq!(store.list_policies().await?.len(), 20);
    // The current pin also applies wallet-wide. Evaluate it only once.
    store
        .publish_policy("history", Some("20"), ALLOW, true)
        .await?;
    for n in 1..=20 {
        w.publish(&format!("active{n}"), ALLOW).await?;
    }
    let second = w.grant("second", false).await?;
    let (status, body) = w.invoke("many-rules", &id, "status").await?;
    assert_eq!(status, StatusCode::OK, "{body}");
    let listing = w
        .owner_request(reqwest::Method::GET, "/tasks")
        .send()
        .await?
        .json::<Value>()
        .await?;
    let revisions = listing["tasks"][0]["decision"]["evaluated_policy_revisions"]
        .as_array()
        .unwrap();
    assert_eq!(revisions.len(), 21);
    assert!(revisions.contains(&json!("history@20")));

    // A restriction beyond the former cutoff must still veto dispatch.
    store
        .publish_policy("zz_deny", Some("1"), DENY, false)
        .await?;
    store
        .rebind_grants(
            &[GrantRebind {
                grant_id: id.clone(),
                grant_revision: 21,
                attachments: vec![Binding {
                    policy_id: "zz_deny".into(),
                    policy_revision: "1".into(),
                }],
            }],
            &w.service.registry(),
        )
        .await?;
    assert_eq!(
        w.invoke("pinned-denial", &id, "status").await?.0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(w.counts(&id).await?, 1);
    assert_eq!(
        w.invoke("other-grant", &second, "second").await?.0,
        StatusCode::OK
    );
    w.publish("zz_deny", DENY).await?;
    assert_eq!(
        w.invoke("wide-denial", &second, "second").await?.0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(w.counts(&second).await?, 1);
    Ok(())
}

#[tokio::test]
async fn admin_mutations_require_live_writer_lease() -> Result<()> {
    let w = PolicyWallet::open(EgressClient::hardened()?).await?;
    let id = w.grant("status", false).await?;
    w.publish("keep", ALLOW).await?;
    w.service.release_instance_lock();
    let store = &w.service.store;
    assert!(store.set_policy("new", DENY, true).await.is_err());
    assert!(store.delete_policy("keep").await.is_err());
    assert!(store.revoke_grant(&id).await.is_err());
    assert!(
        store
            .revoke_grants_for_credential("s3", &[PRESIGN_GET.into()])
            .await
            .is_err()
    );
    assert!(w.grant("other", false).await.is_err());
    assert!(
        store
            .rebind_grants(
                &[signet_core::policy::GrantRebind {
                    grant_id: id,
                    grant_revision: 1,
                    attachments: vec![]
                }],
                &w.service.registry()
            )
            .await
            .is_err()
    );
    assert_eq!(store.list_policies().await?.len(), 1);
    assert_eq!(store.list_grants().await?.len(), 1);
    assert!(!store.list_grants().await?[0].revoked);
    Ok(())
}

#[tokio::test]
async fn explicit_veto_cancels_and_only_owner_sees_the_reason() -> Result<()> {
    let (w, fixture) = authzen_wallet().await?;
    let grant = w.grant("status", true).await?;
    let (_, body) = w.invoke("hard-veto", &grant, "status").await?;
    let id = body["result"]["task"]["id"].as_str().unwrap();
    fixture.mode.store(1, Ordering::SeqCst);
    let response = w
        .owner_request(reqwest::Method::POST, &format!("/tasks/{id}/approve"))
        .json(&json!({}))
        .send()
        .await?;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert!(response.text().await?.contains("authzen_denied"));
    let task = w.service.store.get_task(id).await?.unwrap();
    assert_eq!(task.state, STATE_CANCELED);
    assert!(
        !task
            .to_a2a_task(identity::now())
            .to_string()
            .contains("authzen_denied")
    );
    assert_eq!(w.counts(&grant).await?, 0);
    Ok(())
}

#[tokio::test]
async fn unrelated_time_text_allows_slow_veto_without_retry() -> Result<()> {
    let (w, fixture) = authzen_wallet().await?;
    let grant = w.grant("status", false).await?;
    w.publish(
        "unknown",
        r#"@reason("unknown") forbid(principal,action,resource) when {false};"#,
    )
    .await?;
    fixture.mode.store(9, Ordering::SeqCst);
    let (_, body) = w.invoke("slow-veto", &grant, "status").await?;
    assert_eq!(
        body["result"]["task"]["status"]["state"], STATE_COMPLETED,
        "{body}"
    );
    assert_eq!(fixture.evaluations.load(Ordering::SeqCst), 1);
    Ok(())
}

#[tokio::test]
async fn reviewed_publication_matches_scope_and_rejects_stale_or_repeated_confirmation()
-> Result<()> {
    let w = PolicyWallet::open(EgressClient::hardened()?).await?;
    let id = w.grant("status", false).await?;
    let post = |path: &str, body: Value| {
        w.owner_request(reqwest::Method::POST, path)
            .json(&body)
            .send()
    };
    let prepare = |change: Value| post("/authorization/prepare", change);
    let confirm = |change: Value, digest: Value| {
        post(
            "/authorization/confirm",
            json!({"change":change,"review_digest":digest}),
        )
    };
    assert!(
        !post("/policies", json!({"policy_id":"a","source":DENY}))
            .await?
            .status()
            .is_success()
    );
    assert!(!post("/grants", json!({})).await?.status().is_success());
    let case = json!({"grant_id":id,"args":{"bucket":"test-bucket","key":"status"}});
    for (n, (wide, draft, expected)) in [(DENY, ALLOW, "deny"), (ALLOW, DENY, "allow")]
        .into_iter()
        .enumerate()
    {
        w.reviewed(json!({"policy":{"policy_id":"same","policy_revision":format!("active{n}"),"source":wide,"enabled":true}})).await?.error_for_status()?;
        let change = json!({"policy":{"policy_id":"same","source":draft}});
        let review = prepare(change.clone())
            .await?
            .error_for_status()?
            .json::<Value>()
            .await?;
        assert_eq!(
            review["published"]["policy_revision"],
            identity::sha256_hex(draft.as_bytes())
        );
        assert_eq!(review["published"]["enabled"], false);
        let simulation = post(
            "/policies/simulate",
            json!({"change":change,"scenarios":[case]}),
        )
        .await?
        .error_for_status()?
        .json::<Value>()
        .await?;
        assert_eq!(simulation["review_digest"], review["review_digest"]);
        for side in ["current", "candidate"] {
            assert_eq!(simulation["results"][0][side]["verdict"], expected);
        }
        let digest = review["review_digest"].clone();
        let modified = json!({"policy":{"policy_id":"same","source":format!("{draft} ")}});
        let stale = confirm(modified, digest.clone()).await?;
        assert_eq!(stale.status(), StatusCode::CONFLICT);
        assert_ne!(stale.json::<Value>().await?["review_digest"], digest);
        let (first, second) = tokio::join!(
            confirm(change.clone(), digest.clone()),
            confirm(change, digest)
        );
        let mut statuses = [first?.status(), second?.status()];
        statuses.sort();
        assert_eq!(statuses, [StatusCode::OK, StatusCode::CONFLICT]);
    }
    let deletion = json!({"delete":"same"});
    let review = prepare(deletion.clone())
        .await?
        .error_for_status()?
        .json::<Value>()
        .await?;
    assert_eq!(review["before"]["policies"].as_array().unwrap().len(), 4);
    assert_eq!(review["after"]["policies"], json!([]));
    assert_eq!(
        confirm(deletion, review["review_digest"].clone())
            .await?
            .status(),
        StatusCode::CONFLICT
    );
    let inline = json!({"grant":{"op":PRESIGN_GET,"credential_handle":"s3","agent_did":w.agent.did,
        "target":{"bucket":"test-bucket","key":"second"},"limit_calls":2,"budget_max":null,"expires_at":identity::now()+120,
        "attachments":[{"policy_id":"rollback","policy_revision":"1"}]},
        "policy":{"policy_id":"rollback","policy_revision":"1","source":DENY}});
    let plan = prepare(inline.clone())
        .await?
        .error_for_status()?
        .json::<Value>()
        .await?;
    w.service.revoke_grant(&id).await?;
    assert_eq!(
        confirm(inline.clone(), plan["review_digest"].clone())
            .await?
            .status(),
        StatusCode::CONFLICT
    );
    let db = sqlx::SqlitePool::connect_with(
        sqlx::sqlite::SqliteConnectOptions::new()
            .filename(w._dir.path().join("wallet/policy.sqlite")),
    )
    .await?;
    sqlx::query("CREATE TRIGGER abort_grant BEFORE INSERT ON grants BEGIN SELECT RAISE(ABORT,'fixture'); END").execute(&db).await?;
    assert!(!w.reviewed(inline).await?.status().is_success());
    assert!(
        w.service
            .store
            .list_policies()
            .await?
            .iter()
            .all(|p| p.policy_id != "rollback")
    );
    assert_eq!(w.service.list_grants().await?.len(), 1);
    Ok(())
}

#[tokio::test]
async fn standing_owner_consent_usage_and_revocation() -> Result<()> {
    let w = PolicyWallet::open(EgressClient::hardened()?).await?;
    let mut change = json!({"grant":{"op":PRESIGN_GET,"agent_did":w.agent.did,"credential_handle":"s3","target":{"bucket":"test-bucket","key":"status"},"budget_max":null,"limit_calls":null,"expires_at":null,"step_up":false}});
    let post = |path: &str| w.owner_request(reqwest::Method::POST, path);
    for key in ["budget_max", "limit_calls", "expires_at"] {
        let mut missing = change.clone();
        missing["grant"].as_object_mut().unwrap().remove(key);
        assert!(
            !post("/authorization/prepare")
                .json(&missing)
                .send()
                .await?
                .status()
                .is_success(),
            "{key}"
        );
    }
    let duplicate = change.to_string().replace(
        "\"limit_calls\":null",
        "\"limit_calls\":2,\"limit_calls\":null",
    );
    assert!(
        !post("/authorization/prepare")
            .header("content-type", "application/json")
            .body(duplicate)
            .send()
            .await?
            .status()
            .is_success()
    );
    let mut review = Value::Null;
    for calls in [Some(1), None] {
        for expiry in [Some(identity::now() + 3600), None] {
            change["grant"]["limit_calls"] = json!(calls);
            change["grant"]["expires_at"] = json!(expiry);
            review = post("/authorization/prepare")
                .json(&change)
                .send()
                .await?
                .error_for_status()?
                .json::<Value>()
                .await?;
            assert_eq!(review["errors"], json!([]), "{review}");
            assert_eq!(
                review["required_acknowledgements"]["0"]
                    .as_array()
                    .map_or(0, Vec::len),
                usize::from(calls.is_none()) + usize::from(expiry.is_none())
            );
        }
    }
    let mut confirmation = json!({"change":change,"review_digest":review["review_digest"]});
    for invalid in [
        json!({}),
        json!({"1":["no_call_limit","no_expiry"]}),
        json!({"0":["no_call_limit","no_call_limit","no_expiry"]}),
        json!({"0":["no_budget_limit","no_call_limit","no_expiry"]}),
    ] {
        confirmation["acknowledgements"] = invalid;
        assert!(
            !post("/authorization/confirm")
                .json(&confirmation)
                .send()
                .await?
                .status()
                .is_success()
        );
    }
    assert!(w.service.list_grants().await?.is_empty());
    confirmation["acknowledgements"] = json!({"0":["no_call_limit","no_expiry"]});
    post("/authorization/confirm")
        .json(&confirmation)
        .send()
        .await?
        .error_for_status()?;
    assert!(
        !post("/authorization/confirm")
            .json(&confirmation)
            .send()
            .await?
            .status()
            .is_success()
    );
    let gid = w.service.list_grants().await?[0].id.clone();
    let rebind = json!({"policy":{"policy_id":"lifetime","policy_revision":"1","enabled":false,
        "source":r#"@max_artifact_ttl("37") permit(principal,action == Action::"s3.presign.get.v1",resource);"#},
        "rebind":[{"grant_id":gid,"grant_revision":1,"attachments":[{"policy_id":"lifetime","policy_revision":"1"}]}]});
    let prepare_rebind = || async {
        post("/authorization/prepare")
            .json(&rebind)
            .send()
            .await?
            .error_for_status()?
            .json::<Value>()
            .await
    };
    let first = prepare_rebind().await?;
    assert_eq!(
        first["required_acknowledgements"],
        confirmation["acknowledgements"]
    );
    for i in 0..9 {
        let (_, body) = w.invoke(&format!("standing-{i}"), &gid, "status").await?;
        assert_eq!(
            body["result"]["task"]["status"]["state"], STATE_COMPLETED,
            "{body}"
        );
        assert!(body.to_string().contains("X-Amz-Expires="));
    }
    assert_eq!(w.counts(&gid).await?, 9);
    confirmation["change"] = rebind.clone();
    confirmation["review_digest"] = first["review_digest"].clone();
    assert!(
        !post("/authorization/confirm")
            .json(&confirmation)
            .send()
            .await?
            .status()
            .is_success()
    );
    confirmation["review_digest"] = prepare_rebind().await?["review_digest"].clone();
    post("/authorization/confirm")
        .json(&confirmation)
        .send()
        .await?
        .error_for_status()?;
    assert_eq!(w.counts(&gid).await?, 9);
    let (_, bounded) = w.invoke("standing-bounded", &gid, "status").await?;
    assert!(
        bounded.to_string().contains("X-Amz-Expires=37"),
        "{bounded}"
    );
    w.service.revoke_grant(&gid).await?;
    let (_, body) = w.invoke("standing-after", &gid, "status").await?;
    assert!(!body.to_string().contains("X-Amz-Expires="));
    assert_eq!(w.counts(&gid).await?, 10);
    Ok(())
}

#[tokio::test]
async fn standing_signed_requests_bind_consent_and_replay() -> Result<()> {
    for action in ["request_grant", "invoke"] {
        let w = PolicyWallet::open(EgressClient::hardened()?).await?;
        let limits = json!({"reason":"review","requested_budget_max":null,"requested_limit":null,"requested_ttl_secs":null});
        let body = w.propose_limits("standing", action, limits.clone()).await?;
        let id = body["result"]["task"]["id"].as_str().unwrap();
        let task = w.service.store.get_task(id).await?.unwrap();
        let choices = TaskApproval {
            credential_handle: Some("s3".into()),
            ..Default::default()
        };
        assert!(w.service.approve_task(id, choices.clone()).await.is_err());
        let partial = choices
            .clone()
            .reviewed(&task, identity::now(), vec!["no_expiry".into()])?;
        assert!(w.service.approve_task(id, partial).await.is_err());
        let approved = choices.reviewed(
            &task,
            identity::now(),
            vec!["no_call_limit".into(), "no_expiry".into()],
        )?;
        let mut tampered = approved.clone();
        tampered.step_up = Some(false);
        assert!(w.service.approve_task(id, tampered).await.is_err());
        let result = w.service.approve_task(id, approved).await?;
        assert_eq!(result.state, STATE_COMPLETED);
        let replay = w.propose_limits("standing", action, limits).await?;
        assert_eq!(replay["result"]["task"]["id"], id);
        let grants = w.service.list_grants().await?;
        assert_eq!(grants.len(), 1);
        assert!(
            grants[0].step_up && grants[0].expires_at.is_none() && grants[0].limit_calls.is_none()
        );
        assert_eq!(grants[0].used_calls, i64::from(action == "invoke"));
    }
    Ok(())
}

#[tokio::test]
async fn standing_mixed_limits_cannot_widen_or_renew() -> Result<()> {
    let w = PolicyWallet::open(EgressClient::hardened()?).await?;
    let mixed = json!({"reason":"one file","requested_limit":null,"requested_ttl_secs":120,"requested_budget_max":null});
    for (index,bad) in [json!({}),json!(null),json!({"reason":"missing","requested_limit":1,"requested_ttl_secs":60}),json!({"reason":"float","requested_limit":1.0,"requested_ttl_secs":60,"requested_budget_max":null})].into_iter().enumerate() {
        let body=w.propose_limits(&format!("bad-{index}"),"invoke",bad).await?;
        assert!(body["result"]["task"].is_null(),"{body}");
    }
    let body = w.propose_limits("mixed", "invoke", mixed.clone()).await?;
    let id = body["result"]["task"]["id"].as_str().unwrap();
    let task = w.service.store.get_task(id).await?.unwrap();
    let reviewed = identity::now();
    let approve = |ttl| {
        TaskApproval {
            credential_handle: Some("s3".into()),
            limit_calls: Some(1),
            expires_in: Some(ttl),
            ..Default::default()
        }
        .reviewed(&task, reviewed, vec![])
    };
    assert!(w.service.approve_task(id, approve(121)?).await.is_err());
    let approval = approve(60)?;
    let listing = w
        .owner_request(reqwest::Method::GET, "/tasks")
        .send()
        .await?
        .error_for_status()?
        .json::<Value>()
        .await?;
    // Match the SDK's compact JSON, independent of Rust struct field order.
    let material = json!([
        id,
        task.canonical_request_digest,
        listing["tasks"][0]["decision"]["decision_id"],
        reviewed,
        [],
        {"credential_handle":"s3","expires_in":60,"limit_calls":1}
    ]);
    assert_eq!(
        approval.consent.as_ref().unwrap().review_digest,
        identity::sha256_hex(&serde_json::to_vec(&material)?)
    );
    let result = w.service.approve_task(id, approval).await?;
    assert_eq!(result.state, STATE_COMPLETED);
    let grant = &w.service.list_grants().await?[0];
    assert_eq!(
        (grant.limit_calls, grant.used_calls, grant.expires_at),
        (Some(1), 1, Some(reviewed + 60))
    );
    let retry = w.propose_limits("mixed-retry", "invoke", mixed).await?;
    assert!(!retry.to_string().contains(STATE_AUTH_REQUIRED));
    assert_eq!(w.service.list_grants().await?.len(), 1);
    Ok(())
}

#[tokio::test]
async fn approval_cannot_substitute_a_different_valid_scope() -> Result<()> {
    let w = PolicyWallet::open(EgressClient::hardened()?).await?;
    for action in ["request_grant", "invoke"] {
        let body = w.proposed(action, action).await?;
        let id = body["result"]["task"]["id"].as_str().unwrap();
        let task = w.service.store.get_task(id).await?.unwrap();
        let choice = TaskApproval {
            credential_handle: Some("s3".into()),
            target: Some(json!({"bucket":"test-bucket","key":"other"})),
            ..Default::default()
        }
        .reviewed(&task, identity::now(), vec![])?;
        assert!(
            w.service
                .approve_task(id, choice)
                .await
                .unwrap_err()
                .to_string()
                .contains("cannot change requested target")
        );
        assert!(w.service.list_grants().await?.is_empty());
    }
    let registry = w.service.registry();
    let adapter = registry.get(STRIPE_REFUND)?;
    let target = json!({"charge":"ch_123","currency":"usd","max_amount_cents":500});
    adapter.validate_approval_target(&target, &target)?;
    for wide in [
        json!({"currency":"usd","max_amount_cents":500}),
        json!({"charge":"ch_123","currency":"usd","max_amount_cents":501}),
    ] {
        adapter.validate_grant_target(&wide)?;
        assert!(adapter.validate_approval_target(&target, &wide).is_err());
    }
    Ok(())
}

#[tokio::test]
async fn replaced_credential_invalidates_unissued_approval() -> Result<()> {
    let w = PolicyWallet::open(EgressClient::hardened()?).await?;
    let body = w.proposed("credential-review", "request_grant").await?;
    let id = body["result"]["task"]["id"].as_str().unwrap();
    let task = w.service.store.get_task(id).await?.unwrap();
    let choice = TaskApproval {
        credential_handle: Some("s3".into()),
        ..Default::default()
    }
    .reviewed(&task, identity::now(), vec![])?;
    w.service.disconnect_account("s3").await?;
    w.service
        .connect_account(
            "s3".into(),
            Credential::Sigv4 {
                provider: "s3".into(),
                service: "s3".into(),
                region: "us-east-1".into(),
                endpoint: "https://s3.us-east-1.amazonaws.com".into(),
                access_key: "AKIAOTHER".into(),
                secret_key: zeroize::Zeroizing::new("replacement-test-key".into()),
            },
        )
        .await?;
    assert!(w.service.approve_task(id, choice).await.is_err());
    assert!(w.service.list_grants().await?.is_empty());
    Ok(())
}

#[tokio::test]
async fn pending_consent_rejects_changed_identity_even_with_same_key_id() -> Result<()> {
    let w = PolicyWallet::open(EgressClient::hardened()?).await?;
    let body = w.proposed("identity-review", "invoke").await?;
    let id = body["result"]["task"]["id"].as_str().unwrap();
    let task = w.service.store.get_task(id).await?.unwrap();
    let choice = TaskApproval {
        credential_handle: Some("s3".into()),
        ..Default::default()
    }
    .reviewed(&task, identity::now(), vec![])?;
    let db = sqlx::SqlitePool::connect_with(
        sqlx::sqlite::SqliteConnectOptions::new()
            .filename(w._dir.path().join("wallet/policy.sqlite")),
    )
    .await?;
    sqlx::query("UPDATE agents SET projection_json=json_set(projection_json,'$.version_id','rotated') WHERE did=?")
        .bind(&w.agent.did).execute(&db).await?;
    assert!(
        !w.service
            .store
            .approval_current(&task, &w.service.registry())
            .await?
    );
    assert!(w.service.approve_task(id, choice).await.is_err());
    assert!(w.service.list_grants().await?.is_empty());
    Ok(())
}

#[path = "bridge.rs"]
mod bridge;

#[tokio::test]
async fn reviewed_ceiling_reduction_preserves_usage_and_rejects_widening() -> Result<()> {
    let w = PolicyWallet::open(EgressClient::hardened()?).await?;
    let id = w.grant("status", false).await?;
    assert_eq!(w.invoke("use", &id, "status").await?.0, StatusCode::OK);
    let expires = identity::now() + 300;
    let change =
        json!({"narrow":{"grant_id":id,"grant_revision":1,"limit_calls":1,"expires_at":expires}});
    for bad in [
        json!({"limit_calls":21}),
        json!({"limit_calls":1,"expires_at":expires+600}),
        json!({"limit_calls":null}),
        json!({"budget_max":1}),
        json!({"expires_at":1}),
        json!({"target":{}}),
        json!({}),
    ] {
        let mut row = json!({"grant_id":id,"grant_revision":1});
        row.as_object_mut()
            .unwrap()
            .extend(bad.as_object().unwrap().clone());
        assert!(
            !w.reviewed(json!({"narrow":row}))
                .await?
                .status()
                .is_success()
        );
    }
    assert!(
        !w.reviewed(json!({"narrow":change["narrow"],"delete":"x"}))
            .await?
            .status()
            .is_success()
    );
    w.reviewed(change.clone()).await?.error_for_status()?;
    assert!(!w.reviewed(change).await?.status().is_success());
    let all = w.service.store.grant_revisions(&id).await?;
    assert_eq!(all.len(), 2);
    assert_eq!(all[0].limit_calls, Some(20));
    assert_eq!(all[1].limit_calls, Some(1));
    assert_eq!(all[1].expires_at, Some(expires));
    assert_eq!(all[1].target, all[0].target);
    assert!(all.iter().all(|g| g.used_calls == 1));
    assert_ne!(all[1].permit_digest, all[0].permit_digest);
    assert_ne!(w.invoke("over", &id, "status").await?.0, StatusCode::OK);
    Ok(())
}

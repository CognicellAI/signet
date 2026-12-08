use super::*;
use axum::{http::HeaderMap, response::IntoResponse};
use signet_core::telemetry::RecentEventsFilter;
use tokio::sync::Notify;

const ALLOW: &str = r#"package signet.policy
default decision := {"verdict":"allow"}
"#;
const DENY: &str = r#"package signet.policy
default decision := {"verdict":"deny","reason_code":"maintenance"}
"#;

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
                history_dir: Some(dir.path().into()),
                ..Default::default()
            },
        )
        .await?;
        browser_connect(&service, &agent, "https://app.policy.example", "fixture").await?;
        service
            .connect_account(
                "s3".into(),
                Credential::S3 {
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
                agent_did: self.agent.did.clone(),
                pinned_kid: None,
                credential_handle: "s3".into(),
                op: PRESIGN_GET.into(),
                target: json!({"bucket":"test-bucket","key":key}),
                limit_calls: 20,
                budget_max: None,
                expires_at: identity::now() + 600,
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

    async fn save(&self, id: &str, source: &str) -> Result<reqwest::Response> {
        Ok(self
            .owner_request(reqwest::Method::POST, "/policies")
            .json(&json!({"policy_id":id,"source":source}))
            .send()
            .await?)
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
async fn rego_decides_with_verified_context_and_reevaluates_owner_approval() -> Result<()> {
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
    assert_eq!(
        wallet.save("invalid", "package !").await?.status(),
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        wallet
            .save(
                "forbidden",
                r#"package signet.policy
decision := {"verdict": "allow"} if rand.intn("seed", 2) == 0
"#
            )
            .await?
            .status(),
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        wallet
            .save(
                "forbidden",
                r#"package signet.policy
decision := {"verdict": "allow"} if print(input)
"#
            )
            .await?
            .status(),
        StatusCode::BAD_REQUEST
    );

    let weekday = chrono::Utc::now().format("%u").to_string().parse::<i64>()? - 1;
    let source = format!(
        r#"package signet.policy
default decision := {{"verdict":"deny","reason_code":"context_mismatch"}}

decision := {{"verdict":"step_up","obligations":{{"max_ttl_secs":17,"max_approval_ttl_secs":60}}}} if {{
    input.subject.app_origin == "https://app.policy.example"
    input.context.wallet_labels.environment == "production"
    input.context.agent_labels.role == "reader"
    input.context.weekday_utc == {weekday}
    input.context.hour_utc >= 0
    input.context.hour_utc < 24
}}
"#
    );
    let saved = wallet
        .save("guardrail", &source)
        .await?
        .error_for_status()?
        .json::<Value>()
        .await?;
    assert_eq!(
        saved["policy_revision"],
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
    assert_eq!(stored.expires_at - stored.created_at, 60);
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
    wallet
        .save("guardrail", &source)
        .await?
        .error_for_status()?;
    let completed = wallet
        .service
        .approve_task(task_id, serde_json::from_value(json!({}))?)
        .await?;
    assert_eq!(completed.state, STATE_COMPLETED);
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
        wallet.invoke("policy-step-up", &grant, "status").await?.1["result"]["task"]["id"],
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
        event.audit.pdp_engine.as_deref() == Some("regorus")
            && event.audit.policy_revision.as_deref() == saved["policy_revision"].as_str()
            && event.audit.decision_id.is_some()
            && event
                .audit
                .obligations_applied
                .as_deref()
                .is_some_and(|values| values.contains("max_ttl_secs"))
    }));
    let listed = wallet
        .owner_request(reqwest::Method::GET, "/policies")
        .send()
        .await?
        .error_for_status()?
        .json::<Value>()
        .await?;
    assert_eq!(listed["policies"].as_array().unwrap().len(), 1);
    wallet
        .owner_request(reqwest::Method::DELETE, "/policies/guardrail")
        .send()
        .await?
        .error_for_status()?;
    assert!(wallet.service.store.list_policies().await?.is_empty());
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
            "pdp_credential_handle":"enterprise","pdp_wallet_extensions":true,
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

    for (mode, reason) in [
        (1, "deny"),
        (4, "authzen_evaluation_failed"),
        (5, "pdp_timeout"),
        (7, "authzen_evaluation_failed"),
    ] {
        fixture.mode.store(mode, Ordering::SeqCst);
        let (status, result) = wallet
            .invoke(&format!("deny-{mode}"), &grant, "status")
            .await?;
        assert_eq!(status, StatusCode::FORBIDDEN, "{result}");
        assert_eq!(result["error"]["message"], reason);
    }
    assert_eq!(wallet.counts(&grant).await?, 0);
    fixture.mode.store(2, Ordering::SeqCst);
    let (_, pending) = wallet.invoke("remote-approval", &grant, "status").await?;
    assert_eq!(
        pending["result"]["task"]["status"]["state"],
        STATE_AUTH_REQUIRED
    );
    let task_id = pending["result"]["task"]["id"].as_str().unwrap();
    let completed = wallet
        .service
        .approve_task(task_id, serde_json::from_value(json!({}))?)
        .await?;
    assert_eq!(completed.state, STATE_COMPLETED);
    assert_eq!(wallet.counts(&grant).await?, 1);
    fixture.mode.store(3, Ordering::SeqCst);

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
            Credential::Stripe {
                api_key: zeroize::Zeroizing::new("sk_fixture_test_policy".into()),
            },
        )
        .await?;
    let budget_grant = wallet
        .service
        .create_grant(&NewGrant {
            agent_did: wallet.agent.did.clone(),
            pinned_kid: None,
            credential_handle: "stripe".into(),
            op: STRIPE_REFUND.into(),
            target: json!({"charge":"ch_fixture","currency":"usd","max_amount_cents":1000}),
            limit_calls: 2,
            budget_max: Some(1000),
            expires_at: identity::now() + 600,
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
    assert_eq!(denied["error"]["message"], "pdp_obligation_exceeded");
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
                && line.contains("pdp_timeout"))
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
    assert_eq!(result["error"]["message"], "maintenance");
    assert_eq!(wallet.counts(&grant).await?, 0);
    assert_eq!(fixture.evaluations.load(Ordering::SeqCst), 1);
    Ok(())
}

#[tokio::test]
async fn installed_rego_tampering_fails_closed() -> Result<()> {
    let wallet = PolicyWallet::open(EgressClient::hardened()?).await?;
    let grant = wallet.grant("status", false).await?;
    let invalid_schema = r#"package signet.policy
default decision := 5
"#;
    assert_eq!(
        wallet.save("invalid", invalid_schema).await?.status(),
        StatusCode::BAD_REQUEST
    );
    let bad_obligation = r#"package signet.policy
default decision := {"verdict":"allow"}
decision := {"verdict":"allow","obligations":{"unknown":1}} if input.action.op != ""
"#;
    wallet
        .save("invalid-decision", bad_obligation)
        .await?
        .error_for_status()?;
    let (status, denied) = wallet
        .invoke("invalid-obligation", &grant, "status")
        .await?;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(denied["error"]["message"], "rego_evaluation_failed");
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
    assert_eq!(denied["error"]["message"], "rego_evaluation_failed");
    assert_eq!(wallet.counts(&grant).await?, 0);
    Ok(())
}

#[tokio::test]
async fn current_policy_shortens_pending_approval_from_task_creation() -> Result<()> {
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

    // Age one request without sleeping or changing its original deadline.
    let options = sqlx::sqlite::SqliteConnectOptions::new()
        .filename(wallet._dir.path().join("wallet/policy.sqlite"));
    let db = sqlx::SqlitePool::connect_with(options).await?;
    let aged = sqlx::query("UPDATE tasks SET created_at = created_at - 90 WHERE id = ?1")
        .bind(late_id)
        .execute(&db)
        .await?;
    assert_eq!(aged.rows_affected(), 1);
    let late_task = wallet.service.store.get_task(late_id).await?.unwrap();
    assert!(late_task.expires_at > identity::now());
    assert!(late_task.created_at + 60 <= identity::now());

    wallet
        .save(
            "shorter-approval",
            r#"package signet.policy
default decision := {"verdict":"allow","obligations":{"max_approval_ttl_secs":60}}
"#,
        )
        .await?
        .error_for_status()?;
    let error = wallet
        .service
        .approve_task(late_id, serde_json::from_value(json!({}))?)
        .await
        .unwrap_err();
    assert_eq!(error.to_string(), "task approval expired");
    let canceled = wallet.service.store.get_task(late_id).await?.unwrap();
    assert_eq!(canceled.state, STATE_CANCELED);
    assert_eq!(canceled.error.as_deref(), Some("approval_expired"));
    assert_eq!(canceled.expires_at, late_task.created_at + 60);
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
            (None, "no matching active grant"),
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
    assert_eq!(fixtures.len(), 8);
    for (template, cases) in fixtures {
        let source = std::fs::read_to_string(library.join(format!("{template}.rego")))?;
        for case in cases {
            let result = signet_core::pdp::simulate(
                &Default::default(),
                &[],
                &case["input"],
                Some(source.clone()),
            )
            .await?;
            let result = serde_json::to_value(result)?;
            assert_eq!(
                result["verdict"], case["verdict"],
                "{template}: {case}; {result}"
            );
            let expected = case["obligations"].as_object();
            for (key, value) in result["obligations"].as_object().unwrap() {
                assert_eq!(
                    value,
                    expected
                        .and_then(|fields| fields.get(key))
                        .unwrap_or(&Value::Null),
                    "{template}: {key}: {case}; {result}"
                );
            }
            assert_ne!(
                result["reason_code"], "rego_evaluation_failed",
                "{template}: {case}"
            );
        }
    }
    Ok(())
}

fn policy_cli(wallet_dir: &Path, args: &[&str]) -> Result<std::process::Output> {
    Ok(Command::new(env!("CARGO_BIN_EXE_signet-core"))
        .arg("--dir")
        .arg(wallet_dir)
        .arg("--passphrase-file")
        .arg(wallet_dir.join("nonexistent-passphrase"))
        .args(args)
        .output()?)
}

fn policy_cli_json(wallet_dir: &Path, args: &[&str]) -> Result<Value> {
    let output = policy_cli(wallet_dir, args)?;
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
    let office = include_str!("../../policies/library/office-hours.rego");
    wallet
        .save("office-hours", office)
        .await?
        .error_for_status()?;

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
    input["context"]["weekday_utc"] = json!(0);
    let input_path = wallet._dir.path().join("input.json");
    let draft_path = wallet._dir.path().join("draft.rego");
    let input_arg = input_path.to_str().unwrap();
    let draft_arg = draft_path.to_str().unwrap();
    let test = ["policy", "test", "--input", input_arg];

    input["context"]["hour_utc"] = json!(18);
    std::fs::write(&input_path, serde_json::to_vec(&input)?)?;
    let result = run(&test)?;
    assert_eq!(result["verdict"], "step_up");
    assert_eq!(result["reason_code"], "outside_office_hours");
    assert_eq!(result["obligations"]["max_approval_ttl_secs"], 120);

    std::fs::write(&draft_path, ALLOW)?;
    let result = run(&[
        "policy", "test", "--input", input_arg, "--policy", draft_arg,
    ])?;
    assert_eq!(result["verdict"], "allow");
    assert_eq!(result["evaluations"][1]["policy_id"], "draft");

    input["context"]["hour_utc"] = json!(10);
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
    let wallet = init_wallet_dir(&directory, "https://samples.example", false).await?;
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

    // This installed manifest replaces a native adapter with the same operation ID.
    let input = policy_cli_json(&directory, &["policy", "sample", "--op", STRIPE_REFUND])?;
    assert_eq!(input["action"]["manifest_sha256"], stripe);
    assert_eq!(
        input["resource"]["grant_target"]["step_up_above_cents"],
        500
    );
    assert_eq!(input["resource"]["budget_amount"], 500);
    Ok(())
}

#[tokio::test]
async fn policy_named_simulate_can_be_evaluated_and_deleted() -> Result<()> {
    let wallet = PolicyWallet::open(EgressClient::hardened()?).await?;
    wallet.save("simulate", DENY).await?.error_for_status()?;
    let path = "/policies/simulate";
    let run = || {
        wallet
            .owner_request(reqwest::Method::POST, path)
            .json(&json!({"input":{}}))
            .send()
    };
    assert_eq!(
        run().await?.error_for_status()?.json::<Value>().await?["verdict"],
        "deny"
    );
    let delete = || wallet.owner_request(reqwest::Method::DELETE, path).send();
    assert_eq!(delete().await?.status(), StatusCode::NO_CONTENT);
    assert_eq!(delete().await?.status(), StatusCode::NOT_FOUND);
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
    let empty_input = json!({"example":""});
    let content_bytes = MAX_SIMULATION_INPUT_BYTES - serde_json::to_vec(&empty_input)?.len();
    let input = json!({"example": "x".repeat(content_bytes)});
    let draft = format!(
        "{ALLOW}#{}",
        "\\".repeat(MAX_POLICY_BYTES - ALLOW.len() - 1)
    );
    let input_path = root.join("input.json");
    let draft_path = root.join("candidate.rego");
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
    let installed = route()
        .json(&json!({"input":{}}))
        .send()
        .await?
        .error_for_status()?
        .json::<Value>()
        .await?;
    assert_eq!(installed["reason_code"], "maintenance");
    assert_eq!(installed["evaluations"][1]["policy_id"], "maintenance");

    let invalid = route()
        .json(&json!({"input":{}, "policy_source":"package wrong\ndefault decision := 1"}))
        .send()
        .await?;
    assert_eq!(invalid.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        invalid.json::<Value>().await?["error"],
        "expected package signet.policy"
    );

    let draft = r#"package signet.policy
default decision := {"verdict":"allow"}
decision := {"verdict":"allow","obligations":{"unknown":1}} if input.action.op == "example.op"
"#;
    let runtime = route()
        .json(&json!({"input":{"action":{"op":"example.op"}}, "policy_source":draft}))
        .send()
        .await?
        .error_for_status()?
        .json::<Value>()
        .await?;
    assert_eq!(runtime["verdict"], "deny");
    assert_eq!(runtime["reason_code"], "rego_evaluation_failed");
    assert_eq!(runtime["evaluations"][1]["policy_id"], "draft");

    let allowed = route()
        .json(&json!({"input":{}, "policy_source":ALLOW}))
        .send()
        .await?
        .error_for_status()?
        .json::<Value>()
        .await?;
    assert_eq!(allowed["verdict"], "allow");
    assert_eq!(allowed["authzen_skipped"], true);
    assert_eq!(
        allowed["evaluations"][2]["reason_code"],
        "authzen_skipped_in_simulation"
    );
    assert_eq!(allowed["evaluations"][2]["verdict"], Value::Null);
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
            Credential::Stripe {
                api_key: zeroize::Zeroizing::new("sk_fixture_test_policy".into()),
            },
        )
        .await?;
    let grant = wallet
        .service
        .create_grant(&NewGrant {
            agent_did: wallet.agent.did.clone(),
            pinned_kid: None,
            credential_handle: "stripe".into(),
            op: STRIPE_REFUND.into(),
            target: json!({"charge":"ch_fixture","currency":"usd","max_amount_cents":1000}),
            limit_calls: 2,
            budget_max: Some(1000),
            expires_at: identity::now() + 600,
            step_up: false,
            approval_ttl: 300,
        })
        .await?;
    let source = include_str!("../../policies/library/amount-step-up.rego")
        .replace("review_threshold := 1000", "review_threshold := 400")
        .replace("hard_ceiling := 10000", "hard_ceiling := 600");
    let mut simulated = vec![];
    for amount in [500, 601] {
        let result = wallet
            .owner_request(reqwest::Method::POST, "/policies/simulate")
            .json(&json!({"input":{"resource":{"budget_amount":amount}}, "policy_source":source}))
            .send()
            .await?
            .error_for_status()?
            .json::<Value>()
            .await?;
        simulated.push(result);
    }
    assert_eq!(simulated[0]["verdict"], "step_up");
    assert_eq!(simulated[1]["verdict"], "deny");
    wallet
        .save("refund-amount", &source)
        .await?
        .error_for_status()?;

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
            assert_eq!(
                response["error"]["message"],
                simulated[index]["reason_code"]
            );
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
                    && event.audit.policy_id.as_deref() == Some("refund-amount")
                    && event.decision.as_deref() == result["verdict"].as_str()
                    && event.reason_code.as_deref() == result["reason_code"].as_str()
            }),
            "{result}; {events:?}"
        );
    }
    Ok(())
}

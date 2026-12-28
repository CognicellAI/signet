//! Test-only adapter. Every quote pins the entire itinerary and final cost.
//! No provider credentials, clock overrides or adapters enter a production build.
use super::*;
use crate::{
    identity::{self, LocalIdentity, TEST_TIME},
    policy::{
        AgentConnection, STATE_AUTH_REQUIRED, STATE_COMPLETED, TaskApproval, TaskRecord,
        authoring::*,
    },
    runtime::{self, RequestProofHeaders, WalletService},
    transfer,
    vault::Vault,
};
use age::secrecy::SecretString;
use anyhow::ensure;
use serde_json::json;
use std::{
    cell::Cell,
    sync::atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst},
};
tokio::task_local!(pub(super) static ADAPTER: Arc<Mock>);
const OP: &str = "travel.flight.book.v1";
const END: i64 = 1797660000;
const START: i64 = END - 3600;
const RULE: &str = r#"@effect("step_up")
@reason("business_class")
forbid(principal, action == Action::"travel.flight.book.v1", resource)
when {
    context.args.cabin == "business" &&
    !context.approved_step_ups.contains("business-review@1")
};"#;
#[derive(Default)]
pub(super) struct Mock {
    purchases: AtomicUsize,
    pause: AtomicBool,
    first_effect: AtomicBool,
    prepared: tokio::sync::Notify,
    resume: tokio::sync::Notify,
    revised: AtomicBool,
    removed: AtomicBool,
}
fn quote(cabin: &str, price: i64) -> Value {
    json!({"traveler":"owner","itinerary":"ORD-SEA / 2027-01-10 / Demo 42","cabin":cabin,"price":price,"quote":format!("Q-{cabin}-{price}")})
}
#[async_trait]
impl CapabilityAdapter for Mock {
    fn operation(&self) -> &str {
        OP
    }
    fn provider_kind(&self) -> &str {
        "sample"
    }
    fn description(&self) -> &str {
        "Book one itinerary, including taxes and fees"
    }
    fn meta(&self) -> AdapterMeta {
        AdapterMeta {
            boundary: EnforcementBoundary::WalletExecuted,
            supports_idempotency_key: true,
            budget_field: Some("price".into()),
        }
    }
    fn budget_unit(&self, _: &Value) -> Result<String> {
        Ok("USD_MINOR".into())
    }
    fn money_metadata(&self) -> Value {
        json!({"currency":"USD","unit":"USD_MINOR","digits":2})
    }
    fn supported_obligations(&self) -> &'static [&'static str] {
        if self.removed.load(SeqCst) {
            &[]
        } else {
            &["max_response_bytes"]
        }
    }
    fn input_schema(&self) -> Value {
        json!({"type":"object","additionalProperties":false,"properties":{"traveler":{"type":"string"},"itinerary":{"type":"string"},"quote":{"type":"string"},"cabin":{"type":"string","enum":["economy","business"]},"price":{"type":"integer","minimum":1}},"required":["traveler","itinerary","quote","cabin","price"]})
    }
    fn grant_target_schema(&self) -> Value {
        json!({"type":"object","additionalProperties":false,"properties":{"traveler":{"type":"string"}},"required":["traveler"]})
    }
    fn output_schema(&self) -> Value {
        json!({"type":"object","properties":{"receipt":{"type":"string"}}})
    }
    fn sample_arguments(&self) -> Option<Value> {
        Some(quote("business", 120000))
    }
    fn validate_grant_target(&self, t: &Value) -> Result<()> {
        ensure!(*t == json!({"traveler":"owner"}), "unverified traveler");
        Ok(())
    }
    fn request_deadline(&self, args: &Value) -> Option<i64> {
        Some(if args["price"] == 119999 {
            START + 10
        } else {
            END + 300
        })
    }
    fn validate_args(&self, args: &Value) -> Result<()> {
        ensure!(
            !self.revised.load(SeqCst) && identity::now() < self.request_deadline(args).unwrap(),
            "quote invalidated"
        );
        ensure!(
            [
                ("economy", 200000),
                ("economy", 200001),
                ("economy", 5000),
                ("economy", 90000),
                ("business", 100000),
                ("business", 120000),
                ("business", 119999)
            ]
            .iter()
            .any(|(c, p)| *args == quote(c, *p)),
            "unknown or changed quote"
        );
        Ok(())
    }
    fn summarize_args(&self, args: &Value) -> Result<Value> {
        self.validate_args(args)?;
        Ok(args.clone())
    }
    async fn execute(
        &self,
        _: &dyn CustodyBackend,
        egress: &EgressClient,
        _: &str,
        _: Option<&str>,
        target: &Value,
        args: &Value,
        _: DispatchBounds,
    ) -> Result<DispatchResult> {
        self.validate_grant_target(target)?;
        self.validate_args(args)?;
        if self.pause.swap(false, SeqCst) {
            if self.first_effect.swap(false, SeqCst) {
                egress.clone().begin_dispatch().await?;
                self.purchases.fetch_add(1, SeqCst);
            }
            self.prepared.notify_one();
            self.resume.notified().await;
        }
        egress.begin_dispatch().await?;
        self.purchases.fetch_add(1, SeqCst);
        Ok(DispatchResult {
            payload: json!({"receipt":"fixture"}),
            provider_status: Some(200),
            artifact_expires_at: None,
        })
    }
}
async fn invoke(
    service: &WalletService,
    agent: &LocalIdentity,
    id: Option<&str>,
    args: Value,
) -> Result<TaskRecord> {
    let wallet = service.store.wallet_did();
    let payload = json!({"op":OP,"action":"invoke","grant_id":id,"wallet_did":wallet,"request_id":identity::nonce(),"args":args});
    let raw = serde_json::to_vec(&payload)?;
    let claims = identity::RequestProofClaims {
        iss: agent.did.clone(),
        aud: wallet,
        purpose: identity::REQUEST_INTEGRITY_PURPOSE.into(),
        content_sha256: identity::sha256_hex(&raw),
        jti: identity::nonce(),
        iat: identity::now(),
        exp: identity::now() + 60,
    };
    let token = agent
        .sign(identity::REQUEST_PROOF_TYP, &json!(claims))
        .await?;
    let (header, verified) = service
        .verify_a2a_request(&RequestProofHeaders::bearer(&token), &raw)
        .await?;
    service
        .handle_send_message_task(&header, &verified, payload, None)
        .await
}
async fn publish(service: &WalletService, change: Value) -> Result<Value> {
    let ctx = ContextData {
        verification: Default::default(),
        registry: &service.registry(),
        accounts: &service.custody.accounts().await,
    };
    let plan = service
        .store
        .prepare(&ctx, &serde_json::from_value(change.clone())?)
        .await?;
    let req =
        serde_json::from_value(json!({"change":change,"review_digest":plan["review_digest"]}))?;
    let (ok, receipt) = service.store.confirm(&ctx, &req).await?;
    ensure!(ok, "{receipt}");
    Ok(receipt)
}
// Independent visual client. The UI selection compiles locally and the
// only transport it uses is the documented authenticated owner router.
async fn request(wallet: &Arc<WalletService>, path: &str, body: Option<Value>) -> Result<Value> {
    use axum::{
        body::{Body, to_bytes},
        http::Request,
    };
    use tower::ServiceExt;
    let router = crate::owner::router(wallet.clone(), "127.0.0.1:8091".parse()?);
    let request = Request::builder()
        .uri(format!("/api/v1/{path}"))
        .method(if body.is_some() { "POST" } else { "GET" })
        .header("host", "127.0.0.1:8091")
        .header("content-type", "application/json")
        .header("authorization", format!("Bearer {}", wallet.owner_token))
        .body(Body::from(serde_json::to_vec(&body)?))?;
    let response = router.oneshot(request).await?;
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 1024 * 1024).await?;
    ensure!(
        status.is_success(),
        "{status} {}",
        String::from_utf8_lossy(&bytes)
    );
    Ok(serde_json::from_slice(&bytes)?)
}
async fn visual(wallet: &Arc<WalletService>, grant: &Value) -> Result<Value> {
    let description = request(wallet, "authorization/describe", None).await?;
    let spec = description["operations"]
        .as_array()
        .unwrap()
        .iter()
        .find(|o| o["operation"] == OP)
        .unwrap();
    assert!(description["description_digest"].is_string());
    let choice = &spec["input_schema"]["properties"]["cabin"]["enum"][1];
    let source = format!(
        r#"@effect("step_up")
@reason("business_class")
forbid(principal, action == Action::"{OP}", resource)
when {{
    context.args.cabin == {choice} &&
    !context.approved_step_ups.contains("business-review@1")
}};"#
    );
    let policy = json!({"policy_id":"business-review","policy_revision":"1","source":source});
    let validated = request(wallet, "authorization/validate", Some(policy.clone())).await?;
    assert_eq!(
        validated["source_digest"],
        identity::sha256_hex(RULE.as_bytes())
    );
    request(
        wallet,
        "authorization/prepare",
        Some(json!({"grant":grant,"policy":policy})),
    )
    .await
}

// The SDK live suite opts into a real second client. Keep the adapter and
// deterministic clock scoped to the test even on axum connection tasks.
async fn travel_client(
    service: &Arc<WalletService>,
    python: std::ffi::OsString,
    plan: &Value,
    cases: &Value,
) -> Result<Value> {
    use std::process::{Command, Stdio};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let mock = ADAPTER.with(Arc::clone);
    let app = crate::owner::router(service.clone(), addr).layer(axum::middleware::from_fn(
        move |req: axum::extract::Request, next: axum::middleware::Next| {
            let adapter = mock.clone();
            async move {
                TEST_TIME
                    .scope(Cell::new(START), ADAPTER.scope(adapter, next.run(req)))
                    .await
            }
        },
    ));
    let data = json!({"token": service.owner_token, "url":format!("http://{addr}"),
        "change":plan["change"], "cases":cases, "digest":plan["review_digest"]});
    let child = tokio::task::spawn_blocking(move || -> Result<Value> {
        let mut child = Command::new(python)
            .arg("sdk/owner/tests/travel_client.py")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()?;
        serde_json::to_writer(child.stdin.take().unwrap(), &data)?;
        let output = child.wait_with_output()?;
        ensure!(output.status.success(), "travel client failed");
        Ok(serde_json::from_slice(&output.stdout)?)
    });
    tokio::select! {
        result = child => result?,
        _ = axum::serve(listener,app) => anyhow::bail!("travel wallet stopped"),
    }
}

#[tokio::test]
async fn owner_travel() -> Result<()> {
    let mock = Arc::new(Mock::default());
    TEST_TIME
        .scope(
            Cell::new(START),
            ADAPTER.scope(mock.clone(), Box::pin(exercise(mock))),
        )
        .await
}
async fn exercise(mock: Arc<Mock>) -> Result<()> {
    let root = tempfile::tempdir()?;
    let dir = root.path().join("wallet");
    let mut builder = std::fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(&dir)?;
    let pass = SecretString::from("fixture-password-long".to_owned());
    let identity = LocalIdentity::create_with_service(
        "https://wallet.example",
        false,
        Some("http://127.0.0.1:8090/a2a"),
        None,
    )
    .await?;
    transfer::private_write(&dir.join("did.jsonl"), identity.history.as_bytes(), false)?;
    Vault {
        identity: Some(identity),
        ..Default::default()
    }
    .save(&dir.join("wallet.age"), &pass, true)?;
    let service = runtime::open_with_config(&dir, pass.clone(), Default::default()).await?;
    let agent = LocalIdentity::create("https://planner.example", false).await?;
    let other = LocalIdentity::create("https://second.example", false).await?;
    for a in [&agent, &other] {
        service
            .store
            .upsert_agent(
                &a.did,
                &a.history,
                Some(AgentConnection {
                    proof_jti: identity::nonce(),
                    challenge: identity::nonce(),
                    proof_expires_at: START + 60,
                    app_origin: "https://app.example".into(),
                    account_label: "Trip Planner".into(),
                }),
            )
            .await?;
    }
    service.connect_account("personal".into(),serde_json::from_value(json!({"type":"http_auth","provider":"sample","origin":"https://api.example","auth":{"scheme":"bearer","token":"private-fixture-token"}}))?).await?;
    let ctx = ContextData {
        verification: Default::default(),
        registry: &service.registry(),
        accounts: &service.custody.accounts().await,
    };
    let grant = json!({"op":OP,"credential_handle":"personal","target":{"traveler":"owner"},"agent_did":agent.did,"limit_calls":2,"budget_max":200000,"step_up":false,"expires_at":END});
    for mask in 0..8 {
        let mut draft = grant.clone();
        let mut required = Vec::new();
        for (bit, key, ack) in [
            (1, "budget_max", "no_budget_limit"),
            (2, "limit_calls", "no_call_limit"),
            (4, "expires_at", "no_expiry"),
        ] {
            if mask & bit != 0 {
                draft[key] = Value::Null;
                required.push(ack);
            }
        }
        let change = serde_json::from_value(json!({"grant":draft}))?;
        let review = service.store.prepare(&ctx, &change).await?;
        assert_eq!(review["errors"], json!([]));
        let expected = if mask == 0 {
            json!({})
        } else {
            json!({"0":required})
        };
        assert_eq!(review["required_acknowledgements"], expected);
        let cases = serde_json::from_value::<Vec<Scenario>>(
            json!([{"grant_id":"$new","args":quote("economy",5000)}]),
        )?;
        let simulation = service.store.preview(&ctx, &change, &cases).await?;
        assert_eq!(simulation["results"][0]["candidate"]["verdict"], "allow");
    }
    let pin = json!({"policy_id":"business-review","policy_revision":"1"});
    let mut pinned = grant.clone();
    pinned["attachments"] = json!([pin]);
    let policy = json!({"policy_id":"business-review","policy_revision":"1","source":RULE});
    let inline = json!({"policy":policy,"grant":pinned});
    let store = &service.store;
    let preview = |change: Value, cases: Value| async {
        store
            .preview(
                &ctx,
                &serde_json::from_value(change)?,
                &serde_json::from_value::<Vec<Scenario>>(cases)?,
            )
            .await
    };
    let business = quote("business", 120000);
    let economy = quote("economy", 5000);
    let over = quote("economy", 200001);
    let exact = quote("economy", 200000);
    let mut missing = business.clone();
    missing.as_object_mut().unwrap().remove("price");
    let suite = json!([
        {"grant_id":"$new","args":exact},{"grant_id":"$new","args":over},{"grant_id":"$new","args":business,"if_approved":true},
        {"grant_id":"$new","args":business,"used_calls":1,"budget_spent":90000},{"grant_id":"$new","args":economy,"used_calls":2},
        {"grant_id":"$new","args":economy,"occurred_at":END},{"grant_id":"$new","args":missing},{"grant_id":"$new","args":quote("other",5000)}
    ]);
    let result = preview(inline.clone(), suite.clone()).await?;
    for (index, expected) in [
        "allow", "deny", "step_up", "deny", "deny", "deny", "invalid", "invalid",
    ]
    .iter()
    .enumerate()
    {
        assert_eq!(
            result["results"][index]["candidate"]["verdict"], *expected,
            "{}",
            result["results"][index]
        );
    }
    assert_eq!(
        result["results"][2]["candidate"]["if_approved"]["verdict"],
        "allow"
    );
    assert!(
        service.list_grants().await?.is_empty()
            && service.store.list_policies().await?.is_empty()
            && service.list_tasks(Default::default()).await?.is_empty()
    );
    assert_eq!(mock.purchases.load(SeqCst), 0);
    let visual_plan = visual(&service, &pinned).await?;
    assert_eq!(visual_plan["review_digest"], result["review_digest"]);
    let receipt = if let Some(python) = std::env::var_os("SIGNET_TRAVEL_PYTHON") {
        travel_client(&service, python, &visual_plan, &suite).await?
    } else {
        request(&service, "authorization/confirm",
            Some(json!({"change":visual_plan["change"],"review_digest":visual_plan["review_digest"]}))).await?
    };
    let listing = request(&service, "policies", None).await?;
    assert_eq!(listing["policies"][0]["source"], RULE);
    assert!(!listing.to_string().contains("private-fixture-token"));
    assert_eq!(receipt["review_digest"], result["review_digest"]);
    let id = receipt["issued"]["id"].as_str().unwrap();
    // A pin on the first grant cannot protect the proposed second grant.
    let unpinned = request(
        &service,
        "authorization/prepare",
        Some(json!({"grant":grant, "policy":policy})),
    )
    .await?;
    assert!(
        unpinned["warnings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|w| w.as_str().unwrap().contains("does not apply to this grant"))
    );
    let new = || async {
        Ok::<String, anyhow::Error>(
            publish(&service, json!({"grant":pinned})).await?["issued"]["id"]
                .as_str()
                .unwrap()
                .into(),
        )
    };
    let mut second = grant.clone();
    second["agent_did"] = json!(other.did);
    let sibling = publish(&service, json!({"grant":second})).await?;
    let other_id = sibling["issued"]["id"].as_str().unwrap();
    let compare = preview(
        json!({}),
        json!([{"grant_id":id,"args":business},{"grant_id":other_id,"args":business}]),
    )
    .await?;
    assert_eq!(
        compare["results"][0]["candidate"]["step_up_policy_ids"],
        json!(["business-review@1"])
    );
    assert_eq!(compare["results"][1]["candidate"]["verdict"], "allow");
    for bad in [missing, quote("other", 5000), over] {
        assert!(invoke(&service, &agent, Some(id), bad).await.is_err());
    }
    let pending = invoke(&service, &agent, Some(id), business.clone()).await?;
    assert_eq!(pending.state, STATE_AUTH_REQUIRED);
    assert!(
        !pending
            .to_a2a_task(START)
            .to_string()
            .contains("business-review")
    );
    assert_eq!(mock.purchases.load(SeqCst), 0);
    let approve = || service.approve_task(&pending.id, TaskApproval::default());
    let (a, b) = tokio::join!(approve(), approve());
    assert!(a.is_ok() || b.is_ok());
    assert_eq!(mock.purchases.load(SeqCst), 1);
    let buy = |id: &str, args: Value| {
        let id = id.to_owned();
        let service = &service;
        let agent = &agent;
        async move { invoke(service, agent, Some(&id), args).await }
    };
    let fresh = new().await?;
    assert_eq!(buy(&fresh, exact).await?.state, STATE_COMPLETED);
    let used = new().await?;
    let waiting = buy(&used, business.clone()).await?;
    let smaller = buy(&used, quote("business", 100000)).await?;
    let current = |listing: &Value, task: &TaskRecord| {
        listing["tasks"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["id"] == task.id)
            .unwrap()["approval_current"]
            .as_bool()
            .unwrap()
    };
    assert!(current(&request(&service, "tasks", None).await?, &waiting));
    buy(&used, quote("economy", 90000)).await?;
    let tasks = request(&service, "tasks", None).await?;
    assert!(!current(&tasks, &waiting));
    assert!(current(&tasks, &smaller));
    let _ = service.approve_task(&waiting.id, Default::default()).await;
    assert_eq!(mock.purchases.load(SeqCst), 3);
    assert!(buy(&used, business.clone()).await.is_err());
    buy(&used, economy.clone()).await?;
    assert!(!current(&request(&service, "tasks", None).await?, &smaller));
    assert!(buy(&used, economy.clone()).await.is_err());
    assert_eq!(mock.purchases.load(SeqCst), 4);
    assert!(
        invoke(&service, &agent, None, economy.clone())
            .await
            .is_err()
    );
    assert_eq!(
        preview(
            json!({}),
            json!([{"op":OP,"agent_did":agent.did,"args":economy}])
        )
        .await?["results"][0]["candidate"]["reason_code"],
        "ambiguous_grant_selection"
    );
    let active = new().await?;
    let pending = buy(&active, business.clone()).await?;
    mock.revised.store(true, SeqCst);
    assert!(
        service
            .approve_task(&pending.id, Default::default())
            .await
            .is_err()
    );
    mock.revised.store(false, SeqCst);
    let short = buy(&active, quote("business", 119999)).await?;
    assert_eq!(short.expires_at, START + 10);
    TEST_TIME.with(|t| t.set(START + 10));
    let _ = service.approve_task(&short.id, Default::default()).await;
    let pending = buy(&active, business.clone()).await?;
    service.revoke_grant(&active).await?;
    let _ = service.approve_task(&pending.id, Default::default()).await;
    let freeze = json!({"policy":{"policy_id":"freeze","enabled":true,"source":"forbid(principal,action,resource);"}});
    assert_eq!(
        preview(freeze.clone(), json!([{"grant_id":id,"args":business}])).await?["results"][0]["candidate"]
            ["verdict"],
        "deny"
    );
    // Pause between credential preparation and the irreversible effect.
    // Release the reservation only if no effect has already been attempted.
    for reason in ["deadline", "revocation", "partial", "policy"] {
        let gid = new().await?;
        mock.pause.store(true, SeqCst);
        mock.first_effect.store(reason == "partial", SeqCst);
        let interrupt = async {
            tokio::time::timeout(std::time::Duration::from_secs(5), mock.prepared.notified())
                .await
                .unwrap();
            match reason {
                "deadline" => TEST_TIME.with(|t| t.set(t.get() + 3)),
                "revocation" | "partial" => service.revoke_grant(&gid).await.unwrap(),
                _ => {
                    publish(&service, freeze.clone()).await.unwrap();
                }
            }
            mock.resume.notify_one();
        };
        let (outcome, ()) = tokio::join!(buy(&gid, economy.clone()), interrupt);
        assert_eq!(outcome?.state, crate::policy::STATE_FAILED, "{reason}");
        assert_eq!(
            mock.purchases.load(SeqCst),
            if matches!(reason, "partial" | "policy") {
                5
            } else {
                4
            }
        );
        let row = service
            .list_grants()
            .await?
            .into_iter()
            .find(|g| g.id == gid)
            .unwrap();
        assert_eq!(
            (row.used_calls, row.budget_spent),
            if reason == "partial" {
                (1, 5000)
            } else {
                (0, 0)
            }
        );
    }
    assert!(buy(id, business.clone()).await.is_err());
    publish(&service,json!({"policy":{"policy_id":"freeze","enabled":false,"source":"forbid(principal,action,resource);"}})).await?;
    let bound: Publication = serde_json::from_value(
        json!({"policy_id":"cap","source":format!(r#"@max_response_bytes("19") permit(principal,action == Action::"{OP}",resource);"#)}),
    )?;
    bound.validate(ctx.registry)?;
    mock.removed.store(true, SeqCst);
    assert!(bound.validate(ctx.registry).is_err());
    mock.removed.store(false, SeqCst);
    let cases = json!([{"grant_id":id,"args":business},{"grant_id":other_id,"args":business},{"grant_id":active,"args":business}]);
    let before = preview(json!({}), cases.clone()).await?;
    let archive = root.path().join("handoff.age");
    let restored = root.path().join("restored");
    service.release_instance_lock();
    transfer::export(&dir, &archive, &pass, true).await?;
    transfer::restore(&restored, &archive, &pass, true).await?;
    let next = runtime::open_with_config(&restored, pass, Default::default()).await?;
    let after = request(&next, "policies/simulate", Some(json!({"scenarios":cases}))).await?;
    for i in 0..3 {
        for field in [
            "verdict",
            "step_up_policy_ids",
            "mandatory_bounds",
            "firing_policy_ids",
            "reason_code",
        ] {
            assert_eq!(
                before["results"][i]["candidate"][field],
                after["results"][i]["candidate"][field]
            );
        }
    }
    assert!(buy(id, business.clone()).await.is_err());
    TEST_TIME.with(|t| t.set(END));
    assert!(invoke(&next, &agent, Some(id), economy).await.is_err());
    assert_eq!(mock.purchases.load(SeqCst), 5);
    Ok(())
}

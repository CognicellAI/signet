//! Explicit fixture refresh only. Uses disposable keys, isolated wallets and loopback egress.
use super::*;
use anyhow::{Context, ensure};
use signet_core::{http_auth::HttpAuthScheme, telemetry::TraceContext};
use std::{collections::BTreeMap, fs};
use zeroize::Zeroizing;

fn read(path: &Path) -> Result<Value> {
    Ok(serde_json::from_slice(&fs::read(path)?)?)
}
fn text<'a>(v: &'a Value, k: &str) -> Result<&'a str> {
    v[k].as_str().with_context(|| format!("missing {k}"))
}

type Calls = Arc<Mutex<Vec<String>>>;
async fn mock(mocks: Value, calls: Calls) -> Result<EgressClient> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let origin = format!("http://{}", listener.local_addr()?);
    let router = Router::new().fallback(move |req: axum::extract::Request| {
        let calls = calls.clone();
        let path = req.uri().path();
        let host = match path {
            p if p.starts_with("/v1/") => "api.stripe.com",
            p if p.starts_with("/repos/") => "api.github.com",
            _ => "slack.com",
        };
        let key = format!("{} https://{host}{path}", req.method());
        let reply = mocks[&key].clone();
        async move {
            calls.lock().await.push(key);
            let status = reply["status"].as_u64().unwrap_or(404) as u16;
            (
                StatusCode::from_u16(status).unwrap(),
                Json(reply["body"].clone()),
            )
        }
    });
    tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    EgressClient::loopback_for_test(&origin)
}

struct Recorder {
    agent: LocalIdentity,
    svc: Arc<WalletService>,
    client: reqwest::Client,
    peer: String,
    owner: String,
    frames: Vec<Value>,
    calls: Calls,
}
impl Recorder {
    async fn capture(
        &mut self,
        id: &str,
        request: Option<Value>,
        builder: reqwest::RequestBuilder,
    ) -> Result<Value> {
        let res = builder.send().await?;
        let status = res.status().as_u16();
        let body = res.text().await?;
        eprintln!("{id} {status}");
        let parsed: Value =
            serde_json::from_str(&body).with_context(|| format!("invalid response at {id}"))?;
        let mut capture = json!({"kind":if request.is_some(){"a2a"}else{"owner"},"response":{"status":status,"body":body},"mock_requests":*self.calls.lock().await});
        if let Some(req) = request {
            capture["request"] = req;
        }
        self.frames.push(json!({"beat":id,"capture":capture}));
        Ok(parsed)
    }
    async fn send(&mut self, id: &str, body: String, proof: Option<Value>) -> Result<Value> {
        let headers = match proof {
            Some(p) => p,
            None => serde_json::to_value(
                self.agent
                    .sign_http_message(&self.svc.store.wallet_did(), body.as_bytes())
                    .await?,
            )?,
        };
        let mut builder = self
            .client
            .post(&self.peer)
            .header("content-type", "application/a2a+json");
        for (k, v) in headers.as_object().context("headers")? {
            builder = builder.header(k, v.as_str().context("value")?);
        }
        self.capture(
            id,
            Some(json!({"headers":headers,"body":body})),
            builder.body(body),
        )
        .await
    }
    async fn approve(&mut self, id: &str, task: &str, jit: bool) -> Result<Value> {
        let pending = self.svc.store.get_task(task).await?.context("pending")?;
        let approval = if jit {
            TaskApproval {
                credential_handle: Some("demo-s3".into()),
                limit_calls: Some(2),
                expires_in: Some(3600),
                step_up: Some(false),
                ..Default::default()
            }
        } else {
            TaskApproval::default()
        };
        let approval = if jit {
            approval.reviewed(&pending, identity::now(), vec![])?
        } else {
            approval
        };
        let req = self
            .client
            .post(format!("{}/tasks/{task}/approve", self.owner))
            .bearer_auth(&self.svc.owner_token)
            .json(&approval);
        let done = self.capture(id, None, req).await?;
        ensure!(
            done["state"] == STATE_COMPLETED,
            "{id} approval failed: {}",
            done["error"]
        );
        Ok(done)
    }
}

fn credential(account: &Value) -> Result<Credential> {
    let token = Zeroizing::new("fixture-only-token".to_string());
    Ok(match text(account, "template")? {
        "github" => Credential::HttpAuth {
            provider: "github".into(),
            origin: "https://api.github.com".into(),
            network: None,
            auth: Box::new(HttpAuthScheme::Bearer { token }),
        },
        "stripe" => Credential::HttpAuth {
            provider: "stripe".into(),
            origin: "https://api.stripe.com".into(),
            network: None,
            auth: Box::new(signet_core::http_auth::HttpAuthScheme::Bearer {
                token: Zeroizing::new("sk_test_mock_key_12345".into()),
            }),
        },
        "s3" => Credential::Sigv4 {
            provider: "s3".into(),
            service: "s3".into(),
            region: "us-east-1".into(),
            endpoint: "https://s3.us-east-1.amazonaws.com".into(),
            access_key: "AKIAEXAMPLE".into(),
            secret_key: token,
        },
        "http_bearer" => Credential::HttpAuth {
            provider: text(account, "provider")?.into(),
            origin: text(account, "origin")?.into(),
            network: None,
            auth: Box::new(HttpAuthScheme::Bearer { token }),
        },
        _ => anyhow::bail!("unknown demo account"),
    })
}

async fn record(path: &Path) -> Result<()> {
    let scenario = read(&path.join("cartridge.json"))?;
    let slug = text(&scenario, "id")?;
    let bootstrap = read(&path.join("bootstrap.json"))?;
    let beats = read(&path.join("beats.json"))?;
    let mut trace = json!({"version":1,"status":"local-recorded","scenario":slug,"signet_version":format!("signet-core {}",env!("CARGO_PKG_VERSION"))});
    let mut mocks = json!({});
    for (key, name) in [
        ("cartridge", "cartridge.json"),
        ("beats", "beats.json"),
        ("bootstrap", "bootstrap.json"),
        ("mock", "mock-provider.json"),
    ] {
        if key == "mock" {
            if scenario["egress_mode"] != "fetch_mock" {
                continue;
            }
            mocks = read(&path.join(name))?;
        }
        trace[format!("{key}_sha256")] = json!(identity::sha256_hex(&fs::read(path.join(name))?));
    }
    let dir = tempdir()?;
    let wdir = dir.path().join("wallet");
    let wallet = init_wallet_dir(&wdir, "https://wallet.example", false).await?;
    let agent = LocalIdentity::create("https://agent.example", false).await?;
    write_mirror(dir.path(), &agent.did, &agent.history)?;
    trace["wallet_history"] = json!(wallet.history);
    trace["agent_history"] = json!(agent.history);
    trace["wallet_did"] = json!(wallet.did);
    trace["agent_did"] = json!(agent.did);
    let calls = Calls::default();
    let svc = runtime::open_with_config(
        &wdir,
        pass(),
        RuntimeConfig {
            history_dir: Some(dir.path().into()),
            egress: mock(mocks.clone(), calls.clone()).await?,
            ..Default::default()
        },
    )
    .await?;
    browser_connect(&svc, &agent, "https://app.example", "playground").await?;
    for pack in bootstrap["packs"].as_array().unwrap() {
        let verified = signet_core::packs::Bundle::from_dir(&path.join(pack.as_str().unwrap()))?
            .verify(None, true, None)
            .await?;
        svc.clone()
            .install_pack(verified, TraceContext::from_traceparent(None))
            .await?;
    }
    for account in bootstrap["accounts"].as_array().unwrap() {
        svc.connect_account(text(account, "handle")?.into(), credential(account)?)
            .await?;
    }
    let mut policies = vec![];
    for rule in bootstrap["policies"].as_array().unwrap() {
        let source = fs::read_to_string(path.join(text(rule, "file")?))?;
        let p = svc
            .store
            .publish_policy(text(rule, "id")?, Some("1"), &source, true)
            .await?;
        policies.push(json!({"id":p.key(),"source":p.source,"digest":p.source_digest}));
    }
    trace["policies"] = json!(policies);
    let mut grants = BTreeMap::new();
    for g in bootstrap["grants"].as_array().unwrap() {
        let (op, s) = if g["scope"] == "initial" {
            (text(&scenario, "operation")?, &scenario["initial_grant"])
        } else {
            let s = &scenario["additional_grants"][g["scope"].as_u64().unwrap() as usize];
            (text(s, "operation")?, s)
        };
        let grant = svc
            .create_grant(&NewGrant {
                attachments: vec![],
                agent_did: agent.did.clone(),
                pinned_kid: None,
                op: op.into(),
                credential_handle: text(g, "handle")?.into(),
                target: s["target"].clone(),
                limit_calls: s["limit_calls"].as_i64(),
                budget_max: s["budget_max"].as_i64(),
                expires_at: Some(identity::now() + s["expires_in"].as_i64().unwrap()),
                step_up: s["step_up"].as_bool().unwrap(),
                approval_ttl: 300,
            })
            .await?;
        grants.insert(op, grant.id);
    }
    let mut r = Recorder {
        agent,
        client: reqwest::Client::builder().no_proxy().build()?,
        peer: format!("http://{}/a2a", spawn_public_a2a(svc.clone()).await?),
        owner: format!("http://{}/api/v1", spawn_owner_api(svc.clone()).await?),
        svc,
        calls,
        frames: vec![],
    };
    let mut previous = String::new();
    for beat in beats["beats"].as_array().unwrap() {
        let id = text(beat, "id")?;
        match text(beat, "action")? {
            "set_wallet_label" => {
                let req = r
                    .client
                    .put(format!("{}/settings", r.owner))
                    .bearer_auth(&r.svc.owner_token)
                    .json(&json!({"wallet_labels":beat["labels"]}));
                r.capture(id, None, req).await?;
            }
            "retry_previous" => {
                r.send(id, previous.clone(), None).await?;
            }
            "get_expired_task" => continue,
            "invoke" => {
                let op = beat["operation"]
                    .as_str()
                    .unwrap_or(text(&scenario, "operation")?);
                let mut data = json!({"wallet_did":wallet.did,"request_id":id,"action":"invoke","op":op,"args":beat["args"]});
                if let Some(g) = grants.get(op) {
                    data["grant_id"] = json!(g);
                } else {
                    ensure!(id == "request-report", "missing grant");
                    data["jit_grant"] = json!({"reason":"Weekly finance close","requested_budget_max":null,"requested_limit":2,"requested_ttl_secs":3600,"step_up":false});
                }
                previous = message(id, &data);
                let result = r.send(id, previous.clone(), None).await?;
                let task = &result["result"]["task"];
                let mut projection = task["artifacts"][0]["parts"][0]["data"].clone();
                if beat["expect"]["state"] == STATE_AUTH_REQUIRED {
                    let name = match id {
                        "request-report" | "review-refund" => "owner-approval".into(),
                        _ => format!("{id}-approval"),
                    };
                    let task_id =
                        text(task, "id").with_context(|| format!("{id}: {}", result["error"]))?;
                    let done = r.approve(&name, task_id, id == "request-report").await?;
                    projection = done["artifact"].clone();
                    if id == "request-report" {
                        finance(&mut r, task_id, &previous, data, &done, &beats).await?;
                        break;
                    }
                }
                if matches!(id, "small-refund" | "comment-on-issue") {
                    let calls = r.calls.lock().await;
                    let key = calls.last().context("mock dispatch missing")?;
                    trace["provider_response"] = mocks[key]["body"].clone();
                    trace["projected_response"] = projection;
                }
            }
            _ => anyhow::bail!("unknown action"),
        }
    }
    let req = r
        .client
        .get(format!("{}/events/recent?limit=500", r.owner))
        .bearer_auth(&r.svc.owner_token);
    let events = r.capture("security-events", None, req).await?;
    ensure!(
        events["events"]
            .as_array()
            .context("events")?
            .iter()
            .any(|e| e["pdp_engine"] == "cedar"),
        "missing Cedar evidence"
    );
    trace["mock_requests"] = json!(*r.calls.lock().await);
    trace["frames"] = json!(r.frames);
    fs::write(
        path.join("trace.json"),
        format!("{}\n", serde_json::to_string_pretty(&trace)?),
    )?;
    Ok(())
}
fn message(id: &str, data: &Value) -> String {
    json!({"jsonrpc":"2.0","id":id,"method":"SendMessage","params":{"message":{"messageId":id,"role":"ROLE_USER","parts":[{"mediaType":"application/json","data":data}]}}}).to_string()
}

async fn finance(
    r: &mut Recorder,
    task: &str,
    original: &str,
    mut data: Value,
    done: &Value,
    beats: &Value,
) -> Result<()> {
    let get = json!({"jsonrpc":"2.0","id":"get-report","method":"GetTask","params":{"id":task}})
        .to_string();
    let result = r.send("report-issued", get.clone(), None).await?;
    let ttl = result["result"]["artifacts"][0]["parts"][0]["data"]["ttl_seconds"]
        .as_u64()
        .context("ttl")?;
    data.as_object_mut().unwrap().remove("jit_grant");
    data["grant_id"] = done["grant_id"].clone();
    let target = data["args"].clone();
    for id in ["payroll-injection", "second-read", "quota-exhausted"] {
        data["request_id"] = json!(id);
        data["args"] = if id == "payroll-injection" {
            beats["beats"][1]["args"].clone()
        } else {
            target.clone()
        };
        r.send(id, message(id, &data), None).await?;
    }
    ensure!(ttl <= 60, "unexpected TTL");
    tokio::time::sleep(Duration::from_secs(ttl + 1)).await;
    r.send("expired-link", get, None).await?;
    r.send("expired-retry", original.into(), None).await?;
    let proof = r.frames.last().unwrap()["capture"]["request"]["headers"].clone();
    r.send("replay-proof", original.into(), Some(proof)).await?;
    let fresh = r
        .agent
        .sign_http_message(&r.svc.store.wallet_did(), original.as_bytes())
        .await?;
    r.send(
        "tamper-body",
        format!("{original} "),
        Some(serde_json::to_value(fresh)?),
    )
    .await?;
    Ok(())
}

#[tokio::test]
#[ignore = "regenerates public recordings with disposable wallets"]
async fn record_playground() -> Result<()> {
    let base = Path::new("tests/fixtures/playground/scenarios");
    let index = read(&base.join("index.json"))?;
    let mut jobs = tokio::task::JoinSet::new();
    for slug in index["scenarios"].as_array().unwrap() {
        let path = base.join(slug.as_str().unwrap());
        jobs.spawn(async move {
            record(&path)
                .await
                .with_context(|| path.display().to_string())
        });
    }
    let mut failures = vec![];
    while let Some(job) = jobs.join_next().await {
        if let Err(e) = job? {
            failures.push(format!("{e:#}"));
        }
    }
    ensure!(failures.is_empty(), "{failures:?}");
    Ok(())
}

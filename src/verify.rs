//! Pack conformance verification (`signet-import verify-pack`): executes
//! reviewed manifests against canned mock fixtures through a real wallet
//! service — grant checks, custody, dispatch, projection — and emits a
//! per-operation-digest report. Mock fixtures prove that Signet constructs
//! the expected upstream request, enforces bounds, and strips unlisted
//! fields; they cannot prove that an author chose appropriate fields to
//! disclose, which remains a human review decision supported by
//! `manifest inspect`.

use crate::{
    a2a,
    identity::{
        self, ConnectPayload, LocalIdentity, REQUEST_INTEGRITY_PURPOSE, REQUEST_PROOF_TYP,
        RequestProofClaims, SignedConnectRequest,
    },
    packs,
    providers::{
        CapabilityAdapter, EgressClient,
        declarative::{
            DeclarativeAdapter, InspectInput, InspectOutput, InspectPreflight, ResponseBody,
        },
    },
    runtime::{self, RuntimeConfig, WalletService},
    transfer,
    vault::{Credential, Vault},
};
use age::secrecy::SecretString;
use anyhow::{Context, Result, bail, ensure};
use axum::{
    Router,
    body::Bytes,
    extract::State,
    http::{HeaderMap, StatusCode, Uri},
    response::IntoResponse,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, VecDeque},
    net::SocketAddr,
    path::Path,
    sync::Arc,
};

/// Canned conformance cases for one pack directory.
#[derive(Deserialize, Serialize)]
pub struct Fixtures {
    pub pack_id: String,
    pub operations: Vec<OperationFixtures>,
}

#[derive(Deserialize, Serialize)]
pub struct OperationFixtures {
    /// Manifest file name inside the pack directory.
    pub manifest: String,
    /// Sealed account used for execution (`{"handle":..., "credential":{...}}`).
    pub account: AccountFixture,
    /// Grant bounds approved for the trial agent.
    pub grant: GrantFixture,
    pub cases: Vec<CaseFixture>,
}

#[derive(Deserialize, Serialize)]
pub struct AccountFixture {
    #[serde(default = "default_handle")]
    pub handle: String,
    pub credential: Value,
}

#[derive(Deserialize, Serialize)]
pub struct GrantFixture {
    pub target: Value,
    #[serde(default = "default_calls")]
    pub limit_calls: i64,
    pub budget_max: Option<i64>,
    #[serde(default = "default_ttl")]
    pub expires_in_secs: i64,
    #[serde(default)]
    pub step_up: bool,
}

#[derive(Deserialize, Serialize)]
pub struct CaseFixture {
    pub name: String,
    pub args: Value,
    /// Upstream exchanges expected in order (preflight, MCP handshake, call).
    #[serde(default)]
    pub requests: Vec<MockExchange>,
    /// Projected output required when the call completes.
    #[serde(default)]
    pub output: Option<Value>,
    /// Required terminal task state (e.g. `TASK_STATE_REJECTED`).
    #[serde(default)]
    pub task_state: Option<String>,
    /// Owner approval expected between dispatch and completion (step-up).
    #[serde(default)]
    pub approval_required: bool,
    /// Case-level override for the grant's `step_up` flag.
    #[serde(default)]
    pub step_up: Option<bool>,
}

#[derive(Deserialize, Serialize, Clone)]
pub struct MockExchange {
    pub expect: MockExpect,
    pub respond: MockReply,
}

#[derive(Deserialize, Serialize, Clone)]
pub struct MockExpect {
    pub method: String,
    pub path: String,
    /// Request JSON must contain this document as a subset (ids and nonces vary).
    #[serde(default)]
    pub json_contains: Option<Value>,
    /// Header subset match, case-insensitive names.
    #[serde(default)]
    pub headers: Option<BTreeMap<String, String>>,
    /// Form-encoded body must contain these key/value pairs.
    #[serde(default)]
    pub form_contains: Option<BTreeMap<String, String>>,
}

#[derive(Deserialize, Serialize, Clone)]
pub struct MockReply {
    #[serde(default = "default_status")]
    pub status: u16,
    #[serde(default, skip_serializing_if = "Value::is_null")]
    pub json: Value,
    /// Deliver zero bytes instead of serializing a JSON value.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub empty: bool,
    /// Echo the JSON-RPC request `id` into the response body.
    #[serde(default)]
    pub echo_id: bool,
}

/// Verification verdict for one operation digest.
#[derive(Serialize)]
pub struct OperationReport {
    pub op: String,
    pub manifest_sha256: String,
    pub status: String,
    pub cases: Vec<CaseReport>,
}

#[derive(Serialize)]
pub struct CaseReport {
    pub name: String,
    pub status: String,
    pub failures: Vec<String>,
}

#[derive(Serialize)]
pub struct PackReport {
    pub pack_id: String,
    pub pack_dir: String,
    pub status: String,
    pub operations: Vec<OperationReport>,
}

/// Shared mock state: queued exchanges plus recorded shape failures.
type MockState = (
    Arc<std::sync::Mutex<VecDeque<MockExchange>>>,
    Arc<std::sync::Mutex<Vec<String>>>,
);

fn default_status() -> u16 {
    200
}
fn default_handle() -> String {
    "verify".to_owned()
}
fn default_calls() -> i64 {
    8
}
fn default_ttl() -> i64 {
    600
}
fn pass() -> SecretString {
    SecretString::from("verify-passphrase-15ch".to_owned())
}

/// Verify every operation declared in `fixtures_path` against the pack in
/// `pack_dir`. Structural problems (unreadable pack, digest mismatch) return
/// `Err`; behavioral case failures are recorded in the report.
pub async fn verify_pack(pack_dir: &Path, fixtures_path: &Path) -> Result<PackReport> {
    let index: packs::Index =
        serde_json::from_slice(&tokio::fs::read(pack_dir.join("pack.json")).await?)
            .context("invalid pack.json")?;
    index.check()?;
    let fixtures: Fixtures = serde_json::from_slice(&tokio::fs::read(fixtures_path).await?)
        .context("invalid fixtures document")?;
    ensure!(
        fixtures.pack_id == index.pack_id,
        "fixtures pack_id {} does not match pack {}",
        fixtures.pack_id,
        index.pack_id
    );
    let mut operations = Vec::new();
    for op in &fixtures.operations {
        let entry = index
            .operations
            .iter()
            .find(|e| e.file == op.manifest)
            .with_context(|| format!("fixture manifest {} not in pack index", op.manifest))?;
        let raw = tokio::fs::read(pack_dir.join(&entry.file)).await?;
        let adapter = crate::providers::declarative::DeclarativeAdapter::parse(&raw)?;
        ensure!(
            adapter.operation() == entry.op,
            "pack index op {} does not match manifest {}",
            entry.op,
            adapter.operation()
        );
        let digest = adapter.manifest_digest().unwrap().to_owned();
        ensure!(
            digest == entry.manifest_sha256,
            "manifest digest drift for {}",
            entry.op
        );
        ensure!(
            entry.discovery_safe && crate::discovery::disclosable(&adapter),
            "discovery_safe flag drift for {}",
            entry.op
        );
        let mut cases = Vec::new();
        for case in &op.cases {
            let failures = run_case(&raw, &adapter, op, case).await;
            cases.push(CaseReport {
                name: case.name.clone(),
                status: if failures.is_empty() { "pass" } else { "fail" }.to_owned(),
                failures,
            });
        }
        let status = if cases.iter().all(|c| c.status == "pass") {
            "pass"
        } else {
            "fail"
        };
        operations.push(OperationReport {
            op: entry.op.clone(),
            manifest_sha256: digest,
            status: status.to_owned(),
            cases,
        });
    }
    let status = if operations.iter().all(|o| o.status == "pass") {
        "pass"
    } else {
        "fail"
    };
    Ok(PackReport {
        pack_id: index.pack_id,
        pack_dir: pack_dir.display().to_string(),
        status: status.to_owned(),
        operations,
    })
}

/// One isolated wallet per case: no ordering or budget leakage between cases.
async fn run_case(
    raw: &[u8],
    adapter: &crate::providers::declarative::DeclarativeAdapter,
    op: &OperationFixtures,
    case: &CaseFixture,
) -> Vec<String> {
    let mut failures: Vec<String> = Vec::new();
    let root = std::env::temp_dir().join(format!("signet-verify-{}", identity::nonce()));
    let result = run_case_inner(raw, adapter, op, case, &root, &mut failures).await;
    if let Err(e) = result {
        failures.push(format!("execution error: {e:#}"));
    }
    let _ = std::fs::remove_dir_all(&root);
    failures
}

async fn run_case_inner(
    raw: &[u8],
    adapter: &crate::providers::declarative::DeclarativeAdapter,
    op: &OperationFixtures,
    case: &CaseFixture,
    root: &Path,
    failures: &mut Vec<String>,
) -> Result<()> {
    std::fs::create_dir_all(root)?;
    let wallet_dir = root.join("wallet");
    let mirror = root.join("mirror");
    let mut builder = std::fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder
        .create(&wallet_dir)
        .with_context(|| format!("creating {}", wallet_dir.display()))?;
    std::fs::create_dir_all(&mirror)?;
    let wallet = LocalIdentity::create_with_service(
        "https://verify-wallet.example",
        false,
        Some("http://127.0.0.1:8090/a2a"),
        None,
    )
    .await?;
    Vault {
        identity: Some(wallet.clone()),
        ..Default::default()
    }
    .save(&wallet_dir.join("wallet.age"), &pass(), true)?;
    transfer::private_write(
        &wallet_dir.join("did.jsonl"),
        wallet.history.as_bytes(),
        false,
    )?;
    let agent = LocalIdentity::create("https://verify-agent.example", false).await?;
    for identity in [&wallet, &agent] {
        let name = runtime::identity_filename(&identity.did);
        std::fs::write(mirror.join(name), identity.history.as_bytes())?;
    }

    // Install the pinned manifest before opening the service (test parity).
    {
        let db = crate::policy::SqlitePolicyStore::open(
            &wallet_dir.join("policy.sqlite"),
            wallet.did.clone(),
            wallet.scid()?,
            None,
        )
        .await?;
        let digest = db.install_manifest(raw).await?;
        ensure!(
            digest == adapter.manifest_digest().unwrap(),
            "installed digest drift"
        );
        db.pool.close().await;
    }

    // Mock upstream: queued exchanges answered in order, shape-checked.
    let queue = Arc::new(std::sync::Mutex::new(VecDeque::from(case.requests.clone())));
    let shapes: Arc<std::sync::Mutex<Vec<String>>> = Arc::default();
    let router = Router::new()
        .fallback(mock_handler)
        .with_state((queue.clone(), shapes.clone()));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let credential: Credential = serde_json::from_value(op.account.credential.clone())?;
    let addr = listener.local_addr()?;
    let egress = if credential.connection().is_some() {
        EgressClient::private_pack_fixture(addr.port())?
    } else {
        EgressClient::loopback_for_test(&format!("http://{addr}"))?
    };
    tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });

    let service: Arc<WalletService> = runtime::open_with_config(
        &wallet_dir,
        pass(),
        RuntimeConfig {
            history_dir: Some(mirror),
            egress,
            ..Default::default()
        },
    )
    .await?;
    service
        .connect_account(op.account.handle.clone(), credential)
        .await?;
    // Simulate owner consent only in this disposable wallet. Live review would
    // resolve the provider and probe it over TLS, which must never happen here.
    let handle = &op.account.handle;
    if let Some(connection) = service.custody.connection(handle).await {
        let review = connection.review(handle)?;
        service
            .custody
            .set_network_trust(handle, Some(&review.review_id))
            .await?;
    }
    pair_agent(&service, &agent).await?;
    // The fixture describes authority for this isolated, disposable wallet.
    let ctx = crate::policy::authoring::ContextData {
        verification: Default::default(),
        registry: &service.registry(),
        accounts: &service.custody.accounts().await,
    };
    let draft = serde_json::json!({"grant":{
        "agent_did": agent.did,
        "credential_handle": op.account.handle,
        "op": adapter.operation(),
        "target": op.grant.target,
        "limit_calls": op.grant.limit_calls,
        "budget_max": op.grant.budget_max,
        "expires_at": identity::now() + op.grant.expires_in_secs,
        "step_up": case.step_up.unwrap_or(op.grant.step_up),
    }});
    let review = service
        .store
        .prepare(&ctx, &serde_json::from_value(draft.clone())?)
        .await?;
    let (committed,result)=service.store.confirm(&ctx,&serde_json::from_value(serde_json::json!({
        "change":draft,"review_digest":review["review_digest"],"acknowledgements":review["required_acknowledgements"]
    }))?).await?;
    ensure!(committed, "invalid fixture grant: {}", result["errors"]);
    let grant: crate::policy::GrantSummary = serde_json::from_value(result["issued"].clone())?;
    ensure!(
        grant.manifest_sha256.as_deref() == adapter.manifest_digest(),
        "grant did not pin the expected manifest digest"
    );

    // Signed invocation over the public A2A surface, exactly as agents call.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let addr: SocketAddr = listener.local_addr()?;
    let a2a_router = a2a::router(
        service.clone(),
        vec![addr.to_string(), format!("localhost:{}", addr.port())],
    );
    tokio::spawn(async move {
        let _ = axum::serve(listener, a2a_router).await;
    });
    let request_id = identity::nonce();
    let rpc = serde_json::json!({
        "jsonrpc": "2.0",
        "id": request_id,
        "method": "SendMessage",
        "params": {"message": {"role": "ROLE_USER", "messageId": request_id, "parts": [{
            "data": {"wallet_did": wallet.did, "request_id": request_id,
                     "grant_id": grant.id, "op": adapter.operation(),
                     "action": "invoke", "args": case.args}
        }]}}
    });
    let client = reqwest::Client::new();
    let raw = serde_json::to_vec(&rpc)?;
    let proof = sign_proof(&agent, &wallet.did, &raw).await?;
    let response = client
        .post(format!("http://{addr}/a2a"))
        .header("Content-Type", "application/a2a+json")
        .header("Authorization", format!("SignetProof {proof}"))
        .body(raw)
        .send()
        .await?
        .json::<Value>()
        .await?;
    // A pre-dispatch rejection (grant bounds, policy denial) surfaces as a
    // JSON-RPC error instead of a task; both count as the recorded outcome.
    let record = match response.get("result").and_then(|r| r.get("task")) {
        Some(task) => {
            let state = task["status"]["state"]
                .as_str()
                .with_context(|| format!("unexpected A2A reply: {response}"))?
                .to_owned();
            if state == crate::policy::STATE_AUTH_REQUIRED {
                if !case.approval_required {
                    failures.push(format!("approval required unexpectedly: {state}"));
                }
                Some(
                    service
                        .approve_task(
                            task["id"].as_str().context("missing task id")?,
                            Default::default(),
                        )
                        .await?,
                )
            } else {
                Some(
                    service
                        .list_tasks(crate::policy::TaskFilter {
                            state: None,
                            iss: Some(agent.did.clone()),
                        })
                        .await?
                        .into_iter()
                        .find(|t| t.request_id == request_id)
                        .with_context(|| format!("task for {request_id} not found"))?,
                )
            }
        }
        None => None,
    };
    if let Some(expected) = &case.task_state {
        match &record {
            Some(r) if r.state == *expected => {}
            Some(r) => failures.push(format!("task state {}: expected {expected}", r.state)),
            None if expected == "TASK_STATE_REJECTED" => {}
            None => failures.push(format!("no task returned: expected {expected}")),
        }
    } else {
        let Some(record) = record else {
            bail!("unexpected A2A error reply: {response}")
        };
        if record.state != crate::policy::STATE_COMPLETED {
            failures.push(format!(
                "task state {}: expected {} ({})",
                record.state,
                crate::policy::STATE_COMPLETED,
                record.error.as_deref().unwrap_or("no error recorded")
            ));
        }
        if let Some(expected) = &case.output
            && record.artifact.as_ref() != Some(expected)
        {
            failures.push(format!(
                "artifact mismatch: got {}",
                record
                    .artifact
                    .as_ref()
                    .map_or("<none>".to_owned(), |v| v.to_string())
            ));
        }
    }
    let remaining = queue.lock().expect("queue lock").len();
    if remaining > 0 {
        failures.push(format!(
            "{remaining} expected upstream exchanges never arrived"
        ));
    }
    failures.extend(std::mem::take(&mut *shapes.lock().expect("shape lock")));
    Ok(())
}

async fn pair_agent(service: &WalletService, agent: &LocalIdentity) -> Result<()> {
    let app_origin = "https://verify-app.example";
    let account_label = "verify".to_owned();
    let challenge = identity::nonce();
    let payload = ConnectPayload {
        wallet_did: service.store.wallet_did(),
        app_origin: app_origin.to_owned(),
        account_label: account_label.clone(),
        account_id_hash: identity::sha256_hex(account_label.as_bytes()),
        challenge: challenge.clone(),
        callback_url: format!("{app_origin}/connect/callback"),
    };
    let payload_json = serde_json::to_string(&payload)?;
    let proof = sign_proof(agent, &payload.wallet_did, payload_json.as_bytes()).await?;
    let req = SignedConnectRequest {
        proof_jws: proof,
        payload_json,
    };
    service.inspect_connect_request(&req).await?;
    service.confirm_connect(&req).await?;
    Ok(())
}

async fn sign_proof(agent: &LocalIdentity, wallet_did: &str, raw: &[u8]) -> Result<String> {
    let t = identity::now();
    let claims = RequestProofClaims {
        iss: agent.did.clone(),
        aud: wallet_did.to_owned(),
        purpose: REQUEST_INTEGRITY_PURPOSE.to_owned(),
        content_sha256: identity::sha256_hex(raw),
        jti: identity::nonce(),
        iat: t,
        exp: t + 60,
    };
    agent
        .sign(REQUEST_PROOF_TYP, &serde_json::to_value(claims)?)
        .await
}

async fn mock_handler(
    State((queue, shapes)): State<MockState>,
    method: axum::http::Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> impl IntoResponse {
    let exchange = queue.lock().expect("queue lock").pop_front();
    let Some(exchange) = exchange else {
        shapes.lock().expect("shape lock").push(format!(
            "unexpected upstream request {} {}",
            method,
            uri.path()
        ));
        return (StatusCode::INTERNAL_SERVER_ERROR, "no queued exchange").into_response();
    };
    let mut failures = vec![format!("request shape {} {}", method, uri.path())];
    if !exchange.expect.method.eq_ignore_ascii_case(method.as_str()) {
        failures.push(format!(
            "method {}: expected {}",
            method, exchange.expect.method
        ));
    }
    if uri.path() != exchange.expect.path {
        failures.push(format!(
            "path {}: expected {}",
            uri.path(),
            exchange.expect.path
        ));
    }
    if let Some(contains) = &exchange.expect.json_contains {
        match serde_json::from_slice::<Value>(&body) {
            Ok(actual) => {
                if !json_contains(&actual, contains) {
                    failures.push(format!(
                        "body subset mismatch: expected {} in {}",
                        contains, actual
                    ));
                }
            }
            Err(e) => failures.push(format!("body is not JSON ({e}): expected {contains}")),
        }
    }
    if let Some(expected_form) = &exchange.expect.form_contains {
        let parsed: BTreeMap<String, String> = url::form_urlencoded::parse(&body)
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        for (name, expected) in expected_form {
            if parsed.get(name).map(String::as_str) != Some(expected.as_str()) {
                failures.push(format!(
                    "form {name}: {:?} != {expected:?}",
                    parsed.get(name)
                ));
            }
        }
    }
    if let Some(expected_headers) = &exchange.expect.headers {
        for (name, expected) in expected_headers {
            let actual = headers
                .get(name)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("<missing>");
            if actual != expected {
                failures.push(format!("header {name}: {actual} != {expected}"));
            }
        }
    }
    if failures.len() > 1 {
        shapes.lock().expect("shape lock").extend(failures);
    }
    if exchange.respond.empty {
        if exchange.respond.echo_id || !exchange.respond.json.is_null() {
            shapes
                .lock()
                .expect("shape lock")
                .push("empty reply cannot carry JSON".into());
        }
        return StatusCode::from_u16(exchange.respond.status)
            .unwrap_or(StatusCode::INTERNAL_SERVER_ERROR)
            .into_response();
    }
    let mut json = exchange.respond.json.clone();
    if exchange.respond.echo_id
        && let Ok(body) = serde_json::from_slice::<Value>(&body)
        && let Some(id) = body.get("id")
    {
        json["id"] = id.clone();
    }
    let status = StatusCode::from_u16(exchange.respond.status).unwrap_or(StatusCode::OK);
    (status, axum::Json(json)).into_response()
}

/// Match selected object fields. Arrays must retain exact order and multiplicity.
fn json_contains(hay: &Value, needle: &Value) -> bool {
    match (hay, needle) {
        (Value::Object(h), Value::Object(n)) => n
            .iter()
            .all(|(k, v)| h.get(k).is_some_and(|hv| json_contains(hv, v))),
        _ => hay == needle,
    }
}

// ---------- Pack authoring generators (CLI-facing, deterministic) ----------

/// Scan a directory of manifests and produce a checked pack index.
pub fn build_index(dir: &Path, pack_id: &str, version: u32) -> Result<packs::Index> {
    let mut entries = Vec::new();
    for file in std::fs::read_dir(dir)? {
        let path = file?.path();
        if path.extension().is_none_or(|e| e != "json")
            || path.file_name().is_some_and(|n| n == "pack.json")
        {
            continue;
        }
        let raw = std::fs::read(&path)?;
        entries.push(
            packs::Entry::from_manifest(&raw)
                .with_context(|| format!("{} is not a declarative manifest", path.display()))?,
        );
    }
    ensure!(
        entries.iter().all(|e| e.discovery_safe),
        "pack disclosure review failed"
    );
    entries.sort_by(|a, b| a.op.cmp(&b.op));
    let index = packs::Index {
        pack_id: pack_id.to_owned(),
        version,
        publisher_did: None,
        operations: entries,
        signatures: None,
    };
    index.check()?;
    std::fs::write(
        dir.join("pack.json"),
        serde_json::to_string_pretty(&index)? + "\n",
    )?;
    Ok(index)
}

/// Build the fixture document from the pack's own manifests.
pub fn fixtures_document(pack_dir: &Path) -> Result<(Fixtures, Vec<String>)> {
    let index: packs::Index = serde_json::from_slice(&std::fs::read(pack_dir.join("pack.json"))?)?;
    index.check()?;
    let mut notes = Vec::new();
    let mut operations = Vec::new();
    for entry in &index.operations {
        let raw = std::fs::read(pack_dir.join(&entry.file))?;
        let adapter = DeclarativeAdapter::parse(&raw)?;
        let inspection = adapter.inspection();
        let origin = inspection.upstream.origin.clone();
        let auth = match inspection.upstream.auth_scheme.as_str() {
            "bearer" => json!({"scheme":"bearer","token":"<TOKEN>"}),
            "basic" => json!({"scheme":"basic","username":"verify","password":"<PASSWORD>"}),
            "header_key" => json!({"scheme":"header_key","header_name":"X-Api-Key","key":"<KEY>"}),
            "oauth2" => json!({
                "scheme":"oauth2",
                "token_url": format!("{}/token", origin.trim_end_matches('/')),
                "client_id": "<CLIENT_ID>",
                "client_auth_method": "none",
                "refresh_token": "<REFRESH_TOKEN>",
                "access_token": "<ACCESS_TOKEN>",
                "access_token_expires_at": 4_102_444_800i64
            }),
            other => bail!("unsupported auth scheme {other}"),
        };
        let credential = json!({
            "type": "http_auth",
            "provider": inspection.provider,
            "origin": origin,
            "auth": auth
        });
        // Args: bound inputs take their target placeholder; caller inputs take
        // type-plausible values.
        let mut args = serde_json::Map::new();
        let mut target = serde_json::Map::new();
        let grant_schema = adapter.grant_target_schema();
        for input in inspection
            .bound_inputs
            .iter()
            .chain(&inspection.caller_chosen_inputs)
        {
            let bound = inspection.bound_inputs.iter().any(|b| b.name == input.name)
                && grant_schema["properties"].get(&input.name).is_some();
            let value = placeholder(&input.name, input);
            args.insert(input.name.clone(), value.clone());
            if bound {
                target.insert(input.name.clone(), value);
            }
        }
        // Grant-required bounds with no matching argument (e.g. max_amount_cents)
        // still need values for the grant to validate.
        for name in grant_schema["required"].as_array().into_iter().flatten() {
            let Some(name) = name.as_str() else { continue };
            if !target.contains_key(name) {
                let value = placeholder_typed(name, &grant_schema["properties"][name]);
                target.insert(name.to_owned(), value);
            }
        }
        // Synthesized upstream response: invert the output projection.
        let mut respond = serde_json::Map::new();
        let mut expected = serde_json::Map::new();
        for output in &inspection.disclosed_outputs {
            match output {
                InspectOutput::Field {
                    label,
                    upstream_pointer,
                } => {
                    let schema = adapter.output_schema();
                    let value = placeholder_typed(label, &schema["properties"][label]);
                    set_pointer(&mut respond, upstream_pointer, value.clone());
                    expected.insert(label.clone(), value);
                }
                InspectOutput::List {
                    label,
                    array_pointer,
                    max_items,
                    item_fields,
                } => {
                    let mut item = serde_json::Map::new();
                    let mut expected_item = serde_json::Map::new();
                    for (field, pointer) in item_fields {
                        let schema = adapter.output_schema();
                        let value = placeholder_typed(
                            field,
                            &schema["properties"][label]["items"]["properties"][field],
                        );
                        set_pointer(&mut item, pointer, value.clone());
                        expected_item.insert(field.clone(), value);
                    }
                    set_pointer(
                        &mut respond,
                        array_pointer,
                        Value::Array(vec![Value::Object(item)]),
                    );
                    expected.insert(
                        label.clone(),
                        Value::Array(vec![Value::Object(expected_item)]),
                    );
                    let _ = max_items;
                }
            }
        }
        respond.insert("decoy_unlisted_field".into(), json!("must be stripped"));
        let respond = Value::Object(respond);
        let contract = inspection.upstream.response.as_ref();
        let success_status = contract
            .map(|r| r.success_status[0])
            .or(inspection.upstream.success_status)
            .unwrap_or(200);
        let empty = contract.is_some_and(|r| r.body == ResponseBody::Empty);
        if empty {
            expected.insert("acknowledged".into(), json!(true));
            expected.insert("status".into(), json!(success_status));
        }
        let expected_output = Value::Object(expected);
        let transport = inspection.upstream.transport.clone();
        let method = inspection.upstream.method.clone().unwrap_or_default();
        let path = fill_template(
            inspection.upstream.path_template.as_deref().unwrap_or(""),
            &args,
        )?;
        let call = if transport == "mcp_http" {
            mcp_exchanges(&inspection, &Value::Object(args.clone()), &respond)
        } else {
            http_exchanges(
                &method,
                &path,
                &inspection,
                &Value::Object(args.clone()),
                MockReply {
                    status: success_status,
                    json: if empty { Value::Null } else { respond },
                    empty,
                    echo_id: false,
                },
            )
        };
        // A declared preflight GET must be answered before the call exchange.
        let requests = match &inspection.grant_bounds.preflight {
            Some(preflight) => {
                let mut pre = vec![MockExchange {
                    expect: MockExpect {
                        method: preflight.method.clone(),
                        path: fill_template(&preflight.path, &args)?,
                        json_contains: None,
                        headers: None,
                        form_contains: None,
                    },
                    respond: MockReply {
                        empty: false,
                        status: 200,
                        json: preflight_response(preflight, &Value::Object(args.clone()), &target),
                        echo_id: false,
                    },
                }];
                pre.extend(call);
                pre
            }
            None => call,
        };
        let happy = CaseFixture {
            name: "happy path (synthesized; replace placeholder responses with provider-realistic ones)".to_owned(),
            args: Value::Object(args.clone()),
            requests,
            output: Some(expected_output),
            task_state: None,
            approval_required: false,
            step_up: None,
        };
        // Out-of-bounds: mutate the first bound argument.
        let mut oob_args = args.clone();
        if let Some(first) = inspection.bound_inputs.first()
            && let Some(value) = oob_args.get_mut(&first.name)
        {
            match value {
                Value::String(s) => s.push_str("-other"),
                Value::Number(n) => {
                    let bumped = n.as_i64().unwrap_or(0) + 1_000_000;
                    *value = json!(bumped);
                }
                _ => {}
            }
        }
        let oob = CaseFixture {
            name: "outside the grant bound is rejected before dispatch".to_owned(),
            args: Value::Object(oob_args),
            requests: vec![],
            output: None,
            task_state: Some("TASK_STATE_REJECTED".to_owned()),
            approval_required: false,
            step_up: None,
        };
        notes.push(format!(
            "{}: review synthesized args '{}' and response before shipping",
            entry.op,
            serde_json::to_string(&args)?
        ));
        operations.push(OperationFixtures {
            manifest: entry.file.clone(),
            account: serde_json::from_value::<AccountFixture>(json!({
                "handle": "verify",
                "credential": credential
            }))?,
            grant: serde_json::from_value::<GrantFixture>(json!({
                "target": Value::Object(target),
                "limit_calls": 5,
                "budget_max": null
            }))?,
            cases: vec![happy, oob],
        });
    }
    Ok((
        Fixtures {
            pack_id: index.pack_id,
            operations,
        },
        notes,
    ))
}

/// Build the minimal preflight response that satisfies every declared
/// assertion: exact assertions mirror the compared value, inequalities pass.
fn preflight_response(
    preflight: &InspectPreflight,
    args: &Value,
    target: &serde_json::Map<String, Value>,
) -> Value {
    let mut doc = serde_json::Map::new();
    for assertion in &preflight.assertions {
        let value = if let Some(arg) = &assertion.arg {
            args.get(arg).cloned().unwrap_or_else(|| json!(0))
        } else if let Some(name) = &assertion.target {
            target.get(name).cloned().unwrap_or_else(|| json!(0))
        } else {
            json!(0)
        };
        let satisfied = match assertion.op.as_str() {
            "exact" => value.clone(),
            "lte" => json!(0),
            _ => value.clone(),
        };
        set_pointer(&mut doc, &assertion.pointer, satisfied);
    }
    Value::Object(doc)
}

#[allow(clippy::too_many_arguments)]
fn http_exchanges(
    method: &str,
    path: &str,
    inspection: &crate::providers::declarative::Inspection,
    args: &Value,
    respond: MockReply,
) -> Vec<MockExchange> {
    let mut expect = MockExpect {
        method: method.to_owned(),
        path: path.to_owned(),
        json_contains: None,
        headers: None,
        form_contains: None,
    };
    if inspection.upstream.auth_scheme == "bearer" {
        expect.headers = Some(BTreeMap::from([(
            "authorization".to_owned(),
            "Bearer <TOKEN>".to_owned(),
        )]));
    }
    let mut json_body = serde_json::Map::new();
    let mut form = BTreeMap::new();
    for input in inspection
        .bound_inputs
        .iter()
        .chain(&inspection.caller_chosen_inputs)
    {
        let Some(value) = args.get(&input.name) else {
            continue;
        };
        let destination = input.destination.as_str();
        if let Some(pointer) = destination.strip_prefix("json_body:") {
            set_pointer(&mut json_body, pointer, value.clone());
        } else if let Some(name) = destination.strip_prefix("form:") {
            let rendered = value
                .as_str()
                .map(str::to_owned)
                .unwrap_or_else(|| value.to_string());
            form.insert(name.to_owned(), rendered);
        }
    }
    if !json_body.is_empty() {
        expect.json_contains = Some(Value::Object(json_body));
    }
    if !form.is_empty() {
        expect.form_contains = Some(form);
    }
    vec![MockExchange { expect, respond }]
}

fn mcp_exchanges(
    inspection: &crate::providers::declarative::Inspection,
    args: &Value,
    respond: &Value,
) -> Vec<MockExchange> {
    let tool = inspection.upstream.tool.clone().unwrap_or_default();
    let initialize = MockExchange {
        expect: MockExpect {
            method: "POST".into(),
            path: inspection
                .upstream
                .path_template
                .clone()
                .unwrap_or_default(),
            json_contains: Some(json!({"method": "initialize"})),
            headers: None,
            form_contains: None,
        },
        respond: MockReply {
            empty: false,
            status: 200,
            json: json!({"jsonrpc":"2.0","result":{"protocolVersion": inspection.upstream.protocol_version.clone().unwrap_or_default(), "capabilities":{"tools":{}}}}),
            echo_id: true,
        },
    };
    let initialized = MockExchange {
        expect: MockExpect {
            method: "POST".into(),
            path: inspection
                .upstream
                .path_template
                .clone()
                .unwrap_or_default(),
            json_contains: Some(json!({"method": "notifications/initialized"})),
            headers: None,
            form_contains: None,
        },
        respond: MockReply {
            empty: false,
            status: 202,
            json: json!({}),
            echo_id: false,
        },
    };
    let text = serde_json::to_string(respond).unwrap_or_default();
    let call = MockExchange {
        expect: MockExpect {
            method: "POST".into(),
            path: inspection
                .upstream
                .path_template
                .clone()
                .unwrap_or_default(),
            json_contains: Some(json!({
                "method": "tools/call",
                "params": {"name": tool, "arguments": args}
            })),
            headers: Some(BTreeMap::from([(
                "mcp-protocol-version".into(),
                inspection
                    .upstream
                    .protocol_version
                    .clone()
                    .unwrap_or_default(),
            )])),
            form_contains: None,
        },
        respond: MockReply {
            empty: false,
            status: 200,
            json: json!({"jsonrpc":"2.0","result":{"content":[{"type":"text","text": text}]}}),
            echo_id: true,
        },
    };
    vec![initialize, initialized, call]
}

fn placeholder(name: &str, input: &InspectInput) -> Value {
    if let Some(schema) = &input.row_schema {
        let fields = schema["items"]["properties"]
            .as_object()
            .expect("validated record");
        let row = Value::Object(
            fields
                .iter()
                .map(|(key, field)| (key.clone(), placeholder_typed(key, field)))
                .collect(),
        );
        return Value::Array(vec![
            row;
            schema["minItems"].as_u64().expect("validated bound")
                as usize
        ]);
    }
    match input.kind.as_str() {
        "integer" => {
            let min = input.minimum.unwrap_or(1).max(1);
            json!(min)
        }
        "boolean" => json!(true),
        _ => {
            if !input.choices.is_empty() {
                input.choices[0].clone()
            } else {
                let mut value = String::new();
                for ch in name.chars() {
                    let c = if ch.is_ascii_alphanumeric() { ch } else { '-' };
                    value.push(c);
                }
                value.push_str("-value");
                if let Some(max) = input.max_length {
                    value = value.chars().take(max).collect();
                }
                while value.chars().count() < input.min_length.unwrap_or(0) {
                    value.push('x');
                }
                json!(value)
            }
        }
    }
}

fn placeholder_typed(label: &str, schema: &Value) -> Value {
    if let Some(choice) = schema["enum"].as_array().and_then(|a| a.first()) {
        return choice.clone();
    }
    match schema["type"].as_str() {
        Some("integer") => json!(
            1_i64
                .max(schema["minimum"].as_i64().unwrap_or(i64::MIN))
                .min(schema["maximum"].as_i64().unwrap_or(i64::MAX))
        ),
        Some("boolean") => json!(true),
        _ => {
            let mut value = format!("{label}-value");
            if let Some(max) = schema["maxLength"].as_u64() {
                value = value.chars().take(max as usize).collect();
            }
            while value.chars().count() < schema["minLength"].as_u64().unwrap_or(0) as usize {
                value.push('x');
            }
            json!(value)
        }
    }
}

fn set_pointer(target: &mut serde_json::Map<String, Value>, pointer: &str, value: Value) {
    let mut keys = pointer.trim_start_matches('/').split('/').peekable();
    let mut cursor = target;
    while let Some(key) = keys.next() {
        if keys.peek().is_none() {
            cursor.insert(key.to_owned(), value);
            return;
        }
        cursor = cursor
            .entry(key.to_owned())
            .or_insert_with(|| json!({}))
            .as_object_mut()
            .expect("pointer conflict");
    }
}

fn fill_template(template: &str, args: &serde_json::Map<String, Value>) -> Result<String> {
    let mut out = String::new();
    let mut rest = template;
    while let Some((literal, after)) = rest.split_once('{') {
        out.push_str(literal);
        let (key, tail) = after.split_once('}').context("unclosed template")?;
        let value = args
            .get(key)
            .context(format!("no placeholder value for {key}"))?;
        out.push_str(&match value {
            Value::String(s) => s.clone(),
            other => other.to_string(),
        });
        rest = tail;
    }
    out.push_str(rest);
    Ok(out)
}

/// CLI wrapper: exit non-zero when any case fails.
pub fn bail_if_failed(report: &PackReport) -> Result<()> {
    if report.status == "pass" {
        Ok(())
    } else {
        bail!(
            "pack verification failed: {}",
            serde_json::to_string(report)?
        )
    }
}

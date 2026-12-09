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
    providers::{CapabilityAdapter, EgressClient},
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
use serde_json::Value;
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
    #[serde(default)]
    pub json: Value,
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
            entry.discovery_safe == crate::discovery::disclosable(&adapter),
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
    let origin = format!("http://{}", listener.local_addr()?);
    tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    let egress = EgressClient::loopback_for_test(&origin)?;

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
    let credential: Credential = serde_json::from_value(op.account.credential.clone())?;
    service
        .connect_account(op.account.handle.clone(), credential)
        .await?;
    pair_agent(&service, &agent).await?;
    let grant = service
        .create_grant(&serde_json::from_value(serde_json::json!({
            "agent_did": agent.did,
            "credential_handle": op.account.handle,
            "op": adapter.operation(),
            "target": op.grant.target,
            "limit_calls": op.grant.limit_calls,
            "budget_max": op.grant.budget_max,
            "expires_at": identity::now() + op.grant.expires_in_secs,
            "step_up": case.step_up.unwrap_or(op.grant.step_up),
        }))?)
        .await?;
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
            None => {}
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

/// Recursive JSON subset test: every member of `needle` must appear in `hay`.
fn json_contains(hay: &Value, needle: &Value) -> bool {
    match (hay, needle) {
        (Value::Object(h), Value::Object(n)) => n
            .iter()
            .all(|(k, v)| h.get(k).is_some_and(|hv| json_contains(hv, v))),
        (Value::Array(h), Value::Array(n)) => {
            n.iter().all(|nv| h.iter().any(|hv| json_contains(hv, nv)))
        }
        _ => hay == needle,
    }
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

//! Live Slack verification for the `packs/slack` reference pack.
//!
//! Gated behind `#[ignore]` and the `SLACK_LIVE_TOKEN` environment variable:
//! this test signs real A2A invocations against `https://slack.com` and is
//! run manually for acceptance evidence. CI never executes it.
//!
//! ```sh
//! SLACK_LIVE_TOKEN=xoxb-… SLACK_LIVE_CHANNEL=C0… \
//!   cargo test --locked --all-features --test live_slack -- --ignored --nocapture
//! ```

use age::secrecy::SecretString;
use anyhow::{Context, Result};
use serde_json::{Value, json};
use signet_core::{
    a2a,
    identity::{
        self, ConnectPayload, LocalIdentity, REQUEST_INTEGRITY_PURPOSE, REQUEST_PROOF_TYP,
        RequestProofClaims, SignedConnectRequest,
    },
    owner,
    policy::{STATE_AUTH_REQUIRED, STATE_COMPLETED, STATE_REJECTED, TaskApproval, TaskFilter},
    runtime::{self, RuntimeConfig, WalletService},
    transfer,
    vault::Vault,
};
use std::{net::SocketAddr, path::Path, sync::Arc};
use tempfile::tempdir;

const CHANNEL_ENV: &str = "SLACK_LIVE_CHANNEL";

fn token() -> String {
    std::env::var("SLACK_LIVE_TOKEN").expect("SLACK_LIVE_TOKEN must be set for the live run")
}

fn channel() -> String {
    std::env::var(CHANNEL_ENV).unwrap_or_else(|_| "C0BP9S7FAJ0".to_owned())
}

fn pass() -> SecretString {
    SecretString::from("live-run-passphrase-15".to_owned())
}

async fn init_wallet(dir: &Path, address: &str) -> Result<LocalIdentity> {
    let mut builder = std::fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(dir)?;
    let id =
        LocalIdentity::create_with_service(address, false, Some("http://127.0.0.1:8090/a2a"), None)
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

fn mirror_peer(mirror: &Path, did: &str, history: &str) -> Result<()> {
    let name = runtime::identity_filename(did);
    std::fs::write(mirror.join(name), history)?;
    Ok(())
}

async fn pair(service: &WalletService, agent: &LocalIdentity) -> Result<String> {
    let app_origin = "https://slack-live.example";
    let account_label = "slack-live".to_owned();
    let payload = ConnectPayload {
        wallet_did: service.store.wallet_did(),
        app_origin: app_origin.to_owned(),
        account_label: account_label.clone(),
        account_id_hash: identity::sha256_hex(account_label.as_bytes()),
        challenge: identity::nonce(),
        callback_url: format!("{app_origin}/connect/callback"),
    };
    let payload_json = serde_json::to_string(&payload)?;
    let t = identity::now();
    let claims = RequestProofClaims {
        iss: agent.did.clone(),
        aud: payload.wallet_did.clone(),
        purpose: REQUEST_INTEGRITY_PURPOSE.to_owned(),
        content_sha256: identity::sha256_hex(payload_json.as_bytes()),
        jti: identity::nonce(),
        iat: t,
        exp: t + 60,
    };
    let proof = agent
        .sign(REQUEST_PROOF_TYP, &serde_json::to_value(claims)?)
        .await?;
    let req = SignedConnectRequest {
        proof_jws: proof,
        payload_json,
    };
    service.inspect_connect_request(&req).await?;
    let confirmed = service.confirm_connect(&req).await?;
    Ok(confirmed.connect_proof)
}

async fn spawn_a2a(service: Arc<WalletService>) -> Result<SocketAddr> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let router = a2a::router(
        service,
        vec![addr.to_string(), format!("localhost:{}", addr.port())],
    );
    tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    Ok(addr)
}

struct Invocation<'a> {
    http: &'a reqwest::Client,
    addr: SocketAddr,
    agent: &'a LocalIdentity,
    wallet_did: &'a str,
    grant_id: &'a str,
    op: &'a str,
    request_id: &'a str,
    args: &'a Value,
}

async fn invoke(
    Invocation {
        http,
        addr,
        agent,
        wallet_did,
        grant_id,
        op,
        request_id,
        args,
    }: Invocation<'_>,
) -> Result<Value> {
    let rpc = json!({
        "jsonrpc": "2.0",
        "id": request_id,
        "method": "SendMessage",
        "params": {"message": {"role": "ROLE_USER", "messageId": request_id, "parts": [{
            "data": {"wallet_did": wallet_did, "request_id": request_id,
                     "grant_id": grant_id, "op": op, "action": "invoke", "args": args}
        }]}}
    });
    let raw = serde_json::to_vec(&rpc)?;
    let t = identity::now();
    let claims = RequestProofClaims {
        iss: agent.did.clone(),
        aud: wallet_did.to_owned(),
        purpose: REQUEST_INTEGRITY_PURPOSE.to_owned(),
        content_sha256: identity::sha256_hex(&raw),
        jti: identity::nonce(),
        iat: t,
        exp: t + 60,
    };
    let proof = agent
        .sign(REQUEST_PROOF_TYP, &serde_json::to_value(claims)?)
        .await?;
    let response = http
        .post(format!("http://{addr}/a2a"))
        .header("Content-Type", "application/a2a+json")
        .header("Authorization", format!("SignetProof {proof}"))
        .body(raw)
        .send()
        .await?
        .json::<Value>()
        .await?;
    Ok(response)
}

async fn settle(
    service: &WalletService,
    agent_did: &str,
    request_id: &str,
    response: &Value,
    approval_required: bool,
) -> Result<Value> {
    // Pre-dispatch rejections (grant bounds, policy) surface as JSON-RPC
    // errors without a task; both outcomes are recorded faithfully.
    match response.get("result").and_then(|r| r.get("task")) {
        None => {
            anyhow::ensure!(
                !approval_required,
                "rpc rejection during an approval-required case: {response}"
            );
            Ok(json!({
                "state": "RPC_REJECTED",
                "error": response["error"]["message"].clone(),
                "task_id": null, "grant_id": null, "artifact": null
            }))
        }
        Some(task) => {
            let state = task["status"]["state"]
                .as_str()
                .with_context(|| format!("unexpected A2A reply: {response}"))?;
            anyhow::ensure!(
                state != STATE_AUTH_REQUIRED || approval_required,
                "approval required unexpectedly: {state}"
            );
            if state == STATE_AUTH_REQUIRED {
                let approved = service
                    .approve_task(
                        task["id"].as_str().context("missing task id")?,
                        TaskApproval::default(),
                    )
                    .await?;
                Ok(
                    json!({"state": approved.state, "artifact": approved.artifact,
                          "task_id": approved.id, "grant_id": approved.grant_id}),
                )
            } else {
                let record = service
                    .list_tasks(TaskFilter {
                        state: None,
                        iss: Some(agent_did.to_owned()),
                    })
                    .await?
                    .into_iter()
                    .find(|t| t.request_id == request_id)
                    .with_context(|| format!("task for {request_id} not found"))?;
                Ok(json!({"state": record.state, "artifact": record.artifact,
                          "task_id": record.id, "grant_id": record.grant_id,
                          "error": record.error}))
            }
        }
    }
}

/// Independent Slack-side check, outside the wallet entirely.
async fn slack_history(token: &str, channel: &str) -> Result<Vec<Value>> {
    let response = reqwest::Client::new()
        .get(format!(
            "https://slack.com/api/conversations.history?channel={channel}&limit=20"
        ))
        .header("Authorization", format!("Bearer {token}"))
        .send()
        .await?
        .json::<Value>()
        .await?;
    anyhow::ensure!(response["ok"] == true, "slack history error: {response}");
    Ok(response["messages"].as_array().cloned().unwrap_or_default())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "live Slack run: set SLACK_LIVE_TOKEN (and optionally SLACK_LIVE_CHANNEL)"]
async fn live_slack_pack_verification() -> Result<()> {
    let token = token();
    let channel = channel();
    let marker = format!("Signet live verification {}", identity::nonce());

    let dir = tempdir()?;
    let wallet_dir = dir.path().join("wallet");
    let mirror = dir.path().join("mirror");
    std::fs::create_dir_all(&mirror)?;
    let wallet = init_wallet(&wallet_dir, "https://signet-live.example").await?;
    let agent = init_wallet(
        &dir.path().join("agent"),
        "https://signet-live-agent.example",
    )
    .await?;
    mirror_peer(&mirror, &wallet.did, &wallet.history)?;
    mirror_peer(&mirror, &agent.did, &agent.history)?;

    // Install the catalog pack through the authenticated owner API on a
    // running wallet, exactly as an owner would.
    let egress = signet_core::providers::EgressClient::hardened()?;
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
    let owner_addr = {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let router = owner::router(service.clone(), addr);
        tokio::spawn(async move {
            let _ = axum::serve(listener, router).await;
        });
        addr
    };
    let owner = format!("http://{owner_addr}/api/v1");
    let mut bundle_manifests = serde_json::Map::new();
    let index: Value = serde_json::from_slice(&std::fs::read("packs/slack/pack.json")?)?;
    let manifest_root = Path::new(env!("CARGO_MANIFEST_DIR")).join("packs/slack");
    for entry in index["operations"].as_array().context("pack operations")? {
        let file = entry["file"].as_str().context("file")?;
        let raw: Value = serde_json::from_slice(&std::fs::read(manifest_root.join(file))?)?;
        bundle_manifests.insert(file.to_owned(), raw);
    }
    let bundle = json!({"allow_unsigned": true,
                        "bundle": {"index": index, "manifests": bundle_manifests}});
    let http = reqwest::Client::new();
    let receipt: Value = http
        .post(format!("{owner}/packs"))
        .header("Authorization", format!("Bearer {}", service.owner_token))
        .json(&bundle)
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    println!("live install receipt: {}", serde_json::to_string(&receipt)?);

    // Connect the Slack credential and pair the agent.
    service
        .connect_account(
            "slack".to_owned(),
            serde_json::from_value(json!({
                "type": "http_auth", "provider": "slack",
                "origin": "https://slack.com",
                "auth": {"scheme": "bearer", "token": token}
            }))?,
        )
        .await?;
    pair(&service, &agent).await?;

    let channel_arg = json!(channel);
    let mut evidence = serde_json::Map::new();
    evidence.insert("channel".into(), channel_arg.clone());
    evidence.insert("wallet_did".into(), json!(wallet.did));
    evidence.insert("agent_did".into(), json!(agent.did));
    evidence.insert("pack_receipt".into(), receipt.clone());
    evidence.insert("executed_at".into(), json!(chrono::Utc::now().to_rfc3339()));

    // Grants: one per operation, all pinned to the live channel.
    let mut grants = serde_json::Map::new();
    for (op, step_up) in [
        ("slack.chat.post.v1", false),
        ("slack.chat.update.v1", false),
        ("slack.conversations.history.v1", false),
    ] {
        let grant = service
            .create_grant(&serde_json::from_value(json!({
                "agent_did": agent.did,
                "credential_handle": "slack",
                "op": op,
                "target": {"channel": channel},
                "limit_calls": 3,"budget_max":null,
                "expires_at": identity::now() + 1800,
                "step_up": step_up
            }))?)
            .await?;
        grants.insert(op.to_owned(), json!(grant.id));
    }
    evidence.insert("grants".into(), Value::Object(grants.clone()));

    let addr = spawn_a2a(service.clone()).await?;
    let post_grant = grants["slack.chat.post.v1"].as_str().unwrap();
    let update_grant = grants["slack.chat.update.v1"].as_str().unwrap();
    let history_grant = grants["slack.conversations.history.v1"].as_str().unwrap();

    // 1. Allowed post through the wallet.
    let request_id = format!("live-post-{}", identity::nonce());
    let response = invoke(Invocation {
        http: &http,
        addr,
        agent: &agent,
        wallet_did: &wallet.did,
        grant_id: post_grant,
        op: "slack.chat.post.v1",
        request_id: &request_id,
        args: &json!({"channel": channel, "text": marker}),
    })
    .await?;
    let posted = settle(&service, &agent.did, &request_id, &response, false).await?;
    println!("post result: {posted}");
    anyhow::ensure!(
        posted["state"] == STATE_COMPLETED,
        "post did not complete: {posted}"
    );
    let ts = posted["artifact"]["ts"]
        .as_str()
        .context("missing ts in artifact")?
        .to_owned();
    evidence.insert("post_task".into(), posted.clone());

    // Independent Slack-side confirmation, outside the wallet.
    let history_after_post = slack_history(&token, &channel).await?;
    let confirmed = history_after_post
        .iter()
        .any(|m| m["ts"] == json!(ts) && m["text"] == json!(marker));
    anyhow::ensure!(
        confirmed,
        "independent history check did not find the posted message"
    );
    evidence.insert(
        "independent_post_check".into(),
        json!({
            "method": "GET conversations.history outside the wallet",
            "ts_matches": confirmed
        }),
    );

    // 2. Out-of-bounds channel: rejected before any Slack traffic.
    let before_count = history_after_post.len();
    let request_id = format!("live-oob-{}", identity::nonce());
    let response = invoke(Invocation {
        http: &http,
        addr,
        agent: &agent,
        wallet_did: &wallet.did,
        grant_id: post_grant,
        op: "slack.chat.post.v1",
        request_id: &request_id,
        args: &json!({"channel": "C0000000000", "text": "must not send"}),
    })
    .await?;
    let rejected = settle(&service, &agent.did, &request_id, &response, false).await?;
    println!("oob result: {rejected}");
    anyhow::ensure!(
        rejected["state"] == json!(STATE_REJECTED) || rejected["state"] == json!("RPC_REJECTED"),
        "out-of-bounds post was not rejected: {rejected} {response}"
    );
    let history_after_oob = slack_history(&token, &channel).await?;
    anyhow::ensure!(
        history_after_oob.len() == before_count,
        "channel changed during the out-of-bounds attempt"
    );
    evidence.insert("oob_result".into(), rejected.clone());
    evidence.insert("oob_channel_unchanged".into(), json!(true));

    // 3. Update the posted message through the wallet.
    let request_id = format!("live-update-{}", identity::nonce());
    let corrected = format!("{marker} (corrected)");
    let response = invoke(Invocation {
        http: &http,
        addr,
        agent: &agent,
        wallet_did: &wallet.did,
        grant_id: update_grant,
        op: "slack.chat.update.v1",
        request_id: &request_id,
        args: &json!({"channel": channel, "ts": ts, "text": corrected}),
    })
    .await?;
    let updated = settle(&service, &agent.did, &request_id, &response, false).await?;
    anyhow::ensure!(
        updated["state"] == STATE_COMPLETED,
        "update did not complete: {updated}"
    );
    evidence.insert("update_task".into(), updated.clone());

    // 4. Bounded history read through the wallet.
    let request_id = format!("live-history-{}", identity::nonce());
    let response = invoke(Invocation {
        http: &http,
        addr,
        agent: &agent,
        wallet_did: &wallet.did,
        grant_id: history_grant,
        op: "slack.conversations.history.v1",
        request_id: &request_id,
        args: &json!({"channel": channel, "limit": 5}),
    })
    .await?;
    let read = settle(&service, &agent.did, &request_id, &response, false).await?;
    anyhow::ensure!(
        read["state"] == STATE_COMPLETED,
        "history read did not complete: {read}"
    );
    let messages = read["artifact"]["messages"]
        .as_array()
        .context("messages")?;
    anyhow::ensure!(
        messages
            .iter()
            .any(|m| m["ts"] == json!(ts) && m["text"] == json!(corrected)),
        "wallet history read did not contain the corrected message"
    );
    evidence.insert("history_task".into(), read.clone());

    println!(
        "EVIDENCE {}",
        serde_json::to_string_pretty(&Value::Object(evidence))?
    );
    Ok(())
}

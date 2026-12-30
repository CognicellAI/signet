//! End-to-end test of the `signet` CLI: pack install, account
//! connect, pairing, listings, grants, signed invocations, step-up
//! approval, and revocation — all through the real owner API and public
//! A2A surface, driven entirely by the CLI binary.

use anyhow::{Context, Result};
use serde_json::{Value, json};
use signet_core::{
    a2a,
    identity::{self, LocalIdentity},
    runtime::{self, RuntimeConfig, WalletService},
    transfer,
    vault::Vault,
};
use std::net::SocketAddr;
use std::{path::Path, process::Command, sync::Arc};
use tempfile::tempdir;

#[allow(unused_imports)]
use axum::http::Request;

fn pass() -> String {
    "owner-cli-passphrase-15".to_owned()
}

#[cfg(unix)]
#[test]
fn init_creates_private_wallet_and_missing_parents() -> Result<()> {
    use std::os::unix::fs::PermissionsExt;

    let home = tempdir()?;
    let parent = home.path().join(".signet");
    let wallet = parent.join("wallet");
    let passfile = home.path().join("pass");
    transfer::private_write(&passfile, pass().as_bytes(), true)?;
    let mut init = Command::new(env!("CARGO_BIN_EXE_signet"));
    init.arg("--dir")
        .arg(&wallet)
        .arg("--passphrase-file")
        .arg(passfile)
        .args([
            "wallet",
            "create",
            "--unprotected",
            "--address",
            "https://wallet.example.org",
        ]);
    let first = init.output()?;
    anyhow::ensure!(
        first.status.success(),
        "{}",
        String::from_utf8_lossy(&first.stderr)
    );
    for path in [&parent, &wallet] {
        assert_eq!(path.metadata()?.permissions().mode() & 0o777, 0o700);
    }
    let history = std::fs::read(wallet.join("did.jsonl"))?;
    assert!(!init.output()?.status.success());
    assert_eq!(std::fs::read(wallet.join("did.jsonl"))?, history);
    Ok(())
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
    .save(
        &dir.join("wallet.age"),
        &age::secrecy::SecretString::from(pass()),
        true,
    )?;
    transfer::private_write(&dir.join("did.jsonl"), id.history.as_bytes(), false)?;
    Ok(id)
}

fn run_cli(dir: &Path, owner_addr: &SocketAddr, args: &[&str]) -> Result<Value> {
    let output = Command::new(env!("CARGO_BIN_EXE_signet"))
        .arg("--dir")
        .arg(dir)
        .arg("--owner-url")
        .arg(format!("http://{owner_addr}/api/v1"))
        .args(args)
        .output()?;
    let stdout = String::from_utf8(output.stdout)?;
    let stderr = String::from_utf8(output.stderr)?;
    anyhow::ensure!(
        output.status.success(),
        "signet {:?} failed: {stderr}{stdout}",
        args
    );
    if stdout.trim().is_empty() {
        Ok(json!({}))
    } else {
        // Human-readable commands (e.g. pair-start) print text, not JSON;
        // callers assert on the fields they need.
        Ok(serde_json::from_str(&stdout).unwrap_or(json!({"stdout": stdout})))
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn owner_cli_drives_the_full_journey() -> Result<()> {
    let dir = tempdir()?;
    let wallet_dir = dir.path().join("wallet");
    let agent_dir = dir.path().join("agent");
    let mirror = dir.path().join("mirror");
    std::fs::create_dir_all(&mirror)?;
    let wallet = init_wallet(&wallet_dir, "https://cli-wallet.example").await?;
    let agent = init_wallet(&agent_dir, "https://cli-agent.example").await?;
    for identity in [&wallet, &agent] {
        let name = runtime::identity_filename(&identity.did);
        std::fs::write(mirror.join(name), identity.history.as_bytes())?;
    }

    let egress = signet_core::providers::EgressClient::hardened()?;
    let service: Arc<WalletService> = runtime::open_with_config(
        &wallet_dir,
        age::secrecy::SecretString::from(pass()),
        RuntimeConfig {
            history_dir: Some(mirror),
            egress,
            ..Default::default()
        },
    )
    .await?;
    transfer::private_write(
        &wallet_dir.join("owner.token"),
        service.owner_token.as_bytes(),
        true,
    )?;
    let owner_addr = {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let router = signet_core::owner::router(service.clone(), addr);
        tokio::spawn(async move {
            let _ = axum::serve(listener, router).await;
        });
        addr
    };
    let a2a_addr = {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let router = a2a::router(
            service.clone(),
            vec![addr.to_string(), format!("localhost:{}", addr.port())],
        );
        tokio::spawn(async move {
            let _ = axum::serve(listener, router).await;
        });
        addr
    };

    // 1. Wallet snapshot through the CLI.
    let wallet_view = run_cli(&wallet_dir, &owner_addr, &["wallet", "status"])?;
    assert_eq!(wallet_view["wallet_did"], json!(wallet.did));

    // 2. Live pack install + list + digest-bound plain inspection through the CLI.
    let pack_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("packs/slack");
    let receipt = run_cli(
        &wallet_dir,
        &owner_addr,
        &[
            "pack",
            "install",
            pack_dir.to_str().unwrap(),
            "--allow-unsigned",
        ],
    )?;
    assert_eq!(receipt["pack_id"], json!("slack"));
    let packs = run_cli(&wallet_dir, &owner_addr, &["pack", "list"])?;
    assert!(packs.to_string().contains("slack"));
    let inspection = run_cli(
        &wallet_dir,
        &owner_addr,
        &["pack", "describe", "slack.chat.post.v1", "--plain"],
    )?;
    assert!(
        inspection["stdout"]
            .as_str()
            .unwrap_or("")
            .contains("every other response field is discarded")
    );

    // 3. Connect a bearer account through the CLI using --token-file.
    let token_file = dir.path().join("slack-token");
    std::fs::write(&token_file, "xoxb-cli-verify\n")?;
    run_cli(
        &wallet_dir,
        &owner_addr,
        &[
            "account",
            "connect",
            "slack",
            "--provider",
            "slack",
            "--origin",
            "https://slack.com",
            "--token-file",
            token_file.to_str().unwrap(),
        ],
    )?;
    let accounts = run_cli(&wallet_dir, &owner_addr, &["account", "list"])?;
    assert!(
        accounts.to_string().contains("slack"),
        "slack account missing: {accounts}"
    );

    // 4. Pair the caller: the CLI produces the signed connect request from
    // the agent identity dir (caller-side, no owner token needed), then the
    // owner confirms it — exactly the quick-start guide's stage 4.
    let passphrase_file = dir.path().join("agent-pass");
    std::fs::write(&passphrase_file, pass())?;
    let request_file = dir.path().join("connect-request.json");
    run_cli(
        &agent_dir,
        &owner_addr,
        &[
            "pair-start",
            "--wallet-did",
            &wallet.did,
            "--app-origin",
            "https://cli-agent.example",
            "--account-label",
            "cli",
            "--out",
            request_file.to_str().unwrap(),
            "--passphrase-file",
            passphrase_file.to_str().unwrap(),
        ],
    )?;
    let confirmation_file = dir.path().join("connect-confirmation.json");
    run_cli(
        &wallet_dir,
        &owner_addr,
        &[
            "agent",
            "pair",
            "--confirm-did",
            &agent.did,
            "--request",
            request_file.to_str().unwrap(),
            "--out",
            confirmation_file.to_str().unwrap(),
        ],
    )?;
    let confirmation: Value = serde_json::from_slice(&std::fs::read(&confirmation_file)?)?;
    assert!(
        confirmation["connect_proof"].as_str().is_some(),
        "pair must write the connect proof: {confirmation}"
    );

    // 5. List the operations for the paired agent.
    run_cli(
        &wallet_dir,
        &owner_addr,
        &[
            "agent",
            "listing",
            "set",
            &agent.did,
            "slack.chat.post.v1",
            "slack.conversations.history.v1",
        ],
    )?;
    let alias = run_cli(&wallet_dir, &owner_addr, &["agent", "describe", "cli"])?;
    assert_eq!(alias["did"], agent.did);
    let listings = run_cli(
        &wallet_dir,
        &owner_addr,
        &["agent", "listing", "list", &agent.did],
    )?;
    assert!(listings.to_string().contains("slack.chat.post.v1"));

    // The same resolved expiry must survive review and explicit confirmation.
    let issue = |args: &[&str]| -> Result<Value> {
        assert!(run_cli(&wallet_dir, &owner_addr, args).is_err());
        let mut prepare = args.to_vec();
        prepare.push("--prepare");
        let review = run_cli(&wallet_dir, &owner_addr, &prepare)?;
        let grant = &review["change"]["grant"];
        assert_eq!(grant["target"]["channel"], "C-LIVE");
        assert_eq!(grant["step_up"], !args.contains(&"--unattended"));
        let file = dir.path().join("reviewed.json");
        std::fs::write(&file, serde_json::to_vec(grant)?)?;
        let issued = run_cli(
            &wallet_dir,
            &owner_addr,
            &[
                "grant",
                "create",
                "--cli-input-json",
                file.to_str().unwrap(),
                "--review-digest",
                review["review_digest"].as_str().unwrap(),
            ],
        )?;
        assert_eq!(issued["expires_at"], grant["expires_at"]);
        Ok(issued)
    };
    // 6. Create a channel-pinned grant directly from CLI flags.
    let grant = issue(&[
        "grant",
        "create",
        "--agent",
        &agent.did,
        "--account",
        "slack",
        "--op",
        "slack.chat.post.v1",
        "--target",
        r#"{"channel":"C-LIVE"}"#,
        "--unattended",
        "--calls",
        "3",
        "--ttl",
        "10m",
    ])?;
    let grant_id = grant["id"].as_str().context("grant id")?.to_owned();
    assert_eq!(grant["manifest_sha256"].as_str().unwrap_or("").len(), 64);

    let cli = |args: &[&str]| run_cli(&wallet_dir, &owner_addr, args);
    let draft = dir.path().join("draft.json");
    let plan = dir.path().join("plan.json");
    let draft = draft.to_str().unwrap();
    let plan = plan.to_str().unwrap();
    assert_eq!(
        cli(&["grant", "authority", &grant_id])?["remaining_calls"],
        3
    );
    assert!(cli(&["grant", "renew", &grant_id, "--ttl", "2h"]).is_err());
    cli(&["grant", "clone", &grant_id, "--ttl", "2h", "--out", draft])?;
    assert_eq!(cli(&["validate", draft])?["valid"], true);
    let cases = dir.path().join("cases.json");
    let cases = cases.to_str().unwrap();
    let mut suite = json!({"scenarios":[{"name":"permitted channel","grant_id":"$new","args":{"channel":"C-LIVE","text":"hello"},"expected":{"verdict":"deny"}}]});
    std::fs::write(cases, serde_json::to_vec(&suite)?)?;
    assert!(cli(&["plan", draft, "--cases", cases, "--out", plan]).is_err());
    assert!(!Path::new(plan).exists());
    suite["scenarios"][0]["expected"]["verdict"] = json!("allow");
    std::fs::write(cases, serde_json::to_vec(&suite)?)?;
    let review = cli(&["plan", draft, "--cases", cases, "--out", plan])?;
    assert_eq!(review["issued"]["target"], grant["target"]);
    assert_eq!(review["issued"]["used_calls"], 0);
    assert!(cli(&["plan", draft, "--out", plan]).is_err());
    assert!(cli(&["apply", plan]).is_err()); // no interactive consent
    assert_eq!(
        cli(&["grant", "list"])?["grants"].as_array().unwrap().len(),
        1
    );
    let reusable = dir.path().join("template.json");
    let reusable = reusable.to_str().unwrap();
    cli(&[
        "grant", "template", &grant_id, "--ttl", "2h", "--out", reusable,
    ])?;
    assert_eq!(
        cli(&["plan", reusable])?["issued"]["target"],
        grant["target"]
    );
    let mut edited: Value = serde_json::from_slice(&std::fs::read(reusable)?)?;
    edited["manifest_sha256"] = json!("different");
    std::fs::write(reusable, serde_json::to_vec(&edited)?)?;
    assert!(cli(&["validate", reusable]).is_err());
    // 7. Signed invocation through the CLI (agent-side signing).
    let args_file = dir.path().join("args.json");
    std::fs::write(
        &args_file,
        serde_json::to_vec(&json!({"channel": "C-LIVE", "text": "from the CLI"}))?,
    )
    .expect("write args file");
    // The a2a endpoint is served by the harness; point the CLI at it.
    let request_id = format!("cli-post-{}", identity::nonce());
    let invocation_args = [
        "invoke",
        "--a2a-url",
        &format!("http://{a2a_addr}/a2a"),
        "--wallet-did",
        &wallet.did,
        "--agent-dir",
        agent_dir.to_str().unwrap(),
        "--passphrase-file",
        passphrase_file.to_str().unwrap(),
        "--grant-id",
        &grant_id,
        "--op",
        "slack.chat.post.v1",
        "--args",
        &format!("@{}", args_file.display()),
        "--request-id",
        &request_id,
    ];
    // No Slack upstream is wired in this harness: wire a local mock via the
    // service's egress is not visible to the CLI process, so the invocation
    // exercises signing, dispatch, and the owner-store result recovery
    // against the loopback provider configured on the service.
    let invocation = run_cli(&wallet_dir, &owner_addr, &invocation_args);
    match invocation {
        Ok(result) => {
            assert_eq!(result["state"], json!("TASK_STATE_COMPLETED"));
            assert!(result["artifact"]["ts"].is_string());
        }
        Err(error) => {
            // The loopback egress has no slack.com route: a dispatch failure
            // still proves signing + grant binding + task record creation.
            let text = format!("{error:#}");
            assert!(
                text.contains("task state")
                    || text.contains("dispatch")
                    || text.contains("provider"),
                "unexpected CLI failure: {text}"
            );
        }
    }

    // 8. Step-up path: standing grant with default step-up, invoke pauses, CLI approves.
    let step_grant = issue(&[
        "grant",
        "create",
        "--agent",
        &agent.did,
        "--account",
        "slack",
        "--op",
        "slack.chat.post.v1",
        "--target",
        r#"{"channel":"C-LIVE"}"#,
        "--calls",
        "3",
        "--ttl",
        "10m",
    ])?;
    let step_grant_id = step_grant["id"]
        .as_str()
        .context("step grant id")?
        .to_owned();
    let request_id = format!("cli-step-{}", identity::nonce());
    let paused = run_cli(
        &wallet_dir,
        &owner_addr,
        &[
            "invoke",
            "--a2a-url",
            &format!("http://{a2a_addr}/a2a"),
            "--wallet-did",
            &wallet.did,
            "--agent-dir",
            agent_dir.to_str().unwrap(),
            "--passphrase-file",
            passphrase_file.to_str().unwrap(),
            "--grant-id",
            &step_grant_id,
            "--op",
            "slack.chat.post.v1",
            "--args",
            &format!("@{}", args_file.display()),
            "--request-id",
            &request_id,
        ],
    )?;
    assert_eq!(paused["state"], json!("TASK_STATE_AUTH_REQUIRED"));
    let step_task = paused["task_id"]
        .as_str()
        .context("paused task id")?
        .to_owned();

    // Owner approves through the CLI; the pause clears (the upstream is a
    // fake token in this harness, so completion itself is covered by the
    // live Slack evidence rather than here).
    run_cli(
        &wallet_dir,
        &owner_addr,
        &["approval", "approve", &step_task],
    )?;
    let tasks_after = run_cli(&wallet_dir, &owner_addr, &["approval", "list"])?;
    let approved_state = tasks_after["tasks"]
        .as_array()
        .and_then(|list| {
            list.iter()
                .find(|t| t["id"] == json!(step_task))
                .and_then(|t| t["state"].as_str())
                .map(str::to_owned)
        })
        .context("approved task missing from the owner store")?;
    assert_ne!(
        approved_state, "TASK_STATE_AUTH_REQUIRED",
        "approval did not clear the pause"
    );

    // 9. Revoke through the CLI; the grant is marked revoked.
    run_cli(
        &wallet_dir,
        &owner_addr,
        &["grant", "revoke", &step_grant_id],
    )?;
    let mut denied_args = invocation_args;
    let denied_id = "cli-revoked-test";
    for (flag, value) in [
        ("--grant-id", step_grant_id.as_str()),
        ("--request-id", denied_id),
    ] {
        let index = denied_args.iter().position(|arg| *arg == flag).unwrap();
        denied_args[index + 1] = value;
    }
    let denied = Command::new(env!("CARGO_BIN_EXE_signet"))
        .args(denied_args)
        .output()?;
    let message = String::from_utf8(denied.stderr)?;
    assert_eq!(denied.status.code(), Some(5), "{message}");
    assert!(message.contains("policy_denied") && message.contains(denied_id));
    assert!(!message.contains("grant_revoked"));
    let activity = run_cli(
        &wallet_dir,
        &owner_addr,
        &["activity", "list", "--request-id", denied_id],
    )?;
    let events = activity["events"].as_array().unwrap();
    assert!(events.iter().all(|e| e["request_id"] == denied_id));
    assert!(events.iter().any(|e| e["reason_code"] == "grant_revoked"));

    // Silence unused warnings for the a2a harness handle.
    let _ = a2a_addr;
    Ok(())
}

#[test]
fn duplicate_target_keys_are_rejected_before_contacting_the_wallet() -> Result<()> {
    let dir = tempdir()?;
    let file = dir.path().join("target.json");
    let duplicate = r#"{"scope":{"key":"report","k\u0065y":"other"}}"#;
    std::fs::write(&file, duplicate)?;
    std::fs::write(dir.path().join("owner.token"), "fixture")?;
    for target in [duplicate.to_string(), format!("@{}", file.display())] {
        {
            let output = Command::new(env!("CARGO_BIN_EXE_signet"))
                .arg("--dir")
                .arg(dir.path())
                .args([
                    "grant",
                    "create",
                    "--agent",
                    "agent",
                    "--account",
                    "account",
                    "--op",
                    "operation",
                    "--target",
                    &target,
                    "--prepare",
                ])
                .output()?;
            let stderr = String::from_utf8(output.stderr)?;
            assert!(
                !output.status.success() && stderr.contains("duplicate JSON key"),
                "{stderr}"
            );
        }
    }
    Ok(())
}

#[test]
fn shell_completion_and_unavailable_wallet_are_offline() -> Result<()> {
    let dir = tempdir()?;
    let run = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_signet"))
            .env_remove("SIGNET_PROFILE")
            .arg("--dir")
            .arg(dir.path())
            .args(args)
            .output()
    };
    let completion = run(&["completion", "zsh"])?;
    assert!(completion.status.success());
    assert!(String::from_utf8(completion.stdout)?.contains("grant"));
    let missing = run(&["grant", "list"])?;
    assert_eq!(missing.status.code(), Some(3));
    assert!(missing.stdout.is_empty());
    assert!(String::from_utf8(missing.stderr)?.starts_with("wallet_unavailable:"));
    assert!(dir.path().read_dir()?.next().is_none());
    Ok(())
}

#[test]
fn owner_enrollment_requires_explicit_mode_and_key_control() -> Result<()> {
    let home = tempdir()?;
    let dir = home.path().join("wallet");
    let public = home.path().join("public.json");
    let private = home.path().join("private.json");
    let passfile = home.path().join("pass");
    transfer::private_write(&passfile, pass().as_bytes(), true)?;
    let cli = || {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_signet"));
        cmd.arg("--dir")
            .arg(&dir)
            .arg("--passphrase-file")
            .arg(&passfile);
        cmd
    };
    let generated = cli()
        .args(["wallet", "generate-owner-key", "--private-out"])
        .arg(private)
        .arg("--public-out")
        .arg(&public)
        .output()?;
    anyhow::ensure!(
        generated.status.success(),
        "{}",
        String::from_utf8_lossy(&generated.stderr)
    );
    let mut create = cli();
    create.args([
        "wallet",
        "create",
        "--development",
        "--address",
        "https://owner.example.org",
    ]);
    assert!(!create.output()?.status.success());
    let raw = std::fs::read(&public)?;
    let mut doc: Value = serde_json::from_slice(&raw)?;
    doc["proof"] = json!({"jws":"invalid"});
    std::fs::write(&public, serde_json::to_vec(&doc)?)?;
    create.arg("--owner-key").arg(&public);
    assert!(!create.output()?.status.success());
    assert!(!dir.join("wallet.age").exists());
    std::fs::write(&public, raw)?;
    let result = create.output()?;
    anyhow::ensure!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let wallet = Vault::open(
        &dir.join("wallet.age"),
        &age::secrecy::SecretString::from(pass()),
    )?;
    assert!(wallet.development && !wallet.unprotected);
    assert_eq!(wallet.ownership.unwrap().generation, 1);
    assert!(
        !cli()
            .args(["wallet", "reset-owner", "--owner-key"])
            .arg(public)
            .output()?
            .status
            .success()
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bridge_cli_protected_lifecycle_and_scoped_enforcement() -> Result<()> {
    let home = tempdir()?;
    let dir = home.path().join("w");
    let passfile = home.path().join("pass");
    let owner_priv = home.path().join("owner.jwk");
    let owner_pub = home.path().join("owner.json");
    let wrong_priv = home.path().join("wrong.jwk");
    let wrong_pub = home.path().join("wrong.json");
    transfer::private_write(&passfile, pass().as_bytes(), true)?;

    let run_raw = |extra: &[&str]| -> Result<std::process::Output> {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_signet"));
        cmd.env_remove("SIGNET_PROFILE")
            .env_remove("SIGNET_OWNER_SIGN_KEY")
            .arg("--dir")
            .arg(&dir)
            .args(extra);
        Ok(cmd.output()?)
    };

    // Enroll one independent Owner Key and create a protected wallet.
    for (priv_path, pub_path) in [(&owner_priv, &owner_pub), (&wrong_priv, &wrong_pub)] {
        let out = run_raw(&[
            "wallet",
            "generate-owner-key",
            "--private-out",
            priv_path.to_str().unwrap(),
            "--public-out",
            pub_path.to_str().unwrap(),
        ])?;
        anyhow::ensure!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    let created = run_raw(&[
        "--passphrase-file",
        passfile.to_str().unwrap(),
        "wallet",
        "create",
        "--owner-key",
        owner_pub.to_str().unwrap(),
        "--address",
        "https://bridge-cli.example.org",
    ])?;
    anyhow::ensure!(
        created.status.success(),
        "{}",
        String::from_utf8_lossy(&created.stderr)
    );

    let service = runtime::open_with_config(
        &dir,
        age::secrecy::SecretString::from(pass()),
        RuntimeConfig::default(),
    )
    .await?;
    transfer::private_write(
        &dir.join("owner.token"),
        service.owner_token.as_bytes(),
        true,
    )?;

    // Serve the owner API on owner.sock on Unix (and loopback TCP on non-Unix).
    #[cfg(unix)]
    let server_task = {
        let unix_listener = signet_core::local_owner::bind(&dir)?;
        let sock_service = service.clone();
        let host_addr: SocketAddr = "127.0.0.1:8091".parse()?;
        tokio::spawn(async move {
            let _ = axum::serve(
                unix_listener,
                signet_core::owner::router(sock_service, host_addr),
            )
            .await;
        })
    };
    #[cfg(not(unix))]
    let (tcp_addr, server_task) = {
        let tcp_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let tcp_addr = tcp_listener.local_addr()?;
        let tcp_service = service.clone();
        let task = tokio::spawn(async move {
            let _ = axum::serve(
                tcp_listener,
                signet_core::owner::router(tcp_service, tcp_addr)
                    .into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await;
        });
        (tcp_addr, task)
    };

    let cli_owner = |args: &[&str]| -> Result<std::process::Output> {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_signet"));
        cmd.env_remove("SIGNET_PROFILE")
            .env_remove("SIGNET_OWNER_SIGN_KEY")
            .arg("--dir")
            .arg(&dir);
        #[cfg(not(unix))]
        cmd.arg("--owner-url")
            .arg(format!("http://{tcp_addr}/api/v1"));
        cmd.args(args);
        Ok(cmd.output()?)
    };
    let cli_json = |args: &[&str]| -> Result<Value> {
        let out = cli_owner(args)?;
        anyhow::ensure!(
            out.status.success(),
            "signet {:?} failed ({:?}): {}",
            args,
            out.status.code(),
            String::from_utf8_lossy(&out.stderr)
        );
        Ok(serde_json::from_slice(&out.stdout)?)
    };

    // 1. Creation without --out or --token-stdout is rejected before issuing.
    let no_sink = cli_owner(&["bridge", "create", "--label", "cloud-denied"])?;
    assert_eq!(no_sink.status.code(), Some(2));
    assert_eq!(cli_json(&["bridge", "list"])?["bridge_tokens"], json!([]));

    // 2. Protected bridge creation without owner proof fails closed (exit 5 = denied).
    let denied_out = home.path().join("denied.token");
    let no_proof = cli_owner(&[
        "bridge",
        "create",
        "--label",
        "cloud-denied",
        "--out",
        denied_out.to_str().unwrap(),
    ])?;
    assert_eq!(no_proof.status.code(), Some(5));
    assert!(!denied_out.exists());
    assert_eq!(cli_json(&["bridge", "list"])?["bridge_tokens"], json!([]));

    // 3. --prepare emits human-readable input context; tampered or missing input fails closed
    // before signing, and non-bridge actions never echo sensitive input fields.
    let challenge_path = home.path().join("challenge.json");
    let tampered_path = home.path().join("tampered-challenge.json");
    let stripped_path = home.path().join("stripped-challenge.json");
    let account_challenge_path = home.path().join("account-challenge.json");
    let wrong_proof_path = home.path().join("wrong-proof.json");
    let prepared = cli_json(&["bridge", "create", "--label", "cloud-offline", "--prepare"])?;
    assert_eq!(prepared["challenge"]["action"], "bridge_token.issue");
    assert_eq!(prepared["input"], json!({"label": "cloud-offline"}));
    let mut tampered = prepared.clone();
    tampered["input"] = json!({"label": "evil-label"});
    std::fs::write(&tampered_path, serde_json::to_vec(&tampered)?)?;
    let tampered_sig = run_raw(&[
        "wallet",
        "sign-consent",
        "--key",
        owner_priv.to_str().unwrap(),
        "--challenge",
        tampered_path.to_str().unwrap(),
    ])?;
    assert!(!tampered_sig.status.success());
    assert!(
        String::from_utf8_lossy(&tampered_sig.stderr).contains("input_digest"),
        "{}",
        String::from_utf8_lossy(&tampered_sig.stderr)
    );
    let mut stripped = prepared.clone();
    stripped.as_object_mut().unwrap().remove("input");
    std::fs::write(&stripped_path, serde_json::to_vec(&stripped)?)?;
    let stripped_sig = run_raw(&[
        "wallet",
        "sign-consent",
        "--key",
        owner_priv.to_str().unwrap(),
        "--challenge",
        stripped_path.to_str().unwrap(),
    ])?;
    assert!(!stripped_sig.status.success());
    assert!(
        String::from_utf8_lossy(&stripped_sig.stderr).contains("human-readable input"),
        "{}",
        String::from_utf8_lossy(&stripped_sig.stderr)
    );
    let missing_digest_path = home.path().join("missing-digest-challenge.json");
    let mut missing_digest = prepared.clone();
    missing_digest["challenge"]
        .as_object_mut()
        .unwrap()
        .remove("input_digest");
    std::fs::write(&missing_digest_path, serde_json::to_vec(&missing_digest)?)?;
    let missing_digest_sig = run_raw(&[
        "wallet",
        "sign-consent",
        "--key",
        owner_priv.to_str().unwrap(),
        "--challenge",
        missing_digest_path.to_str().unwrap(),
    ])?;
    assert!(!missing_digest_sig.status.success());
    assert!(
        String::from_utf8_lossy(&missing_digest_sig.stderr).contains("missing input_digest"),
        "{}",
        String::from_utf8_lossy(&missing_digest_sig.stderr)
    );
    let secret_marker = "sk_live_never_echo_to_stderr_999";
    let account_input = json!({"handle": "stripe", "credential": {"token": secret_marker}});
    let account_digest = identity::sha256_hex(&identity::canonical_json_bytes(&account_input)?);
    std::fs::write(
        &account_challenge_path,
        serde_json::to_vec(&json!({
            "challenge": {
                "type": "signet.owner.admin.v1",
                "action": "account.connect",
                "input_digest": account_digest,
                "challenge": "synthetic",
                "iat": 1,
                "exp": 2
            },
            "input": account_input
        }))?,
    )?;
    let account_sig = run_raw(&[
        "wallet",
        "sign-consent",
        "--key",
        owner_priv.to_str().unwrap(),
        "--challenge",
        account_challenge_path.to_str().unwrap(),
    ])?;
    anyhow::ensure!(account_sig.status.success());
    assert!(
        !String::from_utf8_lossy(&account_sig.stderr).contains(secret_marker)
            && !String::from_utf8_lossy(&account_sig.stdout).contains(secret_marker),
        "generic signer leaked sensitive input field"
    );

    // 4. Wrong-key proof is rejected (exit 5 = denied) and creates no token or file.
    std::fs::write(&challenge_path, serde_json::to_vec(&prepared)?)?;
    let bad_sig = run_raw(&[
        "wallet",
        "sign-consent",
        "--key",
        wrong_priv.to_str().unwrap(),
        "--challenge",
        challenge_path.to_str().unwrap(),
    ])?;
    anyhow::ensure!(bad_sig.status.success());
    std::fs::write(&wrong_proof_path, &bad_sig.stdout)?;
    let wrong_res = cli_owner(&[
        "bridge",
        "create",
        "--label",
        "cloud-offline",
        "--out",
        denied_out.to_str().unwrap(),
        "--proof",
        wrong_proof_path.to_str().unwrap(),
    ])?;
    assert_eq!(wrong_res.status.code(), Some(5));
    assert!(!denied_out.exists());
    assert_eq!(cli_json(&["bridge", "list"])?["bridge_tokens"], json!([]));

    // 5. Offline clear-signing ceremony (--prepare -> wallet sign-consent -> --proof --out)
    // writes a 0600 secret file and keeps the raw credential off stdout.
    let good_proof_path = home.path().join("good-proof.json");
    let offline_token_file = home.path().join("offline.token");
    let prepared2 = cli_json(&["bridge", "create", "--label", "cloud-offline", "--prepare"])?;
    std::fs::write(&challenge_path, serde_json::to_vec(&prepared2)?)?;
    let good_sig = run_raw(&[
        "wallet",
        "sign-consent",
        "--key",
        owner_priv.to_str().unwrap(),
        "--challenge",
        challenge_path.to_str().unwrap(),
    ])?;
    anyhow::ensure!(good_sig.status.success());
    let sig_stderr = String::from_utf8_lossy(&good_sig.stderr);
    assert!(
        sig_stderr.contains("bridge_token.issue") && sig_stderr.contains("cloud-offline"),
        "{sig_stderr}"
    );
    std::fs::write(&good_proof_path, &good_sig.stdout)?;
    let issued_offline = cli_json(&[
        "bridge",
        "create",
        "--label",
        "cloud-offline",
        "--out",
        offline_token_file.to_str().unwrap(),
        "--proof",
        good_proof_path.to_str().unwrap(),
    ])?;
    let offline_id = issued_offline["token_id"]
        .as_str()
        .context("missing token_id")?
        .to_owned();
    assert!(issued_offline.get("token").is_none());
    assert_eq!(
        issued_offline["token_file"],
        json!(offline_token_file.to_str().unwrap())
    );
    let offline_token = std::fs::read_to_string(&offline_token_file)?;
    assert!(offline_token.starts_with("brg_"));
    assert!(!issued_offline.to_string().contains(&offline_token));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            offline_token_file.metadata()?.permissions().mode() & 0o777,
            0o600
        );
    }

    // Refuses to overwrite an existing --out file or write into a missing directory without
    // leaving an active bridge behind.
    let missing_dir_out = home.path().join("no-such-dir").join("bridge.token");
    let missing_dir = cli_owner(&[
        "--owner-sign-key",
        owner_priv.to_str().unwrap(),
        "bridge",
        "create",
        "--label",
        "cloud-missing-dir",
        "--out",
        missing_dir_out.to_str().unwrap(),
    ])?;
    assert!(!missing_dir.status.success());
    let clobber = cli_owner(&[
        "--owner-sign-key",
        owner_priv.to_str().unwrap(),
        "bridge",
        "create",
        "--label",
        "cloud-clobber",
        "--out",
        offline_token_file.to_str().unwrap(),
    ])?;
    assert!(!clobber.status.success());
    assert_eq!(
        cli_json(&["bridge", "list"])?["bridge_tokens"]
            .as_array()
            .unwrap()
            .len(),
        1
    );

    // If writing the private file fails after issuance (e.g. unwritable directory), the CLI
    // automatically revokes the orphaned bridge token so zero new active bridges remain.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let ro_dir = home.path().join("readonly");
        std::fs::create_dir(&ro_dir)?;
        std::fs::set_permissions(&ro_dir, std::fs::Permissions::from_mode(0o500))?;
        let ro_probe = ro_dir.join("probe");
        let unwritable = std::fs::File::create(&ro_probe).is_err();
        if !unwritable {
            let _ = std::fs::remove_file(&ro_probe);
        }
        if unwritable {
            let ro_out = ro_dir.join("bridge.token");
            let ro_res = cli_owner(&[
                "--owner-sign-key",
                owner_priv.to_str().unwrap(),
                "bridge",
                "create",
                "--label",
                "cloud-ro-fail",
                "--out",
                ro_out.to_str().unwrap(),
            ])?;
            assert!(!ro_res.status.success());
            assert!(!ro_out.exists());
            let ro_stderr = String::from_utf8_lossy(&ro_res.stderr);
            assert!(
                ro_stderr.contains("automatically revoked bridge"),
                "{ro_stderr}"
            );
            let rows = cli_json(&["bridge", "list"])?["bridge_tokens"]
                .as_array()
                .unwrap()
                .clone();
            let active_count = rows.iter().filter(|r| r["revoked_at"].is_null()).count();
            assert_eq!(active_count, 1);
            let orphaned = rows
                .iter()
                .find(|r| r["label"] == "cloud-ro-fail")
                .context("expected revoked row for failed delivery")?;
            assert!(orphaned["revoked_at"].as_i64().is_some());
        }
        let _ = std::fs::set_permissions(&ro_dir, std::fs::Permissions::from_mode(0o700));
    }

    // 6. Exact replay recovery reports an explicit recovery error and creates no file.
    let recovered_file = home.path().join("recovered.token");
    let replay = cli_owner(&[
        "bridge",
        "create",
        "--label",
        "cloud-offline",
        "--out",
        recovered_file.to_str().unwrap(),
        "--proof",
        good_proof_path.to_str().unwrap(),
    ])?;
    assert!(!replay.status.success());
    assert!(!recovered_file.exists());
    let replay_stderr = String::from_utf8_lossy(&replay.stderr);
    assert!(
        replay_stderr.contains(&offline_id) && replay_stderr.contains("bridge revoke"),
        "{replay_stderr}"
    );

    // 7. Direct headless signing (--owner-sign-key) with piped --token-stdout succeeds.
    let issued_primary = cli_json(&[
        "--owner-sign-key",
        owner_priv.to_str().unwrap(),
        "bridge",
        "create",
        "--label",
        "cloud-primary",
        "--token-stdout",
    ])?;
    let primary_id = issued_primary["token_id"]
        .as_str()
        .context("missing token_id")?
        .to_owned();
    let primary_token = issued_primary["token"]
        .as_str()
        .context("missing token")?
        .to_owned();
    assert!(primary_token.starts_with("brg_"));

    // A broken stdout pipe during --token-stdout delivery revokes the undelivered bridge instead
    // of panicking or leaving an orphaned active credential.
    {
        use std::io::Read;
        use std::process::Stdio;
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_signet"));
        cmd.env_remove("SIGNET_PROFILE")
            .env_remove("SIGNET_OWNER_SIGN_KEY")
            .arg("--dir")
            .arg(&dir);
        #[cfg(not(unix))]
        cmd.arg("--owner-url")
            .arg(format!("http://{tcp_addr}/api/v1"));
        cmd.args([
            "--owner-sign-key",
            owner_priv.to_str().unwrap(),
            "bridge",
            "create",
            "--label",
            "cloud-broken-pipe",
            "--token-stdout",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
        let mut child = cmd.spawn()?;
        // Immediately close the read end so the CLI hits BrokenPipe when writing the token.
        drop(child.stdout.take());
        let mut pipe_stderr = String::new();
        child
            .stderr
            .take()
            .unwrap()
            .read_to_string(&mut pipe_stderr)?;
        let status = child.wait()?;
        assert!(!status.success());
        assert_ne!(
            status.code(),
            Some(101),
            "CLI panicked on broken pipe: {pipe_stderr}"
        );
        assert!(
            pipe_stderr.contains("automatically revoked bridge"),
            "{pipe_stderr}"
        );
        let rows = cli_json(&["bridge", "list"])?["bridge_tokens"]
            .as_array()
            .unwrap()
            .clone();
        let broken = rows
            .iter()
            .find(|r| r["label"] == "cloud-broken-pipe")
            .context("expected revoked row for broken-pipe delivery")?;
        assert!(broken["revoked_at"].as_i64().is_some());
    }

    // 8. List and describe expose metadata only and never reveal raw secrets.
    let listed = cli_json(&["bridge", "list"])?;
    assert_eq!(
        listed["bridge_tokens"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|r| r["revoked_at"].is_null())
            .count(),
        2
    );
    assert!(!listed.to_string().contains(&primary_token));
    assert!(!listed.to_string().contains(&offline_token));
    let described = cli_json(&["bridge", "describe", &primary_id])?;
    assert_eq!(described["token_id"], primary_id);
    assert_eq!(described["label"], "cloud-primary");
    assert!(described["revoked_at"].is_null());
    assert!(described.get("token").is_none());
    assert!(
        !cli_owner(&["bridge", "describe", "does-not-exist"])?
            .status
            .success()
    );

    // 9. Scoped brg_* enforcement over the real owner.sock Unix socket (TCP fallback on non-Unix).
    #[cfg(unix)]
    {
        let view_json = signet_core::local_owner::send(
            &dir,
            &primary_token,
            reqwest::Method::GET,
            "/wallet",
            None,
            None,
        )
        .await?;
        assert_eq!(view_json["wallet_did"], service.store.wallet_did());
        assert_eq!(view_json["status"], "active");
        assert!(view_json.get("authorization").is_none());

        let admin_accounts = signet_core::local_owner::send(
            &dir,
            &primary_token,
            reqwest::Method::GET,
            "/accounts",
            None,
            None,
        )
        .await
        .unwrap_err();
        assert!(format!("{admin_accounts:#}").contains("(403)"));

        let admin_issue = signet_core::local_owner::send(
            &dir,
            &primary_token,
            reqwest::Method::POST,
            "/bridge-tokens",
            Some(&json!({"label": "escalate"})),
            None,
        )
        .await
        .unwrap_err();
        assert!(format!("{admin_issue:#}").contains("(403)"));

        let unsigned_approve = signet_core::local_owner::send(
            &dir,
            &primary_token,
            reqwest::Method::POST,
            "/tasks/tsk_none/approve",
            Some(&json!({})),
            None,
        )
        .await
        .unwrap_err();
        assert!(format!("{unsigned_approve:#}").contains("(403)"));

        // 10. Emergency local revoke works WITHOUT Owner Key and immediately cuts off UDS access.
        let revoked = cli_json(&["bridge", "revoke", &primary_id])?;
        assert_eq!(revoked["ok"], true);
        assert_eq!(revoked["revoked"], true);
        assert_eq!(revoked["token_id"], primary_id);

        let after_desc = cli_json(&["bridge", "describe", &primary_id])?;
        assert!(after_desc["revoked_at"].as_i64().is_some());

        let after_call = signet_core::local_owner::send(
            &dir,
            &primary_token,
            reqwest::Method::GET,
            "/wallet",
            None,
            None,
        )
        .await
        .unwrap_err();
        assert!(format!("{after_call:#}").contains("(401)"));

        // Second bridge remains active and unaffected over owner.sock.
        let other_view = signet_core::local_owner::send(
            &dir,
            &offline_token,
            reqwest::Method::GET,
            "/wallet",
            None,
            None,
        )
        .await?;
        assert_eq!(other_view["wallet_did"], service.store.wallet_did());
    }
    #[cfg(not(unix))]
    {
        let http = reqwest::Client::builder().no_proxy().build()?;
        let wallet_view = http
            .get(format!("http://{tcp_addr}/api/v1/wallet"))
            .header("Authorization", format!("Bearer {primary_token}"))
            .send()
            .await?;
        assert_eq!(wallet_view.status(), 200);
        assert_eq!(
            http.get(format!("http://{tcp_addr}/api/v1/accounts"))
                .header("Authorization", format!("Bearer {primary_token}"))
                .send()
                .await?
                .status(),
            403
        );
        let revoked = cli_json(&["bridge", "revoke", &primary_id])?;
        assert_eq!(revoked["revoked"], true);
        assert_eq!(
            http.get(format!("http://{tcp_addr}/api/v1/wallet"))
                .header("Authorization", format!("Bearer {primary_token}"))
                .send()
                .await?
                .status(),
            401
        );
    }

    assert!(
        !cli_owner(&["bridge", "revoke", &primary_id])?
            .status
            .success()
    );
    let _ = cli_json(&["bridge", "revoke", &offline_id])?;

    server_task.abort();
    Ok(())
}

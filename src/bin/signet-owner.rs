//! Owner CLI: drive a running Signet wallet's Owner Control API from a
//! terminal — packs, accounts, pairing, listings, grants, tasks, and
//! signed agent-side invocations. Talks to loopback only; the bearer
//! token is read from the wallet directory's `owner.token`.

use age::secrecy::SecretString;
use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use serde_json::{Value, json};
use signet_core::{
    identity::{
        self, ConnectPayload, REQUEST_INTEGRITY_PURPOSE, REQUEST_PROOF_TYP, RequestProofClaims,
    },
    vault::Vault,
};
use std::{
    io,
    io::Read,
    path::{Path, PathBuf},
    time::Duration,
};

#[derive(Parser)]
#[command(about = "Owner CLI for a running Signet wallet")]
struct Cli {
    /// Wallet directory containing owner.token
    #[arg(long, global = true, default_value = ".")]
    dir: PathBuf,
    /// Owner Control API base (loopback)
    #[arg(long, global = true, default_value = "http://127.0.0.1:8091/api/v1")]
    owner_url: String,
    /// Public A2A endpoint for agent-side invocations
    #[arg(long, global = true, default_value = "http://127.0.0.1:8090/a2a")]
    a2a_url: String,
    /// Passphrase file for identity-bound commands (pair-start, invoke)
    #[arg(long, global = true)]
    passphrase_file: Option<PathBuf>,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Wallet identity and settings snapshot
    Wallet,
    /// Inspect an installed operation from its pinned manifest digest
    Inspect {
        op: String,
        /// Print the plain-language authority summary instead of JSON
        #[arg(long)]
        plain: bool,
    },
    /// Installed packs
    Packs {
        #[command(subcommand)]
        action: PackAction,
    },
    /// Connected provider accounts
    Accounts {
        #[command(subcommand)]
        action: AccountAction,
    },
    /// Paired agent DIDs
    Agents {
        #[command(subcommand)]
        action: Option<AgentAction>,
    },
    /// Produce a signed connect request as a caller (identity in --dir)
    PairStart {
        #[arg(long)]
        wallet_did: String,
        #[arg(long, default_value = "https://pairing.example")]
        app_origin: String,
        #[arg(long, default_value = "quickstart")]
        account_label: String,
        #[arg(long)]
        out: PathBuf,
    },
    /// Confirm a caller's signed connect request and list its operations
    Pair {
        /// Caller's connect-start output (signed request JSON)
        #[arg(long)]
        request: PathBuf,
        /// Write the confirmation JSON here for the caller's connect-check
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Per-agent discovery listings
    Listings {
        #[command(subcommand)]
        action: ListingAction,
    },
    /// Standing grants
    Grants {
        #[command(subcommand)]
        action: GrantAction,
    },
    /// Pending and completed tasks
    Tasks {
        #[command(subcommand)]
        action: TaskAction,
    },
    /// Guided walkthrough: wallet -> pack -> custody -> pairing -> grant ->
    /// invocation -> out-of-bounds rejection -> step-up -> revocation
    Journey {
        /// Working directory for the throwaway wallets and state
        #[arg(long, default_value = "signet-journey")]
        work: PathBuf,
        /// Pack directory to install (default packs/slack)
        #[arg(long, default_value = "packs/slack")]
        pack_dir: PathBuf,
        /// Slack channel ID to pin the grant to
        #[arg(long)]
        channel: Option<String>,
        /// Slack bot token (prompted when absent)
        #[arg(long)]
        token: Option<String>,
    },
    /// Send one signed agent invocation (needs the caller identity directory)
    Invoke {
        /// The target wallet DID (from the wallet owner)
        #[arg(long)]
        wallet_did: String,
        /// Caller identity directory (wallet.age of the paired agent)
        #[arg(long)]
        agent_dir: PathBuf,
        #[arg(long)]
        grant_id: String,
        #[arg(long)]
        op: String,
        /// Invocation arguments as JSON, or @file.json
        #[arg(long)]
        args: String,
        /// Stable request ID; reuse one to recover a result after a lost response
        #[arg(long)]
        request_id: Option<String>,
    },
}

#[derive(Subcommand)]
enum PackAction {
    Ls,
    /// Install a pack directory (or prebuilt bundle JSON file) into the running wallet
    Add {
        /// Pack directory containing pack.json, or a prebuilt bundle file
        source: PathBuf,
        #[arg(long)]
        expected_publisher: Option<String>,
        #[arg(long)]
        allow_unsigned: bool,
    },
}

#[derive(Subcommand)]
enum AccountAction {
    Ls,
    /// Seal a credential under a handle. Use --provider + --origin with --token,
    /// --token-file, or an interactive prompt; or pass a full credential JSON via --file.
    Add {
        handle: String,
        #[arg(long)]
        provider: Option<String>,
        #[arg(long)]
        origin: Option<String>,
        #[arg(long)]
        token: Option<String>,
        /// Read bearer token from an owner-only file (avoids shell history)
        #[arg(long)]
        token_file: Option<PathBuf>,
        #[arg(long)]
        file: Option<PathBuf>,
    },
    Rm {
        handle: String,
    },
}

#[derive(Subcommand)]
enum AgentAction {
    /// Disconnect a paired agent and revoke its grants
    Disconnect { did: String },
}

#[derive(Subcommand)]
enum ListingAction {
    Get {
        did: String,
    },
    Set {
        did: String,
        operations: Vec<String>,
    },
}

#[derive(Subcommand)]
enum GrantAction {
    Ls,
    /// Create a standing grant from flags or a JSON file (--from <FILE|->)
    Create {
        /// Grant JSON file ("-" reads stdin); omit to construct from flags
        #[arg(long)]
        from: Option<String>,
        #[arg(long)]
        agent: Option<String>,
        #[arg(long)]
        account: Option<String>,
        #[arg(long)]
        op: Option<String>,
        /// Target bounds as a JSON object (e.g. '{"channel":"C0123"}')
        #[arg(long)]
        target: Option<String>,
        /// Maximum calls allowed on this grant
        #[arg(long, default_value_t = 5)]
        calls: i64,
        /// Grant lifetime (e.g. 10m, 1h, 24h, 7d, or seconds)
        #[arg(long, default_value = "1h")]
        ttl: String,
        /// Optional cumulative budget ceiling in manifest units
        #[arg(long)]
        budget: Option<i64>,
        /// Require fresh owner approval before executing each invocation
        #[arg(long)]
        step_up: bool,
    },
    Revoke {
        grant_id: String,
    },
}

#[derive(Subcommand)]
enum TaskAction {
    Ls {
        #[arg(long)]
        state: Option<String>,
        #[arg(long)]
        iss: Option<String>,
    },
    Approve {
        task_id: String,
        /// Optional approval overrides JSON (narrowed limits)
        #[arg(long)]
        approval: Option<PathBuf>,
    },
    Deny {
        task_id: String,
    },
}

/// Caller side of pairing: sign a connect request with the identity in
/// `--dir`. No owner API access, no owner token.
async fn pair_start(args: pair_start::Args) -> Result<()> {
    let passphrase = match args.passphrase_file.as_deref() {
        Some(path) => SecretString::from(std::fs::read_to_string(path)?.trim().to_owned()),
        None => SecretString::from(rpassword::prompt_password("Identity passphrase: ")?),
    };
    let vault = Vault::open(&args.dir.join("wallet.age"), &passphrase)?;
    let agent = vault
        .identity
        .context("identity directory has no identity")?;
    let callback_url = format!("{}/connect/callback", args.app_origin);
    let payload = ConnectPayload {
        wallet_did: args.wallet_did,
        app_origin: args.app_origin.clone(),
        account_label: args.account_label.clone(),
        account_id_hash: identity::sha256_hex(args.account_label.as_bytes()),
        challenge: identity::nonce(),
        callback_url,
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
    let request = json!({"proof_jws": proof, "payload_json": payload_json});
    std::fs::write(&args.out, serde_json::to_vec_pretty(&request)?)?;
    println!("signed connect request written to {}", args.out.display());
    Ok(())
}

mod pair_start {
    use super::*;
    pub struct Args {
        pub dir: PathBuf,
        pub wallet_did: String,
        pub app_origin: String,
        pub account_label: String,
        pub out: PathBuf,
        pub passphrase_file: Option<PathBuf>,
    }
}

fn read_owner_token(dir: &Path) -> Result<String> {
    let path = dir.join("owner.token");
    let token = std::fs::read_to_string(&path)
        .with_context(|| {
            format!(
                "reading {} (start the wallet with `serve` first)",
                path.display()
            )
        })?
        .trim()
        .to_owned();
    ensure_nonempty(&token, &path.display().to_string())?;
    Ok(token)
}

fn ensure_nonempty(value: &str, what: &str) -> Result<()> {
    anyhow::ensure!(!value.trim().is_empty(), "{what} is empty");
    Ok(())
}

fn read_json_arg(value: &str) -> Result<Value> {
    if let Some(path) = value.strip_prefix('@') {
        return Ok(serde_json::from_slice(&std::fs::read(path)?)?);
    }
    Ok(serde_json::from_str(value)?)
}

fn print_json(value: &Value) {
    println!(
        "{}",
        serde_json::to_string_pretty(value).expect("serializable")
    );
}

struct OwnerCli {
    http: reqwest::Client,
    base: String,
    token: String,
}

impl OwnerCli {
    fn new(dir: &Path, base: &str) -> Result<Self> {
        Ok(Self {
            http: reqwest::Client::builder().no_proxy().build()?,
            base: base.trim_end_matches('/').to_owned(),
            token: read_owner_token(dir)?,
        })
    }

    fn request(&self, method: reqwest::Method, path: &str) -> reqwest::RequestBuilder {
        self.http
            .request(method, format!("{}{}", self.base, path))
            .timeout(Duration::from_secs(30))
            .header("Authorization", format!("Bearer {}", self.token))
    }

    async fn get_json(&self, path: &str) -> Result<Value> {
        Ok(self
            .request(reqwest::Method::GET, path)
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?)
    }

    async fn send_json(&self, method: reqwest::Method, path: &str, body: &Value) -> Result<Value> {
        let response = self
            .request(method, path)
            .json(body)
            .send()
            .await?
            .error_for_status()?;
        if response.content_length() == Some(0) {
            return Ok(json!({"ok": true}));
        }
        let text = response.text().await?;
        if text.trim().is_empty() {
            return Ok(json!({"ok": true}));
        }
        Ok(serde_json::from_str(&text)?)
    }

    async fn packs_add(
        &self,
        source: &Path,
        publisher: Option<&str>,
        allow_unsigned: bool,
    ) -> Result<Value> {
        let bundle = if source.is_dir() {
            let index: Value = serde_json::from_slice(&std::fs::read(source.join("pack.json"))?)?;
            let mut manifests = serde_json::Map::new();
            for entry in index["operations"].as_array().context("pack operations")? {
                let file = entry["file"].as_str().context("missing file")?;
                let raw: Value = serde_json::from_slice(&std::fs::read(source.join(file))?)?;
                manifests.insert(file.to_owned(), raw);
            }
            let mut bundle =
                json!({"bundle": {"index": index, "manifests": Value::Object(manifests)}});
            if allow_unsigned {
                bundle["allow_unsigned"] = json!(true);
            }
            if let Some(publisher) = publisher {
                bundle["expected_publisher"] = json!(publisher);
            }
            bundle
        } else {
            serde_json::from_slice(&std::fs::read(source)?)?
        };
        self.send_json(reqwest::Method::POST, "/packs", &bundle)
            .await
    }
}

fn parse_ttl_secs(raw: &str) -> Result<i64> {
    let raw = raw.trim();
    anyhow::ensure!(!raw.is_empty(), "empty --ttl");
    let (digits, mult) = if let Some(v) = raw.strip_suffix('s') {
        (v, 1i64)
    } else if let Some(v) = raw.strip_suffix('m') {
        (v, 60)
    } else if let Some(v) = raw.strip_suffix('h') {
        (v, 3600)
    } else if let Some(v) = raw.strip_suffix('d') {
        (v, 86_400)
    } else {
        (raw, 1)
    };
    let n: i64 = digits.parse().with_context(|| {
        format!("invalid --ttl '{raw}' (use e.g. 10m, 1h, 24h, 7d, or seconds)")
    })?;
    anyhow::ensure!(n > 0, "--ttl must be positive");
    n.checked_mul(mult).context("--ttl overflow")
}

fn percent_encode(value: &str) -> String {
    use percent_encoding::NON_ALPHANUMERIC;
    percent_encoding::utf8_percent_encode(value, NON_ALPHANUMERIC).to_string()
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    // Commands that do not talk to an existing running wallet dispatch before
    // reading owner.token.
    match &cli.command {
        Command::PairStart {
            wallet_did,
            app_origin,
            account_label,
            out,
        } => {
            return pair_start(pair_start::Args {
                dir: cli.dir.clone(),
                wallet_did: wallet_did.clone(),
                app_origin: app_origin.clone(),
                account_label: account_label.clone(),
                out: out.clone(),
                passphrase_file: cli.passphrase_file.clone(),
            })
            .await;
        }
        Command::Journey {
            work,
            pack_dir,
            channel,
            token,
        } => {
            return journey::run(journey::Config {
                work: work.clone(),
                pack_dir: pack_dir.clone(),
                channel: channel.clone(),
                token: token.clone(),
            })
            .await;
        }
        _ => {}
    }
    let owner = OwnerCli::new(&cli.dir, &cli.owner_url)?;
    match cli.command {
        Command::Journey { .. } | Command::PairStart { .. } => {
            unreachable!("dispatched before owner setup")
        }
        Command::Wallet => print_json(&owner.get_json("/wallet").await?),
        Command::Inspect { op, plain } => {
            let summary = owner
                .get_json(&format!("/operations/{op}/inspection"))
                .await?;
            if plain {
                println!(
                    "{}",
                    summary["summary"]
                        .as_str()
                        .context("inspection response missing plain summary")?
                );
            } else {
                print_json(&summary);
            }
        }
        Command::Packs { action } => match action {
            PackAction::Ls => print_json(&owner.get_json("/packs").await?),
            PackAction::Add {
                source,
                expected_publisher,
                allow_unsigned,
            } => {
                let receipt = owner
                    .packs_add(&source, expected_publisher.as_deref(), allow_unsigned)
                    .await?;
                print_json(&receipt);
            }
        },
        Command::Accounts { action } => match action {
            AccountAction::Ls => print_json(&owner.get_json("/accounts").await?),
            AccountAction::Add {
                handle,
                provider,
                origin,
                token,
                token_file,
                file,
            } => {
                let credential = if let Some(file) = file {
                    serde_json::from_slice(&std::fs::read(file)?)?
                } else {
                    let provider = provider.context("--provider required (or pass --file)")?;
                    let origin = origin.context("--origin required (or pass --file)")?;
                    let secret = match (token, token_file) {
                        (Some(t), _) => t,
                        (None, Some(path)) => std::fs::read_to_string(&path)
                            .with_context(|| format!("reading {}", path.display()))?
                            .trim()
                            .to_owned(),
                        (None, None) => {
                            rpassword::prompt_password(format!("Bearer token for {handle}: "))?
                                .trim()
                                .to_owned()
                        }
                    };
                    ensure_nonempty(&secret, "bearer token")?;
                    json!({
                        "type": "http_auth",
                        "provider": provider,
                        "origin": origin,
                        "auth": {"scheme": "bearer", "token": secret}
                    })
                };
                print_json(
                    &owner
                        .send_json(
                            reqwest::Method::POST,
                            "/accounts",
                            &json!({"handle": handle, "credential": credential}),
                        )
                        .await?,
                );
            }
            AccountAction::Rm { handle } => {
                print_json(
                    &owner
                        .send_json(
                            reqwest::Method::DELETE,
                            &format!("/accounts/{handle}"),
                            &json!({}),
                        )
                        .await?,
                );
            }
        },
        Command::Agents { action } => match action {
            None => print_json(&owner.get_json("/agents").await?),
            Some(AgentAction::Disconnect { did }) => {
                print_json(
                    &owner
                        .send_json(
                            reqwest::Method::POST,
                            &format!("/agents/{did}/disconnect"),
                            &json!({}),
                        )
                        .await?,
                );
            }
        },
        Command::Pair { request, out } => {
            let request: Value = serde_json::from_slice(&std::fs::read(&request)?)?;
            let inspection = owner
                .send_json(reqwest::Method::POST, "/connect/inspect", &request)
                .await?;
            print_json(&inspection);
            let confirmation = owner
                .send_json(reqwest::Method::POST, "/connect/confirm", &request)
                .await?;
            match out {
                Some(path) => std::fs::write(path, serde_json::to_vec_pretty(&confirmation)?)?,
                None => print_json(&confirmation),
            }
        }
        Command::Listings { action } => match action {
            ListingAction::Get { did } => print_json(
                &owner
                    .get_json(&format!("/agents/{did}/operation-listings"))
                    .await?,
            ),
            ListingAction::Set { did, operations } => {
                print_json(
                    &owner
                        .send_json(
                            reqwest::Method::PUT,
                            &format!("/agents/{did}/operation-listings"),
                            &json!({"operations": operations}),
                        )
                        .await?,
                );
            }
        },
        Command::Grants { action } => match action {
            GrantAction::Ls => print_json(&owner.get_json("/grants").await?),
            GrantAction::Create {
                from,
                agent,
                account,
                op,
                target,
                calls,
                ttl,
                budget,
                step_up,
            } => {
                let grant: Value = if let Some(from) = from {
                    if from == "-" {
                        let mut buffer = String::new();
                        io::stdin().read_to_string(&mut buffer)?;
                        serde_json::from_str(&buffer)?
                    } else {
                        serde_json::from_slice(&std::fs::read(&from)?)?
                    }
                } else {
                    let agent_did = agent.context("--agent required (or pass --from)")?;
                    let handle = account.context("--account required (or pass --from)")?;
                    let op = op.context("--op required (or pass --from)")?;
                    let target =
                        read_json_arg(&target.context("--target JSON required (or pass --from)")?)?;
                    let expires_at = identity::now() + parse_ttl_secs(&ttl)?;
                    let mut doc = json!({
                        "agent_did": agent_did,
                        "credential_handle": handle,
                        "op": op,
                        "target": target,
                        "limit_calls": calls,
                        "expires_at": expires_at,
                        "step_up": step_up,
                    });
                    if let Some(budget_max) = budget {
                        doc["budget_max"] = json!(budget_max);
                    }
                    doc
                };
                print_json(
                    &owner
                        .send_json(reqwest::Method::POST, "/grants", &grant)
                        .await?,
                );
            }
            GrantAction::Revoke { grant_id } => {
                print_json(
                    &owner
                        .send_json(
                            reqwest::Method::POST,
                            &format!("/grants/{grant_id}/revoke"),
                            &json!({}),
                        )
                        .await?,
                );
            }
        },
        Command::Tasks { action } => match action {
            TaskAction::Ls { state, iss } => {
                let mut query = String::new();
                if let Some(state) = &state {
                    query.push_str(&format!("?state={state}"));
                }
                if let Some(iss) = &iss {
                    let separator = if query.is_empty() { "?" } else { "&" };
                    query.push_str(&format!("{separator}iss={iss}"));
                }
                print_json(&owner.get_json(&format!("/tasks{query}")).await?);
            }
            TaskAction::Approve { task_id, approval } => {
                let approval = match approval {
                    Some(path) => serde_json::from_slice(&std::fs::read(path)?)?,
                    None => json!({}),
                };
                print_json(
                    &owner
                        .send_json(
                            reqwest::Method::POST,
                            &format!("/tasks/{task_id}/approve"),
                            &approval,
                        )
                        .await?,
                );
            }
            TaskAction::Deny { task_id } => {
                print_json(
                    &owner
                        .send_json(
                            reqwest::Method::POST,
                            &format!("/tasks/{task_id}/deny"),
                            &json!({}),
                        )
                        .await?,
                );
            }
        },
        Command::Invoke {
            wallet_did,
            agent_dir,
            grant_id,
            op,
            args,
            request_id,
        } => {
            invocation::invoke(invocation::Args {
                a2a_url: cli.a2a_url.clone(),
                owner_url: cli.owner_url.clone(),
                owner_token: owner.token.clone(),
                wallet_did,
                agent_dir,
                grant_id,
                op,
                args,
                request_id,
                passphrase_file: cli.passphrase_file,
            })
            .await?;
        }
    }
    Ok(())
}

mod invocation {
    use super::*;

    pub struct Args {
        pub a2a_url: String,
        pub owner_url: String,
        pub owner_token: String,
        pub wallet_did: String,
        pub agent_dir: PathBuf,
        pub grant_id: String,
        pub op: String,
        pub args: String,
        pub request_id: Option<String>,
        pub passphrase_file: Option<PathBuf>,
    }

    fn passphrase(file: Option<&Path>) -> Result<SecretString> {
        if let Some(path) = file {
            let value = std::fs::read_to_string(path)?.trim().to_owned();
            return Ok(SecretString::from(value));
        }
        Ok(SecretString::from(rpassword::prompt_password(
            "Caller identity passphrase: ",
        )?))
    }

    pub async fn invoke(args: Args) -> Result<()> {
        let request_id = args.request_id.clone().unwrap_or_else(identity::nonce);
        let arguments = read_json_arg(&args.args)?;
        let passphrase = passphrase(args.passphrase_file.as_deref())?;
        let vault = Vault::open(&args.agent_dir.join("wallet.age"), &passphrase)?;
        let agent = vault
            .identity
            .context("identity directory has no identity")?;

        let rpc = json!({
            "jsonrpc": "2.0",
            "id": request_id,
            "method": "SendMessage",
            "params": {"message": {"role": "ROLE_USER", "messageId": request_id, "parts": [{
                "data": {"wallet_did": args.wallet_did, "request_id": request_id,
                         "grant_id": args.grant_id, "op": args.op,
                         "action": "invoke", "args": arguments}
            }]}}
        });
        let raw = serde_json::to_vec(&rpc)?;
        let t = identity::now();
        let claims = RequestProofClaims {
            iss: agent.did.clone(),
            aud: args.wallet_did.clone(),
            purpose: REQUEST_INTEGRITY_PURPOSE.to_owned(),
            content_sha256: identity::sha256_hex(&raw),
            jti: identity::nonce(),
            iat: t,
            exp: t + 60,
        };
        let proof = agent
            .sign(REQUEST_PROOF_TYP, &serde_json::to_value(claims)?)
            .await?;
        let http = reqwest::Client::builder().no_proxy().build()?;
        let response: Value = http
            .post(&args.a2a_url)
            .header("Content-Type", "application/a2a+json")
            .header("Authorization", format!("SignetProof {proof}"))
            .body(raw)
            .timeout(Duration::from_secs(60))
            .send()
            .await?
            .json()
            .await?;

        let state = response["result"]["task"]["status"]["state"]
            .as_str()
            .unwrap_or("RPC_ERROR")
            .to_owned();
        let owner_base = args.owner_url.trim_end_matches('/').to_owned();
        match state.as_str() {
            "TASK_STATE_AUTH_REQUIRED" => {
                let task_id = response["result"]["task"]["id"]
                    .as_str()
                    .context("task id")?;
                print_json(&json!({
                    "state": state,
                    "task_id": task_id,
                    "hint": format!(
                        "approve with: signet-owner --dir <wallet> tasks approve {task_id}\nthen re-run this exact command (same --request-id) to recover the result"
                    )
                }));
            }
            "TASK_STATE_COMPLETED" => {
                let tasks: Value = http
                    .get(format!(
                        "{owner_base}/tasks?iss={}",
                        crate::percent_encode(&agent.did)
                    ))
                    .header("Authorization", format!("Bearer {}", args.owner_token))
                    .timeout(Duration::from_secs(30))
                    .send()
                    .await?
                    .json()
                    .await?;
                let record = tasks["tasks"]
                    .as_array()
                    .and_then(|list| list.iter().find(|t| t["request_id"] == json!(request_id)))
                    .cloned()
                    .context("completed task not found in owner store")?;
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "state": record["state"],
                        "artifact": record["artifact"],
                        "task_id": record["id"],
                        "grant_id": record["grant_id"],
                    }))?
                );
            }
            other => {
                let error = response["error"]["message"].as_str().unwrap_or("");
                let tasks: Value = http
                    .get(format!(
                        "{owner_base}/tasks?iss={}",
                        crate::percent_encode(&agent.did)
                    ))
                    .header("Authorization", format!("Bearer {}", args.owner_token))
                    .timeout(Duration::from_secs(30))
                    .send()
                    .await?
                    .json()
                    .await?;
                let detail = tasks["tasks"]
                    .as_array()
                    .and_then(|list| list.iter().find(|t| t["request_id"] == json!(request_id)))
                    .and_then(|t| t["error"].as_str())
                    .map(str::to_owned)
                    .unwrap_or_else(|| error.to_owned());
                bail!("task state {other}: {detail}");
            }
        }
        Ok(())
    }
}

/// The guided owner journey: one command, ten stages, a throwaway wallet.
/// Everything the quick-start guide documents, walked interactively.
mod journey {
    use super::*;
    use anyhow::Context;
    use signet_core::{
        a2a,
        identity::{
            ConnectPayload, LocalIdentity, REQUEST_INTEGRITY_PURPOSE, RequestProofClaims,
            SignedConnectRequest,
        },
        policy::{STATE_AUTH_REQUIRED, STATE_COMPLETED, TaskFilter},
        runtime::{self, RuntimeConfig, WalletService},
        transfer,
    };
    use std::{net::SocketAddr, sync::Arc};

    pub struct Config {
        pub work: PathBuf,
        pub pack_dir: PathBuf,
        pub channel: Option<String>,
        pub token: Option<String>,
    }

    #[derive(serde::Serialize, serde::Deserialize, Default)]
    struct State {
        completed: Vec<String>,
        wallet_did: Option<String>,
        agent_did: Option<String>,
        post_grant: Option<String>,
        step_grant: Option<String>,
        ts: Option<String>,
        marker: Option<String>,
    }

    fn ok(stage: &str, note: &str) {
        println!("  \u{2713} {stage} — {note}");
    }

    fn load_state(work: &Path) -> Result<State> {
        let path = work.join("journey-state.json");
        if path.exists() {
            Ok(serde_json::from_slice(&std::fs::read(path)?)?)
        } else {
            Ok(State::default())
        }
    }

    fn save_state(work: &Path, state: &State) -> Result<()> {
        std::fs::write(
            work.join("journey-state.json"),
            serde_json::to_vec_pretty(state)?,
        )?;
        Ok(())
    }

    pub async fn run(config: Config) -> Result<()> {
        std::fs::create_dir_all(&config.work)?;
        let mut state = load_state(&config.work)?;
        fn is_done(state: &State, name: &str) -> bool {
            state.completed.iter().any(|s| s == name)
        }
        let done = |state: &State, name: &str| is_done(state, name);

        let token = match &config.token {
            Some(t) => t.clone(),
            None => rpassword::prompt_password("Slack bot token (xoxb-…): ")?,
        };
        let channel = match &config.channel {
            Some(c) => c.clone(),
            None => rpassword::prompt_password("Channel ID to pin (e.g. C0BP9S7FAJ0): ")?,
        };
        let pack_dir = if config.pack_dir.is_absolute() {
            config.pack_dir.clone()
        } else {
            std::env::current_dir()?.join(&config.pack_dir)
        };
        anyhow::ensure!(
            pack_dir.join("pack.json").exists(),
            "pack directory {} not found — run from the repository root",
            pack_dir.display()
        );

        // Identities: throwaway wallet + agent, passphrases generated and
        // stored beside them (0600) — these live only for this run.
        if !done(&state, "identities") {
            let passphrase = identity::nonce();
            let wallet_dir = config.work.join("wallet");
            let agent_dir = config.work.join("agent");
            std::fs::create_dir_all(&wallet_dir)?;
            std::fs::create_dir_all(&agent_dir)?;
            let wallet = LocalIdentity::create_with_service(
                "https://signet-journey.example",
                false,
                Some("http://127.0.0.1:8090/a2a"),
                None,
            )
            .await?;
            let wallet_pass = SecretString::from(passphrase.clone());
            Vault {
                identity: Some(wallet.clone()),
                ..Default::default()
            }
            .save(&wallet_dir.join("wallet.age"), &wallet_pass, true)?;
            transfer::private_write(
                &wallet_dir.join("did.jsonl"),
                wallet.history.as_bytes(),
                false,
            )?;
            let agent =
                LocalIdentity::create("https://signet-journey-agent.example", false).await?;
            let agent_pass = SecretString::from(passphrase.clone());
            Vault {
                identity: Some(agent.clone()),
                ..Default::default()
            }
            .save(&agent_dir.join("wallet.age"), &agent_pass, true)?;
            transfer::private_write(
                &agent_dir.join("did.jsonl"),
                agent.history.as_bytes(),
                false,
            )?;
            std::fs::write(config.work.join("passphrase"), &passphrase)?;
            state.wallet_did = Some(wallet.did);
            state.agent_did = Some(agent.did);
            state.completed.push("identities".into());
            save_state(&config.work, &state)?;
        }
        ok("identities", "throwaway wallet and agent created");

        let wallet_did = state.wallet_did.clone().context("wallet did")?;
        let agent_did = state.agent_did.clone().context("agent did")?;

        // The wallet service runs in-process: same owner + A2A routers the
        // `serve` binary exposes, without leaving this command.
        let mirror = config.work.join("mirror");
        std::fs::create_dir_all(&mirror)?;
        for did in [&wallet_did, &agent_did] {
            let name = runtime::identity_filename(did);
            let history_path = if *did == wallet_did {
                config.work.join("wallet/did.jsonl")
            } else {
                config.work.join("agent/did.jsonl")
            };
            std::fs::copy(&history_path, mirror.join(name))?;
        }
        let vault_pass = SecretString::from(
            std::fs::read_to_string(config.work.join("passphrase"))?
                .trim()
                .to_owned(),
        );
        let egress = signet_core::providers::EgressClient::hardened()?;
        let service: Arc<WalletService> = runtime::open_with_config(
            &config.work.join("wallet"),
            SecretString::from(
                std::fs::read_to_string(config.work.join("passphrase"))?
                    .trim()
                    .to_owned(),
            ),
            RuntimeConfig {
                history_dir: Some(mirror),
                egress,
                ..Default::default()
            },
        )
        .await?;
        let owner_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let owner_addr = owner_listener.local_addr()?;
        let owner_router = signet_core::owner::router(service.clone(), owner_addr);
        tokio::spawn(async move {
            let _ = axum::serve(owner_listener, owner_router).await;
        });
        let a2a_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let a2a_addr: SocketAddr = a2a_listener.local_addr()?;
        let a2a_router = a2a::router(
            service.clone(),
            vec![
                a2a_addr.to_string(),
                format!("localhost:{}", a2a_addr.port()),
            ],
        );
        tokio::spawn(async move {
            let _ = axum::serve(a2a_listener, a2a_router).await;
        });
        ok(
            "serve",
            &format!("wallet live — owner http://{owner_addr}/api/v1, a2a http://{a2a_addr}/a2a"),
        );

        // The owner token for this in-process wallet.
        let owner_token = service.owner_token.clone();
        let http = reqwest::Client::builder().no_proxy().build()?;

        if !done(&state, "pack") {
            let index: Value = serde_json::from_slice(&std::fs::read(pack_dir.join("pack.json"))?)?;
            let mut manifests = serde_json::Map::new();
            for entry in index["operations"].as_array().context("pack operations")? {
                let file = entry["file"].as_str().context("file")?;
                manifests.insert(
                    file.to_owned(),
                    serde_json::from_slice::<Value>(&std::fs::read(pack_dir.join(file))?)?,
                );
            }
            let bundle = json!({
                "allow_unsigned": true,
                "bundle": {"index": index, "manifests": Value::Object(manifests)}
            });
            let receipt: Value = http
                .post(format!("http://{owner_addr}/api/v1/packs"))
                .header("Authorization", format!("Bearer {owner_token}"))
                .json(&bundle)
                .send()
                .await?
                .error_for_status()?
                .json()
                .await?;
            state.completed.push("pack".into());
            save_state(&config.work, &state)?;
            ok(
                "pack",
                &format!(
                    "installed — receipt pack_sha256 {}",
                    receipt["pack_sha256"].as_str().unwrap_or("?")
                ),
            );
        } else {
            ok("pack", "already installed");
        }

        if !done(&state, "account") {
            let credential = json!({
                "type": "http_auth", "provider": "slack",
                "origin": "https://slack.com",
                "auth": {"scheme": "bearer", "token": token}
            });
            let _account: Value = http
                .post(format!("http://{owner_addr}/api/v1/accounts"))
                .header("Authorization", format!("Bearer {owner_token}"))
                .json(&json!({"handle": "slack", "credential": credential}))
                .send()
                .await?
                .error_for_status()?
                .json()
                .await?;
            state.completed.push("account".into());
            save_state(&config.work, &state)?;
            ok(
                "account",
                "Slack credential sealed under the 'slack' handle",
            );
        } else {
            ok("account", "already connected");
        }

        if !done(&state, "pair") {
            let agent_dir = config.work.join("agent");
            let vault = Vault::open(&agent_dir.join("wallet.age"), &vault_pass)?;
            let agent = vault.identity.context("agent identity")?;
            let app_origin = "https://signet-journey.example";
            let account_label = "journey".to_owned();
            let payload = ConnectPayload {
                wallet_did: wallet_did.clone(),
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
                aud: wallet_did.clone(),
                purpose: REQUEST_INTEGRITY_PURPOSE.to_owned(),
                content_sha256: identity::sha256_hex(payload_json.as_bytes()),
                jti: identity::nonce(),
                iat: t,
                exp: t + 60,
            };
            let proof = agent
                .sign(REQUEST_PROOF_TYP, &serde_json::to_value(claims)?)
                .await?;
            let request = SignedConnectRequest {
                proof_jws: proof,
                payload_json,
            };
            service.inspect_connect_request(&request).await?;
            service.confirm_connect(&request).await?;
            state.completed.push("pair".into());
            save_state(&config.work, &state)?;
            ok("pair", "agent paired — its DID is now trusted to ask");
        } else {
            ok("pair", "already paired");
        }

        if !done(&state, "listings") {
            let encoded = percent_encode(&agent_did);
            let _ = http
                .put(format!(
                    "http://{owner_addr}/api/v1/agents/{encoded}/operation-listings"
                ))
                .header("Authorization", format!("Bearer {owner_token}"))
                .json(&json!({"operations": [
                    "slack.chat.post.v1",
                    "slack.chat.update.v1",
                    "slack.conversations.history.v1"
                ]}))
                .send()
                .await?
                .error_for_status()?;
            state.completed.push("listings".into());
            save_state(&config.work, &state)?;
            ok("listings", "3 operations discoverable to the agent");
        } else {
            ok("listings", "already listed");
        }

        if !done(&state, "grant") {
            let grant = service
                .create_grant(&serde_json::from_value(json!({
                    "agent_did": agent_did,
                    "credential_handle": "slack",
                    "op": "slack.chat.post.v1",
                    "target": {"channel": channel},
                    "limit_calls": 5,
                    "expires_at": identity::now() + 3600
                }))?)
                .await?;
            state.post_grant = Some(grant.id.clone());
            state.completed.push("grant".into());
            save_state(&config.work, &state)?;
            ok(
                "grant",
                &format!("{} — post to {channel}, 5 calls, 1 hour", grant.id),
            );
        } else {
            ok("grant", "already created");
        }
        let post_grant = state.post_grant.clone().context("post grant")?;

        let marker = state
            .marker
            .clone()
            .unwrap_or_else(|| format!("Signet journey {}", identity::nonce()));
        state.marker = Some(marker.clone());

        if !done(&state, "invoke") {
            let invocation = invocation::Args {
                a2a_url: format!("http://{a2a_addr}/a2a"),
                owner_url: format!("http://{owner_addr}/api/v1"),
                owner_token: owner_token.clone(),
                wallet_did: wallet_did.clone(),
                agent_dir: config.work.join("agent"),
                grant_id: post_grant.clone(),
                op: "slack.chat.post.v1".into(),
                args: json!({"channel": channel, "text": marker}).to_string(),
                request_id: Some(format!("journey-post-{}", identity::nonce())),
                passphrase_file: Some(config.work.join("passphrase")),
            };
            invocation::invoke(invocation).await?;
            state.completed.push("invoke".into());
            save_state(&config.work, &state)?;
            ok(
                "invoke",
                "message posted — check #general (only channel/ts returned)",
            );
        } else {
            ok("invoke", "already posted");
        }

        if !done(&state, "oob") {
            let invocation = invocation::Args {
                a2a_url: format!("http://{a2a_addr}/a2a"),
                owner_url: format!("http://{owner_addr}/api/v1"),
                owner_token: owner_token.clone(),
                wallet_did: wallet_did.clone(),
                agent_dir: config.work.join("agent"),
                grant_id: post_grant.clone(),
                op: "slack.chat.post.v1".into(),
                args: json!({"channel": "C0000000000", "text": "must not send"}).to_string(),
                request_id: Some(format!("journey-oob-{}", identity::nonce())),
                passphrase_file: Some(config.work.join("passphrase")),
            };
            let outcome = invocation::invoke(invocation).await;
            anyhow::ensure!(
                outcome.is_err(),
                "out-of-bounds invocation unexpectedly succeeded"
            );
            state.completed.push("oob".into());
            save_state(&config.work, &state)?;
            ok(
                "oob",
                "rejected before any Slack traffic — the channel pin binds",
            );
        } else {
            ok("oob", "already demonstrated");
        }

        if !done(&state, "stepup") {
            let step_grant = service
                .create_grant(&serde_json::from_value(json!({
                    "agent_did": agent_did,
                    "credential_handle": "slack",
                    "op": "slack.chat.post.v1",
                    "target": {"channel": channel},
                    "limit_calls": 3,
                    "expires_at": identity::now() + 1800,
                    "step_up": true
                }))?)
                .await?;
            state.step_grant = Some(step_grant.id.clone());
            let request_id = format!("journey-step-{}", identity::nonce());
            let invocation = invocation::Args {
                a2a_url: format!("http://{a2a_addr}/a2a"),
                owner_url: format!("http://{owner_addr}/api/v1"),
                owner_token: owner_token.clone(),
                wallet_did: wallet_did.clone(),
                agent_dir: config.work.join("agent"),
                grant_id: step_grant.id.clone(),
                op: "slack.chat.post.v1".into(),
                args: json!({"channel": channel, "text": format!("{marker} (needs approval)")})
                    .to_string(),
                request_id: Some(request_id.clone()),
                passphrase_file: Some(config.work.join("passphrase")),
            };
            invocation::invoke(invocation).await?;
            // Find the paused task and approve it as the owner.
            let tasks = service
                .list_tasks(TaskFilter {
                    state: Some(STATE_AUTH_REQUIRED.to_owned()),
                    iss: Some(agent_did.clone()),
                })
                .await?;
            let pending = tasks.first().context("no paused task found")?;
            let approved = service
                .approve_task(&pending.id, Default::default())
                .await?;
            anyhow::ensure!(
                approved.state == STATE_COMPLETED,
                "approved task did not complete: {}",
                approved.state
            );
            state.completed.push("stepup".into());
            save_state(&config.work, &state)?;
            ok(
                "stepup",
                &format!("paused at {} → owner approved → completed", pending.id),
            );
        } else {
            ok("stepup", "already demonstrated");
        }

        if !done(&state, "revoke") {
            service.revoke_grant(&post_grant).await?;
            let still_listed = service
                .list_grants()
                .await?
                .into_iter()
                .find(|g| g.id == post_grant)
                .map(|g| g.revoked)
                .unwrap_or(false);
            anyhow::ensure!(still_listed, "grant did not record revocation");
            state.completed.push("revoke".into());
            save_state(&config.work, &state)?;
            ok(
                "revoke",
                &format!("{post_grant} revoked — the agent's next call dies"),
            );
        } else {
            ok("revoke", "already revoked");
        }

        println!("\nJourney complete. The messages stay in {channel} as the run's evidence.");
        println!(
            "Work directory (state, identities): {}",
            config.work.display()
        );
        Ok(())
    }
}

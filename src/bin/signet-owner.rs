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
    #[arg(long, default_value = ".")]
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
    /// Installed packs
    Packs {
        #[arg(long)]
        dir: Option<PathBuf>,
        /// Install a prebuilt bundle file instead of a pack directory
        #[arg(long)]
        file: Option<PathBuf>,
        #[arg(long)]
        expected_publisher: Option<String>,
        #[arg(long)]
        allow_unsigned: bool,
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
        /// Passphrase file for the caller identity (prompts when absent)
        #[arg(long)]
        passphrase_file: Option<PathBuf>,
    },
}

#[derive(Subcommand)]
enum AccountAction {
    Ls,
    /// Seal a credential under a handle. --token is shorthand for a bearer
    /// credential; otherwise --file takes a full credential JSON document.
    Add {
        handle: String,
        #[arg(long)]
        provider: Option<String>,
        #[arg(long)]
        origin: Option<String>,
        #[arg(long)]
        token: Option<String>,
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
    /// Create a standing grant from a JSON file ("-" reads stdin)
    Create {
        #[arg(long)]
        from: String,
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
        dir: Option<&Path>,
        file: Option<&Path>,
        publisher: Option<&str>,
        allow_unsigned: bool,
    ) -> Result<Value> {
        let bundle = if let Some(dir) = dir {
            let index: Value = serde_json::from_slice(&std::fs::read(dir.join("pack.json"))?)?;
            let mut manifests = serde_json::Map::new();
            for entry in index["operations"].as_array().context("pack operations")? {
                let file = entry["file"].as_str().context("missing file")?;
                let raw: Value = serde_json::from_slice(&std::fs::read(dir.join(file))?)?;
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
        } else if let Some(file) = file {
            serde_json::from_slice(&std::fs::read(file)?)?
        } else {
            bail!("provide --dir or --file");
        };
        self.send_json(reqwest::Method::POST, "/packs", &bundle)
            .await
    }
}

fn percent_encode(value: &str) -> String {
    use percent_encoding::NON_ALPHANUMERIC;
    percent_encoding::utf8_percent_encode(value, NON_ALPHANUMERIC).to_string()
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    let owner = OwnerCli::new(&cli.dir, &cli.owner_url)?;
    match cli.command {
        Command::Wallet => print_json(&owner.get_json("/wallet").await?),
        Command::Packs {
            dir,
            file,
            expected_publisher,
            allow_unsigned,
        } => {
            let receipt = owner
                .packs_add(
                    dir.as_deref(),
                    file.as_deref(),
                    expected_publisher.as_deref(),
                    allow_unsigned,
                )
                .await?;
            print_json(&receipt);
        }
        Command::Accounts { action } => match action {
            AccountAction::Ls => print_json(&owner.get_json("/accounts").await?),
            AccountAction::Add {
                handle,
                provider,
                origin,
                token,
                file,
            } => {
                let credential = match (token, file) {
                    (Some(token), _) => json!({
                        "type": "http_auth",
                        "provider": provider.context("--provider required with --token")?,
                        "origin": origin.context("--origin required with --token")?,
                        "auth": {"scheme": "bearer", "token": token}
                    }),
                    (None, Some(file)) => serde_json::from_slice(&std::fs::read(file)?)?,
                    _ => bail!("provide --token or --file"),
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
        Command::PairStart {
            wallet_did,
            app_origin,
            account_label,
            out,
        } => {
            let passphrase = match cli.passphrase_file.as_deref() {
                Some(path) => SecretString::from(std::fs::read_to_string(path)?.trim().to_owned()),
                None => SecretString::from(rpassword::prompt_password("Identity passphrase: ")?),
            };
            let vault = Vault::open(&cli.dir.join("wallet.age"), &passphrase)?;
            let agent = vault
                .identity
                .context("identity directory has no identity")?;
            let payload = ConnectPayload {
                wallet_did: wallet_did.clone(),
                app_origin: app_origin.clone(),
                account_label: account_label.clone(),
                account_id_hash: identity::sha256_hex(account_label.as_bytes()),
                challenge: identity::nonce(),
                callback_url: format!("{app_origin}/connect/callback"),
            };
            let payload_json = serde_json::to_string(&payload)?;
            let t = identity::now();
            let claims = RequestProofClaims {
                iss: agent.did.clone(),
                aud: wallet_did,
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
            std::fs::write(&out, serde_json::to_vec_pretty(&request)?)?;
            println!("signed connect request written to {}", out.display());
        }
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
            GrantAction::Create { from } => {
                let grant: Value = if from == "-" {
                    let mut buffer = String::new();
                    io::stdin().read_to_string(&mut buffer)?;
                    serde_json::from_str(&buffer)?
                } else {
                    serde_json::from_slice(&std::fs::read(&from)?)?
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
            passphrase_file,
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
                passphrase_file,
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

//! Owner-journey CLI surface: drive a running wallet's Owner Control API
//! (packs, accounts, agents, pairing, listings, grants, tasks, invocations).

use crate::identity::{
    self, ConnectPayload, REQUEST_INTEGRITY_PURPOSE, REQUEST_PROOF_TYP, RequestProofClaims,
};
use crate::vault::Vault;
use age::secrecy::SecretString;
use anyhow::{Context, Result, bail};
use clap::Subcommand;
use serde_json::{Value, json};
use std::{
    io::Read,
    path::{Path, PathBuf},
    time::Duration,
};

#[derive(Clone, Subcommand)]
pub enum Command {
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
    /// Confirm a caller's signed connect request
    Pair {
        /// Caller's connect-start output (signed request JSON)
        #[arg(long)]
        request: PathBuf,
        /// Write the confirmation JSON here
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
    },
}

#[derive(Clone, Subcommand)]
pub enum PackAction {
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

#[derive(Clone, Subcommand)]
pub enum AccountAction {
    Ls,
    /// Check pinned addresses and HTTPS without sending credentials.
    ReviewNetwork {
        handle: String,
    },
    /// Approve exactly the connection shown by review-network.
    TrustNetwork {
        handle: String,
        #[arg(long)]
        review_id: String,
    },
    /// Disable private access without deleting the account.
    RevokeNetwork {
        handle: String,
    },
    /// Seal a credential under a handle. --provider + --origin with --token,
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

#[derive(Clone, Subcommand)]
pub enum AgentAction {
    /// Disconnect a paired agent and revoke its grants
    Disconnect { did: String },
}

#[derive(Clone, Subcommand)]
pub enum ListingAction {
    Get {
        did: String,
    },
    Set {
        did: String,
        operations: Vec<String>,
    },
}

#[derive(Clone, Subcommand)]
pub enum GrantAction {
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
        #[arg(long, default_value_t = 1)]
        calls: i64,
        /// Grant lifetime (e.g. 10m, 1h, 24h, 7d, or seconds)
        #[arg(long, default_value = "1h")]
        ttl: String,
        /// Optional cumulative budget ceiling in manifest units
        #[arg(long)]
        budget: Option<i64>,
        /// Allow recurring executions without routine approval
        #[arg(long)]
        unattended: bool,
        /// Remove the cumulative call ceiling
        #[arg(long, conflicts_with = "calls")]
        no_call_limit: bool,
        /// Keep the grant active until revoked
        #[arg(long, conflicts_with = "ttl")]
        no_expiry: bool,
        /// Choose uncapped usage on a metered operation
        #[arg(long, conflicts_with = "budget")]
        no_budget_limit: bool,
        /// Acknowledge one reviewed unlimited dimension (repeat for each)
        #[arg(long, requires = "review_digest")]
        acknowledge: Vec<String>,
        /// Confirm an explicitly reviewed grant JSON file with its wallet digest
        #[arg(long, requires = "from")]
        review_digest: Option<String>,
        /// Print the resolved change and digest without issuing a grant
        #[arg(long, conflicts_with = "review_digest")]
        prepare: bool,
    },
    Revoke {
        grant_id: String,
    },
}

#[derive(Clone, Subcommand)]
pub enum TaskAction {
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

/// Dispatch one owner-journey command against a running wallet.
pub async fn run(
    dir: &Path,
    _agent_dir: &Path,
    owner_url: &str,
    a2a_url: &str,
    passphrase_file: Option<PathBuf>,
    command: Command,
) -> Result<()> {
    // Pair-start runs caller-side and never touches the owner API or owner.token.
    if let Command::PairStart {
        wallet_did,
        app_origin,
        account_label,
        out,
    } = &command
    {
        return pair_start(pair_start::Args {
            dir: dir.to_path_buf(),
            wallet_did: wallet_did.clone(),
            app_origin: app_origin.clone(),
            account_label: account_label.clone(),
            out: out.clone(),
            passphrase_file: passphrase_file.clone(),
        })
        .await;
    }
    let owner = OwnerClient::new(dir, owner_url)?;
    match command {
        Command::PairStart { .. } => unreachable!("handled above"),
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
            AccountAction::ReviewNetwork { handle } => print_json(
                &owner
                    .send_json(
                        reqwest::Method::POST,
                        &format!("/accounts/{handle}/network/preview"),
                        &json!({}),
                    )
                    .await?,
            ),
            AccountAction::TrustNetwork { handle, review_id } => print_json(
                &owner
                    .send_json(
                        reqwest::Method::POST,
                        &format!("/accounts/{handle}/network"),
                        &json!({"review_id":review_id}),
                    )
                    .await?,
            ),
            AccountAction::RevokeNetwork { handle } => print_json(
                &owner
                    .send_json(
                        reqwest::Method::DELETE,
                        &format!("/accounts/{handle}/network"),
                        &json!({}),
                    )
                    .await?,
            ),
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
                        (None, None) => rpassword::prompt_password("Bearer token: ")?
                            .trim()
                            .to_owned(),
                    };
                    anyhow::ensure!(!secret.is_empty(), "empty bearer token");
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
                unattended,
                no_call_limit,
                no_expiry,
                no_budget_limit,
                acknowledge,
                review_digest,
                prepare,
            } => {
                let from_document = from.is_some();
                let grant: Value = if let Some(from) = from {
                    if from == "-" {
                        let mut buffer = String::new();
                        std::io::stdin().read_to_string(&mut buffer)?;
                        crate::policy::read_owner_document(buffer.as_bytes())?
                    } else {
                        crate::policy::read_owner_document(&std::fs::read(from)?)?
                    }
                } else {
                    let agent_did = agent.context("--agent required (or pass --from)")?;
                    let handle = account.context("--account required (or pass --from)")?;
                    let op = op.context("--op required (or pass --from)")?;
                    let target =
                        read_json_arg(&target.context("--target JSON required (or pass --from)")?)?;
                    let expires_at = if no_expiry {
                        None
                    } else {
                        Some(
                            identity::now()
                                .checked_add(parse_ttl_secs(&ttl)?)
                                .context("invalid cutoff")?,
                        )
                    };
                    let doc = json!({
                        "agent_did": agent_did,
                        "credential_handle": handle,
                        "op": op,
                        "target": target,
                        "limit_calls": (!no_call_limit).then_some(calls), "budget_max":budget,
                        "expires_at": expires_at,
                        "step_up": !unattended,
                    });
                    doc
                };
                let change = json!({"grant":grant});
                if let Some(digest) = review_digest {
                    let response = owner
                        .send_json(
                            reqwest::Method::POST,
                            "/authorization/confirm",
                            &json!({"change":change,"review_digest":digest,"acknowledgements":if acknowledge.is_empty(){json!({})}else{json!({"0":acknowledge})}}),
                        )
                        .await?;
                    print_json(&response["issued"]);
                } else {
                    use std::io::IsTerminal;
                    let review = owner
                        .send_json(reqwest::Method::POST, "/authorization/prepare", &change)
                        .await?;
                    let required = review["required_acknowledgements"]
                        .as_object()
                        .context("missing wallet consent requirements")?;
                    if !from_document
                        && !no_budget_limit
                        && required
                            .get("0")
                            .and_then(Value::as_array)
                            .is_some_and(|v| v.iter().any(|k| k == "no_budget_limit"))
                    {
                        bail!("Supply --budget or explicitly choose --no-budget-limit");
                    }
                    if prepare {
                        print_json(&review);
                        return Ok(());
                    }
                    if !std::io::stdin().is_terminal() {
                        print_json(&review);
                        anyhow::bail!(
                            "No grant created. Review the result and submit change.grant via --from with --review-digest"
                        );
                    }
                    eprintln!(
                        "{}\nGive access? [y/N]",
                        serde_json::to_string_pretty(&review)?
                    );
                    let mut line = String::new();
                    std::io::stdin().read_line(&mut line)?;
                    if line.trim().eq_ignore_ascii_case("y") {
                        for dimension in required.values().filter_map(Value::as_array).flatten() {
                            eprintln!("Type {dimension} without quotes to acknowledge this limit");
                            line.clear();
                            std::io::stdin().read_line(&mut line)?;
                            if dimension.as_str() != Some(line.trim()) {
                                bail!("Unlimited access declined");
                            }
                        }
                        let confirmation = json!({"change":change,"review_digest":review["review_digest"],"acknowledgements":required});
                        let response = owner
                            .send_json(
                                reqwest::Method::POST,
                                "/authorization/confirm",
                                &confirmation,
                            )
                            .await?;
                        print_json(&response["issued"]);
                    }
                }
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
                    Some(path) => crate::policy::read_owner_document(&std::fs::read(path)?)?,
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
                a2a_url: a2a_url.to_owned(),
                owner_url: owner_url.to_owned(),
                owner_token: owner.token.clone(),
                wallet_did,
                agent_dir: agent_dir.to_path_buf(),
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

fn print_json(value: &Value) {
    println!(
        "{}",
        serde_json::to_string_pretty(value).expect("serializable")
    );
}

fn read_json_arg(value: &str) -> Result<Value> {
    if let Some(path) = value.strip_prefix('@') {
        return crate::policy::read_owner_document(&std::fs::read(path)?);
    }
    crate::policy::read_owner_document(value.as_bytes())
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

struct OwnerClient {
    http: reqwest::Client,
    base: String,
    token: String,
}

impl OwnerClient {
    fn new(dir: &Path, base: &str) -> Result<Self> {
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
        anyhow::ensure!(!token.is_empty(), "{} is empty", path.display());
        Ok(Self {
            http: reqwest::Client::builder().no_proxy().build()?,
            base: base.trim_end_matches('/').to_owned(),
            token,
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

/// Caller side of pairing: sign a connect request with the identity in
/// `dir`. No owner API access, no owner token.
pub mod pair_start {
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

pub async fn pair_start(args: pair_start::Args) -> Result<()> {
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
        wallet_did: args.wallet_did.clone(),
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

/// Signed agent invocation over the public A2A surface, with owner-store
/// result recovery by stable request ID.
pub mod invocation {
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
                        "{}/tasks?iss={}",
                        args.owner_url.trim_end_matches('/'),
                        percent_encode(&agent.did)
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
                let detail = response["error"]["message"].as_str().map(str::to_owned);
                let detail = match detail {
                    Some(d) if !d.is_empty() => d,
                    _ => {
                        let tasks: Value = http
                            .get(format!(
                                "{}/tasks?iss={}",
                                args.owner_url.trim_end_matches('/'),
                                percent_encode(&agent.did)
                            ))
                            .header("Authorization", format!("Bearer {}", args.owner_token))
                            .timeout(Duration::from_secs(30))
                            .send()
                            .await?
                            .json()
                            .await?;
                        tasks["tasks"]
                            .as_array()
                            .and_then(|list| {
                                list.iter()
                                    .find(|t| t["request_id"] == json!(request_id))
                                    .and_then(|t| t["error"].as_str())
                                    .map(str::to_owned)
                            })
                            .unwrap_or_else(|| response.to_string())
                    }
                };
                bail!("task state {other}: {detail}");
            }
        }
        Ok(())
    }
}

fn percent_encode(value: &str) -> String {
    use percent_encoding::NON_ALPHANUMERIC;
    percent_encoding::utf8_percent_encode(value, NON_ALPHANUMERIC).to_string()
}

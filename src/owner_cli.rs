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
    /// Validate a change against the selected live wallet without issuing it.
    Validate { file: PathBuf },
    /// Review one authorization change. Optionally save a private, wallet-bound plan.
    Plan {
        file: PathBuf,
        #[arg(long)]
        out: Option<PathBuf>,
        /// Require all expected candidate verdicts in a JSON scenario suite to match.
        #[arg(long)]
        cases: Option<PathBuf>,
    },
    /// Recheck a saved plan and request explicit owner confirmation.
    Apply { file: PathBuf },
    #[command(skip)]
    Policies { action: PolicyAction },
    /// Review wallet activity
    Activity {
        #[command(subcommand)]
        action: ActivityAction,
    },
    /// Wallet identity and settings snapshot
    #[command(skip)]
    Wallet,
    /// Inspect an installed operation from its pinned manifest digest
    #[command(skip)]
    Inspect {
        op: String,
        /// Print the plain-language authority summary instead of JSON
        #[arg(long)]
        plain: bool,
    },
    /// Installed packs
    #[command(skip)]
    Packs {
        #[command(subcommand)]
        action: PackAction,
    },
    /// Connected provider accounts
    #[command(skip)]
    Accounts {
        #[command(subcommand)]
        action: AccountAction,
    },
    /// Paired agent DIDs
    #[command(name = "agent")]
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
    #[command(skip)]
    Pair {
        /// Caller's connect-start output (signed request JSON)
        #[arg(long)]
        request: PathBuf,
        confirm_did: Option<String>,
        /// Write the confirmation JSON here
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Per-agent discovery listings
    #[command(skip)]
    Listings {
        #[command(subcommand)]
        action: ListingAction,
    },
    /// Standing grants
    #[command(name = "grant")]
    Grants {
        #[command(subcommand)]
        action: GrantAction,
    },
    /// Pending and completed tasks
    #[command(name = "approval")]
    Tasks {
        #[command(subcommand)]
        action: TaskAction,
    },
    /// Scoped bridge tokens (redacted reads and signed decision relay)
    #[command(name = "bridge")]
    Bridges {
        #[command(subcommand)]
        action: BridgeAction,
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
    Describe {
        op: String,
        #[arg(long)]
        plain: bool,
    },
    #[command(name = "list")]
    Ls,
    /// Install a pack directory (or prebuilt bundle JSON file) into the running wallet
    #[command(name = "install")]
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
    Oauth {
        file: PathBuf,
    },
    Describe {
        handle: String,
    },
    #[command(name = "list")]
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
    #[command(name = "connect")]
    Add {
        handle: String,
        #[arg(long, conflicts_with = "provider")]
        name: Option<String>,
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
    List,
    Describe {
        did: String,
    },
    Pair {
        #[arg(long)]
        request: PathBuf,
        #[arg(long)]
        out: Option<PathBuf>,
        #[arg(long)]
        confirm_did: Option<String>,
    },
    Listing {
        #[command(subcommand)]
        action: ListingAction,
    },
    /// Disconnect a paired agent and revoke its grants
    Disconnect {
        did: String,
    },
}

#[derive(Clone, Subcommand)]
pub enum ListingAction {
    #[command(name = "list")]
    Get { did: String },
    Set {
        did: String,
        operations: Vec<String>,
    },
}

#[derive(Clone, Subcommand)]
#[allow(clippy::large_enum_variant)] // Parsed once per CLI invocation.
pub enum GrantAction {
    /// Complete an untrusted bounded intent locally through the interactive guide.
    Plan {
        file: PathBuf,
    },
    /// Reduce total ceilings on one active grant revision without resetting usage.
    Narrow {
        id: String,
        #[arg(long)]
        revision: i64,
        #[arg(long)]
        calls: Option<i64>,
        #[arg(long)]
        budget: Option<i64>,
        #[arg(long)]
        ttl: Option<String>,
    },
    /// Export the grant's restrictions as a reusable wallet-bound template.
    Template {
        id: String,
        #[arg(long)]
        ttl: String,
        #[arg(long)]
        out: PathBuf,
    },
    /// Save a new, unissued authorization draft from an existing grant.
    Clone {
        id: String,
        #[arg(long)]
        ttl: String,
        #[arg(long)]
        out: PathBuf,
    },
    /// Issue a separately reviewed successor to an expired or exhausted grant.
    Renew {
        id: String,
        #[arg(long)]
        ttl: String,
    },
    /// Inspect remaining limits, applicable restrictions and potential overlap.
    Authority {
        id: String,
    },
    Revisions {
        id: String,
    },
    Describe {
        id: String,
    },
    Simulate {
        file: PathBuf,
    },
    Rebind {
        file: PathBuf,
    },
    #[command(name = "list")]
    Ls,
    /// Create a standing grant from flags or a JSON file (--cli-input-json <FILE|->)
    Create {
        /// Grant JSON file ("-" reads stdin); omit to construct from flags
        #[arg(long="cli-input-json",conflicts_with_all=["agent","account","op","target","calls","ttl","budget","unattended","no_call_limit","no_budget_limit","no_expiry"])]
        from: Option<String>,
        #[arg(long, value_parser=["json-input"])]
        generate_cli_skeleton: Option<String>,
        #[arg(long, requires = "review_digest")]
        proof: Option<PathBuf>,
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
        #[arg(long)]
        calls: Option<i64>,
        /// Grant lifetime (e.g. 10m, 1h, 24h, 7d, or seconds)
        #[arg(long)]
        ttl: Option<String>,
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
    Watch,
    Describe {
        id: String,
    },
    #[command(name = "list")]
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

#[derive(Clone, Subcommand)]
pub enum BridgeAction {
    /// Issue a scoped bridge token (requires Owner Key consent on protected wallets).
    Create {
        /// Human-readable label for this bridge installation (1–100 non-control characters).
        #[arg(long)]
        label: String,
        /// Write the one-time brg_* secret to a new private (0600) file; stdout prints metadata only.
        #[arg(long, conflicts_with_all = ["prepare", "token_stdout"])]
        out: Option<PathBuf>,
        /// Emit the full response including the one-time token on stdout when piped (refuses a terminal).
        #[arg(long, conflicts_with_all = ["prepare", "out"])]
        token_stdout: bool,
        /// Request an owner signing challenge with human-readable input context without issuing a token.
        #[arg(long, conflicts_with_all = ["proof", "out", "token_stdout"])]
        prepare: bool,
        /// Path to a pre-signed owner consent proof JSON file (or `-` for stdin).
        #[arg(long)]
        proof: Option<PathBuf>,
    },
    /// List issued bridge tokens (metadata only; raw secrets are never shown again).
    #[command(name = "list")]
    Ls,
    /// Show metadata for one bridge token by token_id.
    Describe { token_id: String },
    /// Immediately revoke a bridge token (blocks further requests and closes active SSE streams).
    Revoke { token_id: String },
}

/// Dispatch one owner-journey command against a running wallet.
pub async fn run(
    dir: &Path,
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
    let command = match command {
        Command::Agents {
            action:
                Some(AgentAction::Pair {
                    request,
                    out,
                    confirm_did,
                }),
        } => Command::Pair {
            request,
            out,
            confirm_did,
        },
        Command::Agents {
            action: Some(AgentAction::Listing { action }),
        } => Command::Listings { action },
        Command::Packs {
            action: PackAction::Describe { op, plain },
        } => Command::Inspect { op, plain },
        cmd => cmd,
    };
    if let Command::Invoke {
        wallet_did,
        agent_dir,
        grant_id,
        op,
        args,
        request_id,
    } = command
    {
        return invocation::invoke(invocation::Args {
            a2a_url: a2a_url.to_owned(),
            wallet_did,
            agent_dir,
            grant_id,
            op,
            args,
            request_id,
            passphrase_file,
        })
        .await;
    }
    if matches!(
        &command,
        Command::Grants {
            action: GrantAction::Create {
                generate_cli_skeleton: Some(_),
                ..
            }
        }
    ) {
        println!(
            "{}",
            serde_json::to_string_pretty(
                &json!({"schema_version":1,"agent_did":"<caller DID>","credential_handle":"<account>","op":"<operation>","target":{},"limit_calls":1,"expires_at":"<unix seconds>","budget_max":"<integer units>","step_up":true,"attachments":[]})
            )?
        );
        return Ok(());
    }
    let owner = OwnerClient::new(dir, owner_url)?;
    if let Some(did) = opts().expected.as_ref() {
        anyhow::ensure!(
            owner.get_json("/wallet").await?["wallet_did"] == *did,
            "profile wallet mismatch"
        );
    }
    match command {
        Command::PairStart { .. } => unreachable!("handled above"),
        Command::Validate { file } => owner.plan(&file, None, None, true).await?,
        Command::Plan { file, out, cases } => {
            owner
                .plan(&file, out.as_deref(), cases.as_deref(), false)
                .await?
        }
        Command::Apply { file } => owner.apply_plan(&file).await?,
        Command::Policies { action } => owner.policies(action).await?,
        Command::Activity { action } => {
            let mut all = owner.get_json("/events/recent").await?;
            match action {
                ActivityAction::List { request_id } => {
                    if let Some(id) = request_id {
                        all["events"]
                            .as_array_mut()
                            .context("missing recent events")?
                            .retain(|event| event["request_id"].as_str() == Some(id.as_str()));
                    }
                    print_json(&all);
                }
                ActivityAction::Describe { id } => select(&all, "events", "seq", &id)?,
            }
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
            PackAction::Describe { .. } => unreachable!(),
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
            AccountAction::Oauth { file } => {
                let doc = read_document(&file)?;
                print_json(
                    &owner
                        .send_admin_action(
                            "oauth.start",
                            reqwest::Method::POST,
                            "/oauth/start",
                            &doc,
                            &doc,
                        )
                        .await?,
                );
            }
            AccountAction::Describe { handle } => select(
                &owner.get_json("/accounts").await?,
                "accounts",
                "handle",
                &handle,
            )?,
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
                    .send_admin_action(
                        "account.network",
                        reqwest::Method::POST,
                        &format!("/accounts/{handle}/network"),
                        &json!({"review_id": review_id}),
                        &json!({"handle": handle, "review_id": review_id}),
                    )
                    .await?,
            ),
            AccountAction::RevokeNetwork { handle } => print_json(
                &owner
                    .send_admin_action(
                        "account.network",
                        reqwest::Method::DELETE,
                        &format!("/accounts/{handle}/network"),
                        &json!({}),
                        &json!({"handle": handle, "review_id": null}),
                    )
                    .await?,
            ),
            AccountAction::Add {
                handle,
                name,
                provider,
                origin,
                token,
                token_file,
                file,
            } => {
                let (handle, provider) = match name {
                    Some(name) => (name, Some(handle)),
                    None => (handle, provider),
                };
                let credential = if let Some(file) = file {
                    serde_json::from_slice(&std::fs::read(file)?)?
                } else {
                    let provider = provider.context("--provider required (or pass --file)")?;
                    let origin = match origin {
                        Some(v) => v,
                        None => {
                            let desc = owner.get_json("/authorization/describe").await?;
                            let mut origins = std::collections::BTreeSet::new();
                            for op in desc["operations"].as_array().context("operations")? {
                                if op["provider"] == provider
                                    && op["inspection"]["upstream"]["auth_scheme"] == "bearer"
                                    && let Some(v) = op["inspection"]["upstream"]["origin"].as_str()
                                {
                                    origins.insert(v);
                                }
                            }
                            anyhow::ensure!(
                                !origins.is_empty(),
                                "no installed bearer operation for this provider. Use --file for other credential types"
                            );
                            anyhow::ensure!(
                                origins.len() == 1,
                                "specify --origin for this provider"
                            );
                            let selected = origins.first().unwrap().to_string();
                            confirm(&format!(
                                "Seal {provider} credential for {}",
                                json!(selected)
                            ))?;
                            selected
                        }
                    };
                    let secret = match (token, token_file) {
                        (Some(t), _) => t,
                        (None, Some(path)) => std::fs::read_to_string(&path)
                            .with_context(|| format!("reading {}", path.display()))?
                            .trim()
                            .to_owned(),
                        (None, None) => {
                            use std::io::IsTerminal;
                            anyhow::ensure!(
                                !opts().quiet && std::io::stdin().is_terminal(),
                                "provide --token-file"
                            );
                            rpassword::prompt_password("Bearer token: ")?
                                .trim()
                                .to_owned()
                        }
                    };
                    anyhow::ensure!(!secret.is_empty(), "empty bearer token");
                    json!({
                        "type": "http_auth",
                        "provider": provider,
                        "origin": origin,
                        "auth": {"scheme": "bearer", "token": secret}
                    })
                };
                let req_body = json!({"handle": handle, "credential": credential});
                print_json(
                    &owner
                        .send_admin_action(
                            "account.connect",
                            reqwest::Method::POST,
                            "/accounts",
                            &req_body,
                            &req_body,
                        )
                        .await?,
                );
            }
            AccountAction::Rm { handle } => {
                print_json(
                    &owner
                        .send_admin_action(
                            "account.disconnect",
                            reqwest::Method::DELETE,
                            &format!("/accounts/{handle}"),
                            &json!({}),
                            &json!({"handle": handle}),
                        )
                        .await?,
                );
            }
        },
        Command::Agents { action } => match action {
            Some(AgentAction::Describe { did }) => {
                let did = owner.resolve_agent(&did).await?;
                select(&owner.get_json("/agents").await?, "agents", "did", &did)?
            }
            Some(AgentAction::Pair { .. } | AgentAction::Listing { .. }) => unreachable!(),
            None | Some(AgentAction::List) => print_json(&owner.get_json("/agents").await?),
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
        Command::Pair {
            request,
            out,
            confirm_did,
        } => {
            let request: Value = serde_json::from_slice(&std::fs::read(&request)?)?;
            let inspection = owner
                .send_json(reqwest::Method::POST, "/connect/inspect", &request)
                .await?;
            eprintln!("{}", serde_json::to_string_pretty(&inspection)?);
            if let Some(did) = confirm_did {
                anyhow::ensure!(inspection["agent_did"] == did, "caller identity mismatch");
            } else {
                confirm("Pair this caller")?;
            }
            let confirmation = owner
                .send_admin_action(
                    "connect.confirm",
                    reqwest::Method::POST,
                    "/connect/confirm",
                    &request,
                    &request,
                )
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
                use std::io::IsTerminal;
                if !opts().quiet && std::io::stdin().is_terminal() {
                    let old = owner
                        .get_json(&format!("/agents/{did}/operation-listings"))
                        .await?;
                    eprintln!(
                        "Caller {}\nCurrent listings {}\nReplacement listings {}",
                        json!(did),
                        old["operations"],
                        json!(operations)
                    );
                    confirm("Replace listings (existing grants remain active)")?;
                }
                print_json(
                    &owner
                        .send_admin_action(
                            "agent.listings",
                            reqwest::Method::PUT,
                            &format!("/agents/{did}/operation-listings"),
                            &json!({"operations": operations}),
                            &json!({"did": did, "operations": operations}),
                        )
                        .await?,
                );
            }
        },
        Command::Grants { action } => match action {
            GrantAction::Revisions { id } => print_json(
                &owner
                    .get_json(&format!("/grants/{}/revisions", percent_encode(&id)))
                    .await?,
            ),
            GrantAction::Template { id, ttl, out } => {
                owner
                    .successor(&id, &ttl, operator::Successor::Template(&out))
                    .await?
            }
            GrantAction::Clone { id, ttl, out } => {
                owner
                    .successor(&id, &ttl, operator::Successor::Draft(&out))
                    .await?
            }
            GrantAction::Plan { file } => owner.guide(Some(&file)).await?,
            GrantAction::Narrow {
                id,
                revision,
                calls,
                budget,
                ttl,
            } => {
                let mut n = json!({"grant_id":id,"grant_revision":revision});
                if let Some(c) = calls {
                    n["limit_calls"] = json!(c);
                }
                if let Some(b) = budget {
                    n["budget_max"] = json!(b);
                }
                if let Some(t) = ttl {
                    n["expires_at"] = json!(
                        crate::identity::now()
                            .checked_add(parse_ttl_secs(&t)?)
                            .context("invalid expiry")?
                    );
                }
                print_json(&owner.review(json!({"narrow":n})).await?);
            }
            GrantAction::Renew { id, ttl } => {
                owner
                    .successor(&id, &ttl, operator::Successor::Renew)
                    .await?
            }
            GrantAction::Authority { id } => owner.authority(&id).await?,
            GrantAction::Describe { id } => {
                select(&owner.get_json("/grants").await?, "grants", "id", &id)?
            }
            GrantAction::Simulate { file } => owner.simulate(&file).await?,
            GrantAction::Rebind { file } => print_json(
                &owner
                    .review(json!({"rebind":read_document(&file)?}))
                    .await?,
            ),
            GrantAction::Ls => print_json(&owner.get_json("/grants").await?),
            GrantAction::Create {
                from,
                generate_cli_skeleton: _,
                proof,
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
                if from.is_none()
                    && agent.is_none()
                    && account.is_none()
                    && op.is_none()
                    && target.is_none()
                    && !prepare
                {
                    anyhow::ensure!(
                        calls.is_none()
                            && ttl.is_none()
                            && !no_call_limit
                            && !no_expiry
                            && budget.is_none()
                            && !no_budget_limit
                            && !unattended,
                        "supply the full grant or use the guide"
                    );
                    return owner.guide(None).await;
                }
                let from_document = from.is_some();
                let mut grant: Value = if let Some(from) = from {
                    let from = from.strip_prefix("file://").unwrap_or(&from);
                    if from == "-" {
                        let mut buffer = String::new();
                        std::io::stdin().read_to_string(&mut buffer)?;
                        crate::policy::read_owner_document(buffer.as_bytes())?
                    } else {
                        crate::policy::read_owner_document(&std::fs::read(from)?)?
                    }
                } else {
                    let handle =
                        account.context("--account required (or pass --cli-input-json)")?;
                    let op = op.context("--op required (or pass --cli-input-json)")?;
                    let target = read_json_arg(
                        &target.context("--target JSON required (or pass --cli-input-json)")?,
                    )?;
                    let agent_did = owner
                        .resolve_agent(
                            &agent.context("--agent required (or pass --cli-input-json)")?,
                        )
                        .await?;
                    let expires_at = if no_expiry {
                        None
                    } else {
                        Some(
                            identity::now()
                                .checked_add(parse_ttl_secs(
                                    ttl.as_deref().context("supply --ttl or --no-expiry")?,
                                )?)
                                .context("invalid cutoff")?,
                        )
                    };
                    anyhow::ensure!(
                        no_call_limit || calls.is_some(),
                        "supply --calls or --no-call-limit"
                    );
                    let doc = json!({
                        "agent_did": agent_did,
                        "credential_handle": handle,
                        "op": op,
                        "target": target,
                        "limit_calls": calls, "budget_max":budget,
                        "expires_at": expires_at,
                        "step_up": !unattended,
                    });
                    doc
                };
                if let Some(version) = grant
                    .as_object_mut()
                    .and_then(|g| g.remove("schema_version"))
                {
                    anyhow::ensure!(version == 1, "unsupported grant input schema version");
                }
                let change = json!({"grant":grant});
                use std::io::IsTerminal;
                if !from_document && !no_budget_limit && budget.is_none() {
                    let metadata = owner.get_json("/authorization/describe").await?;
                    let operations = metadata["operations"]
                        .as_array()
                        .context("operation metadata unavailable")?;
                    let spec = operations
                        .iter()
                        .find(|item| item["operation"] == change["grant"]["op"])
                        .context("unknown operation")?;
                    anyhow::ensure!(
                        spec["meta"]["budget_field"].is_null(),
                        "supply --budget or explicitly choose --no-budget-limit"
                    );
                }
                if !prepare
                    && review_digest.is_none()
                    && !opts().quiet
                    && std::io::stdin().is_terminal()
                {
                    let result = owner.review(change).await?;
                    print_json(&result["issued"]);
                    return Ok(());
                }
                if let Some(digest) = review_digest {
                    let signed_proof = match proof.as_deref() {
                        Some(path) => Some(read_document(path)?),
                        None if opts().owner_sign_key.is_some() => {
                            let prep = owner
                                .send_json(reqwest::Method::POST, "/authorization/prepare", &change)
                                .await?;
                            if let Some(challenge) = prep.get("authorization_challenge") {
                                Some(sign_challenge_with_key(
                                    opts().owner_sign_key.as_deref().unwrap(),
                                    challenge,
                                )?)
                            } else {
                                None
                            }
                        }
                        None => None,
                    };
                    let response = owner
                        .send_json(
                            reqwest::Method::POST,
                            "/authorization/confirm",
                            &json!({"change":change,"review_digest":digest,"proof":signed_proof,"acknowledgements":if acknowledge.is_empty(){json!({})}else{json!({"0":acknowledge})}}),
                        )
                        .await?;
                    if response["recovered"] == true || response.get("receipt").is_some() {
                        print_json(&response);
                    } else {
                        print_json(&response["issued"]);
                    }
                } else {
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
                    print_json(&review);
                    bail!(
                        "No grant created. Review change.grant and supply --cli-input-json and --review-digest"
                    );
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
            TaskAction::Describe { id } => print_json(
                &owner
                    .get_json(&format!("/tasks/{}", percent_encode(&id)))
                    .await?,
            ),
            TaskAction::Watch => owner.watch().await?,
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
                let task = owner.get_json(&format!("/tasks/{task_id}")).await?;
                print_json(
                    &owner
                        .approve_task_with_consent(&task_id, &task, &approval)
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
        Command::Bridges { action } => match action {
            BridgeAction::Create {
                label,
                out,
                token_stdout,
                prepare,
                proof,
            } => {
                anyhow::ensure!(
                    (1..=100).contains(&label.trim().len()) && !label.contains(char::is_control),
                    "invalid bridge label"
                );
                let input = json!({"label": label});
                if prepare {
                    let mut prepared = owner
                        .send_json(
                            reqwest::Method::POST,
                            "/owner/challenge",
                            &json!({"action": "bridge_token.issue", "input": input}),
                        )
                        .await?;
                    if let Some(obj) = prepared.as_object_mut() {
                        obj.insert("input".into(), input);
                    }
                    print_json(&prepared);
                } else {
                    anyhow::ensure!(
                        out.is_some() || token_stdout,
                        "specify --out <FILE> to save the bridge token privately, or --token-stdout when piping"
                    );
                    if token_stdout {
                        use std::io::IsTerminal;
                        anyhow::ensure!(
                            !std::io::stdout().is_terminal(),
                            "--token-stdout refuses to print a raw bridge token to an interactive terminal; use --out <FILE>"
                        );
                    }
                    if let Some(ref dest) = out {
                        let parent = dest
                            .parent()
                            .filter(|p| !p.as_os_str().is_empty())
                            .unwrap_or(Path::new("."));
                        anyhow::ensure!(
                            parent.is_dir(),
                            "output directory does not exist: {}",
                            parent.display()
                        );
                        anyhow::ensure!(
                            !dest.try_exists()? && !dest.is_symlink(),
                            "refusing to overwrite existing token file {}",
                            dest.display()
                        );
                    }
                    let mut issued = if let Some(path) = proof {
                        let proof_doc = read_document(&path)?;
                        let proof_header = serde_json::to_string(&proof_doc)?;
                        owner
                            .send_json_with_proof(
                                reqwest::Method::POST,
                                "/bridge-tokens",
                                &input,
                                Some(&proof_header),
                            )
                            .await?
                    } else {
                        owner
                            .send_admin_action(
                                "bridge_token.issue",
                                reqwest::Method::POST,
                                "/bridge-tokens",
                                &input,
                                &input,
                            )
                            .await?
                    };
                    if issued["recovered"] == true || issued["token"].as_str().is_none() {
                        let id = issued["token_id"].as_str().unwrap_or("<unknown>");
                        eprintln!(
                            "Recovered existing bridge issuance {id}; the one-time secret is not re-emitted. \
                             Inspect with `signet bridge describe {id}`, revoke with `signet bridge revoke {id}`, \
                             then reissue with a fresh challenge."
                        );
                        bail!(
                            "bridge {id} was already issued; one-time token is unavailable on recovery"
                        );
                    }
                    if let Some(dest) = out {
                        let secret = zeroize::Zeroizing::new(
                            issued
                                .as_object_mut()
                                .and_then(|o| o.remove("token"))
                                .and_then(|v| v.as_str().map(str::to_owned))
                                .context("wallet response missing bridge token")?,
                        );
                        if let Err(write_err) =
                            crate::transfer::private_write(&dest, secret.as_bytes(), false)
                        {
                            return Err(owner
                                .revoke_undelivered_bridge(
                                    &issued,
                                    &dest.display().to_string(),
                                    write_err,
                                )
                                .await);
                        }
                        if let Some(obj) = issued.as_object_mut() {
                            obj.insert("token_file".into(), json!(dest));
                        }
                        print_json(&issued);
                    } else if let Err(write_err) = write_json_stdout(&issued) {
                        return Err(owner
                            .revoke_undelivered_bridge(&issued, "stdout", write_err.into())
                            .await);
                    }
                }
            }
            BridgeAction::Ls => print_json(&owner.get_json("/bridge-tokens").await?),
            BridgeAction::Describe { token_id } => select(
                &owner.get_json("/bridge-tokens").await?,
                "bridge_tokens",
                "token_id",
                &token_id,
            )?,
            BridgeAction::Revoke { token_id } => {
                owner
                    .send_json(
                        reqwest::Method::DELETE,
                        &format!("/bridge-tokens/{}", percent_encode(&token_id)),
                        &json!({}),
                    )
                    .await?;
                print_json(&json!({"ok": true, "token_id": token_id, "revoked": true}));
            }
        },
        Command::Invoke { .. } => unreachable!(),
    }
    Ok(())
}

mod operator;
mod workflow;
use workflow::*;
pub use workflow::{ActivityAction, PolicyAction, options};
#[derive(Debug)]
pub(crate) struct OwnerStatus(pub u16);
impl std::fmt::Display for OwnerStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "owner request failed ({})", self.0)
    }
}
impl std::error::Error for OwnerStatus {}

#[derive(Debug)]
enum InvocationError {
    Denied(String),
    Unknown(&'static str),
}

impl std::fmt::Display for InvocationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Denied(id) => write!(
                f,
                "policy_denied for request {id:?}. Ask the wallet owner to check the reason with signet activity list --request-id <ID>."
            ),
            Self::Unknown(message) => f.write_str(message),
        }
    }
}

impl std::error::Error for InvocationError {}

pub fn failure_code(error: &anyhow::Error) -> (i32, &'static str) {
    if let Some(failure) = error.downcast_ref::<InvocationError>() {
        return match failure {
            InvocationError::Denied(_) => (5, "denied"),
            InvocationError::Unknown(_) => (6, "unknown_outcome"),
        };
    }
    #[cfg(unix)]
    if error.is::<hyper::Error>() {
        return (6, "unknown_outcome");
    }
    let http = error.downcast_ref::<reqwest::Error>();
    if http
        .and_then(reqwest::Error::url)
        .and_then(url::Url::host_str)
        == Some("registry.signetlock.dev")
    {
        return (7, "registry_unavailable");
    }
    let status = error
        .downcast_ref::<OwnerStatus>()
        .map(|s| s.0)
        .or_else(|| http.and_then(|e| e.status()).map(|v| v.as_u16()));
    match status {
        Some(401 | 403) => (5, "denied"),
        Some(409 | 412) => (4, "stale_review"),
        Some(500..=599) => (6, "unknown_outcome"),
        _ if http.is_some_and(reqwest::Error::is_connect) || error.is::<OwnerUnavailable>() => {
            (3, "wallet_unavailable")
        }
        _ if error.is::<tokio::time::error::Elapsed>()
            || http.is_some_and(|e| e.is_timeout() || e.is_body() || e.is_decode()) =>
        {
            (6, "unknown_outcome")
        }
        _ => (2, "invalid_input"),
    }
}
#[derive(Debug)]
pub(crate) struct OwnerUnavailable;
impl std::fmt::Display for OwnerUnavailable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("owner endpoint unavailable")
    }
}

fn format_json(value: &Value) -> String {
    serde_json::to_string_pretty(&match value {
        Value::Object(map) if !map.contains_key("schema_version") => {
            let mut result = value.clone();
            result["schema_version"] = json!(1);
            result
        }
        _ => value.clone(),
    })
    .expect("serializable")
}

fn write_json_stdout(value: &Value) -> std::io::Result<()> {
    use std::io::Write;
    let payload = zeroize::Zeroizing::new(format_json(value));
    let mut out = std::io::stdout().lock();
    out.write_all(payload.as_bytes())?;
    out.write_all(b"\n")?;
    out.flush()
}

pub fn print_json(value: &Value) {
    if opts().table {
        return render(value);
    }
    println!("{}", format_json(value));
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
    dir: PathBuf,
    http: reqwest::Client,
    base: String,
    token: String,
}

impl OwnerClient {
    fn new(dir: &Path, base: &str) -> Result<Self> {
        if !base.is_empty() {
            let url = url::Url::parse(base)?;
            anyhow::ensure!(
                url.scheme() == "http"
                    && matches!(url.host_str(), Some("127.0.0.1" | "[::1]" | "localhost"))
                    && url.path().trim_end_matches('/') == "/api/v1"
                    && url.username().is_empty()
                    && url.password().is_none()
                    && url.query().is_none()
                    && url.fragment().is_none(),
                "expected loopback owner API"
            );
        }
        let path = dir.join("owner.token");
        let token = std::fs::read_to_string(&path)
            .context(OwnerUnavailable)
            .with_context(|| {
                format!(
                    "reading {} (start the wallet with `signet wallet start` first)",
                    path.display()
                )
            })?
            .trim()
            .to_owned();
        anyhow::ensure!(!token.is_empty(), "{} is empty", path.display());
        Ok(Self {
            dir: dir.to_owned(),
            http: reqwest::Client::builder()
                .redirect(reqwest::redirect::Policy::none())
                .no_proxy()
                .build()?,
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
        #[cfg(unix)]
        if self.base.is_empty() {
            return tokio::time::timeout(
                Duration::from_secs(30),
                crate::local_owner::send(
                    &self.dir,
                    &self.token,
                    reqwest::Method::GET,
                    path,
                    None,
                    None,
                ),
            )
            .await?;
        }
        Ok(self
            .request(reqwest::Method::GET, path)
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?)
    }

    async fn send_json(&self, method: reqwest::Method, path: &str, body: &Value) -> Result<Value> {
        self.send_json_with_proof(method, path, body, None).await
    }

    async fn revoke_undelivered_bridge(
        &self,
        issued: &Value,
        sink: &str,
        write_err: anyhow::Error,
    ) -> anyhow::Error {
        let Some(id) = issued["token_id"].as_str() else {
            return write_err;
        };
        match self
            .send_json(
                reqwest::Method::DELETE,
                &format!("/bridge-tokens/{}", percent_encode(id)),
                &json!({}),
            )
            .await
        {
            Ok(_) => anyhow::anyhow!(
                "failed writing {sink}: {write_err}; automatically revoked bridge {id}"
            ),
            Err(revoke_err) => {
                eprintln!(
                    "WARNING: bridge {id} remains active because cleanup revocation failed ({revoke_err}); \
                     revoke it immediately with `signet bridge revoke {id}`"
                );
                anyhow::anyhow!(
                    "failed writing {sink}: {write_err}; bridge {id} could not be revoked automatically"
                )
            }
        }
    }

    async fn send_json_with_proof(
        &self,
        method: reqwest::Method,
        path: &str,
        body: &Value,
        owner_proof: Option<&str>,
    ) -> Result<Value> {
        #[cfg(unix)]
        if self.base.is_empty() {
            return tokio::time::timeout(
                Duration::from_secs(30),
                crate::local_owner::send(
                    &self.dir,
                    &self.token,
                    method,
                    path,
                    Some(body),
                    owner_proof,
                ),
            )
            .await?;
        }
        let mut req = self.request(method, path).json(body);
        if let Some(proof) = owner_proof {
            req = req.header("x-signet-owner-proof", proof);
        }
        let response = req.send().await?.error_for_status()?;
        if response.content_length() == Some(0) {
            return Ok(json!({"ok": true}));
        }
        let text = response.text().await?;
        if text.trim().is_empty() {
            return Ok(json!({"ok": true}));
        }
        Ok(serde_json::from_str(&text)?)
    }

    async fn send_admin_action(
        &self,
        action: &str,
        method: reqwest::Method,
        path: &str,
        body: &Value,
        challenge_input: &Value,
    ) -> Result<Value> {
        let proof_header = if let Some(key_path) = opts().owner_sign_key.as_deref() {
            let status = self.get_json("/owner").await?;
            if status["protected"] == true {
                let issued = self
                    .send_json(
                        reqwest::Method::POST,
                        "/owner/challenge",
                        &json!({"action": action, "input": challenge_input}),
                    )
                    .await?;
                let proof = sign_challenge_with_key(key_path, &issued["challenge"])?;
                Some(serde_json::to_string(&proof)?)
            } else {
                None
            }
        } else {
            None
        };
        self.send_json_with_proof(method, path, body, proof_header.as_deref())
            .await
    }

    async fn approve_task_with_consent(
        &self,
        task_id: &str,
        task: &Value,
        approval: &Value,
    ) -> Result<Value> {
        let proof_header = if let Some(key_path) = opts().owner_sign_key.as_deref() {
            let status = self.get_json("/owner").await?;
            if status["protected"] == true {
                if task["grant_id"].is_null() {
                    let issued = self
                        .send_json(
                            reqwest::Method::POST,
                            "/owner/challenge",
                            &json!({"action": "task.approve_jit", "input": {"task_id": task_id, "approval": approval}}),
                        )
                        .await?;
                    Some(serde_json::to_string(&sign_challenge_with_key(
                        key_path,
                        &issued["challenge"],
                    )?)?)
                } else if let Some(review_jws) = task["approval_request_jws"].as_str() {
                    Some(serde_json::to_string(&sign_task_decision_with_key(
                        key_path, review_jws,
                    )?)?)
                } else {
                    let issued = self
                        .send_json(
                            reqwest::Method::POST,
                            "/owner/challenge",
                            &json!({"action": "task.approve_step_up", "input": {"task_id": task_id, "approval": approval}}),
                        )
                        .await?;
                    Some(serde_json::to_string(&sign_challenge_with_key(
                        key_path,
                        &issued["challenge"],
                    )?)?)
                }
            } else {
                None
            }
        } else {
            None
        };
        self.send_json_with_proof(
            reqwest::Method::POST,
            &format!("/tasks/{task_id}/approve"),
            approval,
            proof_header.as_deref(),
        )
        .await
    }

    async fn packs_add(
        &self,
        source: &Path,
        publisher: Option<&str>,
        allow_unsigned: bool,
    ) -> Result<Value> {
        let bundle = if source.is_dir() {
            let mut bundle = json!({"bundle": crate::packs::Bundle::from_dir(source)?});
            if allow_unsigned {
                bundle["allow_unsigned"] = json!(true);
            }
            if let Some(publisher) = publisher {
                bundle["expected_publisher"] = json!(publisher);
            }
            bundle
        } else {
            crate::packs::strict_json(&std::fs::read(source)?)?
        };
        self.send_admin_action(
            "pack.install",
            reqwest::Method::POST,
            "/packs",
            &bundle,
            &bundle,
        )
        .await
    }
}

/// Use the same signed install decision when the owner opens a stopped wallet.
pub async fn install_offline_pack(
    service: std::sync::Arc<crate::runtime::WalletService>,
    pack: crate::packs::VerifiedPack,
) -> Result<Value> {
    let key = opts()
        .owner_sign_key
        .as_deref()
        .context("protected pack installation requires --owner-sign-key")?;
    let input = json!({"pack_id": pack.receipt.pack_id, "version":pack.receipt.version, "pack_sha256":pack.receipt.pack_sha256});
    eprintln!("Installing reviewed pack {input}");
    let digest = crate::identity::sha256_hex(&crate::identity::canonical_json_bytes(&input)?);
    let challenge = service
        .pack_store
        .allocate_owner_challenge("pack.install", &digest)
        .await?;
    let proof = serde_json::from_value(sign_challenge_with_key(key, &challenge)?)?;
    service
        .install_pack_consented(
            pack,
            None,
            Some(proof),
            crate::telemetry::TraceContext::from_traceparent(None),
        )
        .await
}

pub fn generate_owner_key(private_out: &Path, public_out: &Path) -> Result<()> {
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
    use ed25519_dalek::SigningKey;
    use rand::{RngCore, rngs::OsRng};

    let mut secret = zeroize::Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(&mut *secret);
    let signing = SigningKey::from_bytes(&secret);
    let x = B64.encode(signing.verifying_key().as_bytes());
    let d = zeroize::Zeroizing::new(B64.encode(secret.as_slice()));
    let private_jwk = json!({
        "kty": "OKP",
        "crv": "Ed25519",
        "x": x,
        "d": *d,
    });
    let mut public_doc = json!({
        "profile": "ed25519",
        "public_key_jwk": {
            "kty": "OKP",
            "crv": "Ed25519",
            "x": x,
        }
    });
    let purpose = "signet.owner.enroll.v1";
    public_doc["proof"] =
        sign_ed25519_jws(&signing, purpose, &json!({"type":purpose,"key":public_doc}))?;
    crate::transfer::private_write(
        private_out,
        &serde_json::to_vec_pretty(&private_jwk)?,
        false,
    )?;
    crate::transfer::private_write(public_out, &serde_json::to_vec_pretty(&public_doc)?, false)?;
    println!(
        "{}",
        serde_json::to_string_pretty(&json!({
            "profile": "ed25519",
            "private_key": private_out,
            "public_key": public_out,
        }))?
    );
    Ok(())
}

fn load_ed25519_signing_key(key_path: &Path) -> Result<ed25519_dalek::SigningKey> {
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
    let doc: Value = serde_json::from_slice(&std::fs::read(key_path)?)?;
    anyhow::ensure!(
        doc["kty"] == "OKP" && doc["crv"] == "Ed25519",
        "expected an OKP Ed25519 private JWK"
    );
    let d_str = doc["d"].as_str().context("missing private key `d`")?;
    let bytes = zeroize::Zeroizing::new(B64.decode(d_str)?);
    let raw: [u8; 32] = bytes
        .as_slice()
        .try_into()
        .map_err(|_| anyhow::anyhow!("invalid Ed25519 private key length"))?;
    Ok(ed25519_dalek::SigningKey::from_bytes(&raw))
}

fn sign_ed25519_jws(key: &ed25519_dalek::SigningKey, typ: &str, payload: &Value) -> Result<Value> {
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
    use ed25519_dalek::Signer;
    let header = B64.encode(json!({"alg": "EdDSA", "typ": typ, "kid": "owner"}).to_string());
    let body = B64.encode(serde_json::to_vec(payload)?);
    let sig = key.sign(format!("{header}.{body}").as_bytes());
    Ok(json!({"jws": format!("{header}.{body}.{}", B64.encode(sig.to_bytes()))}))
}

pub(crate) fn sign_challenge_with_key(key_path: &Path, challenge: &Value) -> Result<Value> {
    let key = load_ed25519_signing_key(key_path)?;
    let mut envelope = challenge.clone();
    let typ = envelope["type"]
        .as_str()
        .context("challenge missing type")?
        .to_owned();
    envelope["approver_id"] = json!("owner");
    envelope["jti"] = json!(identity::nonce());
    sign_ed25519_jws(&key, &typ, &envelope)
}

pub(crate) fn sign_task_decision_with_key(
    key_path: &Path,
    approval_request_jws: &str,
) -> Result<Value> {
    let key = load_ed25519_signing_key(key_path)?;
    let (_hdr, claims) = identity::inspect::<Value>(approval_request_jws)?;
    let now = identity::now();
    let exp = claims["exp"].as_i64().unwrap_or(now + 120).min(now + 300);
    let envelope = json!({
        "type": "signet.task.decision.v1",
        "wallet_scid": claims["wallet_scid"],
        "wallet_did": claims["wallet_did"],
        "task_id": claims["task_id"],
        "grant_id": claims["grant_id"],
        "review_id": claims["review_id"],
        "challenge": claims["challenge"],
        "request_digest": claims["request_digest"],
        "summary_sha256": claims["summary_sha256"],
        "decision": "approve",
        "approver_id": "owner",
        "jti": identity::nonce(),
        "iat": now,
        "exp": exp,
    });
    sign_ed25519_jws(&key, "signet.task.decision.v1", &envelope)
}

pub fn sign_consent_cli(key_path: &Path, challenge_path: &Path) -> Result<()> {
    let input = read_document(challenge_path)?;
    let out = if let Some(review_jws) = input.as_str() {
        sign_task_decision_with_key(key_path, review_jws)?
    } else if let Some(review_jws) = input["approval_request_jws"].as_str() {
        sign_task_decision_with_key(key_path, review_jws)?
    } else {
        let challenge = input
            .get("challenge")
            .filter(|v| v.is_object())
            .unwrap_or(&input);
        let action = challenge["action"].as_str().unwrap_or("");
        if action == "bridge_token.issue" {
            let expected_digest = challenge["input_digest"]
                .as_str()
                .filter(|s| !s.is_empty())
                .context("bridge_token.issue challenge missing input_digest")?;
            let presented = input.get("input").context(
                "bridge_token.issue challenge requires human-readable input (label) matching input_digest",
            )?;
            let actual = identity::sha256_hex(&identity::canonical_json_bytes(presented)?);
            anyhow::ensure!(
                actual == expected_digest,
                "challenge input does not match challenge.input_digest"
            );
            let label = presented["label"]
                .as_str()
                .filter(|s| !s.trim().is_empty())
                .context("bridge_token.issue challenge input missing label")?;
            eprintln!("Verified bridge_token.issue for label {label:?}");
        } else if let Some(expected_digest) = challenge["input_digest"].as_str() {
            if let Some(presented) = input.get("input") {
                let actual = identity::sha256_hex(&identity::canonical_json_bytes(presented)?);
                anyhow::ensure!(
                    actual == expected_digest,
                    "challenge input does not match challenge.input_digest"
                );
                eprintln!(
                    "Verified {} digest {expected_digest}",
                    if action.is_empty() {
                        "owner action"
                    } else {
                        action
                    }
                );
            } else {
                eprintln!(
                    "WARNING: challenge omits human-readable input; signing opaque digest {expected_digest}"
                );
            }
        }
        sign_challenge_with_key(key_path, challenge)?
    };
    println!("{}", serde_json::to_string_pretty(&out)?);
    Ok(())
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

/// Signed invocation uses only the caller identity and public A2A response.
pub mod invocation {
    use super::*;

    pub struct Args {
        pub a2a_url: String,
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
        let http = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .build()?;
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

        // Denial details belong to the owner. Never echo arbitrary peer messages.
        if response["jsonrpc"] != "2.0" || response["id"] != request_id {
            return Err(InvocationError::Unknown("Unmatched wallet response").into());
        }
        if let Some(error) = response.get("error") {
            if response.get("result").is_some() {
                return Err(InvocationError::Unknown("Ambiguous wallet response").into());
            }
            match (error["code"].as_i64(), error["message"].as_str()) {
                (Some(-32001), Some("policy_denied")) => {
                    return Err(InvocationError::Denied(request_id).into());
                }
                (Some(-32010), _) => bail!(
                    "Request ID conflict. Check the original request before submitting a different action."
                ),
                (Some(-32602), _) => {
                    bail!("Invalid invocation parameters. Check the operation and arguments.")
                }
                _ => return Err(InvocationError::Unknown("Unrecognized wallet RPC error").into()),
            }
        }
        let Some(state) = response["result"]["task"]["status"]["state"].as_str() else {
            return Err(InvocationError::Unknown("Wallet response missing task state").into());
        };
        match state {
            "TASK_STATE_AUTH_REQUIRED" => {
                let task_id = response["result"]["task"]["id"]
                    .as_str()
                    .context("task id")?;
                print_json(&json!({
                    "state": state,
                    "task_id": task_id,
                    "hint": "Wait for an owner decision, then poll this task with the caller identity."
                }));
            }
            "TASK_STATE_COMPLETED" => {
                let task = &response["result"]["task"];
                print_json(
                    &json!({"state":state,"artifact":task["artifacts"][0]["parts"][0]["data"],"task_id":task["id"],"grant_id":args.grant_id}),
                );
            }
            other => bail!("task state {other}"),
        }
        Ok(())
    }
}

fn percent_encode(value: &str) -> String {
    use percent_encoding::NON_ALPHANUMERIC;
    percent_encoding::utf8_percent_encode(value, NON_ALPHANUMERIC).to_string()
}

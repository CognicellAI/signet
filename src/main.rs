mod profiles;
use anyhow::{Context, Result, ensure};
use axum::routing::get;
use clap::{Parser, Subcommand};
use serde_json::Value;
use signet_core::owner_cli::{self, Command as Live};
use signet_core::{
    a2a,
    identity::{
        self, AGS_REQUEST_PROOF_TYP, ConnectPayload, LocalIdentity, REQUEST_PROOF_TYP,
        SignedConnectRequest,
    },
    owner, pdp,
    policy::{CardVisibility, PolicyStore, SqlitePolicyStore},
    runtime::{self, RuntimeConfig},
    telemetry::{OtelConfig, emit_portability_event},
    transfer::{self, private_write},
    vault::{Vault, ensure_owner_only_dir, read_pass},
};
use std::{
    fs,
    io::Read,
    net::SocketAddr,
    path::{Path, PathBuf},
};

#[derive(Parser)]
#[command(
    version,
    about = "Portable headless A2A 1.0 wallet agent and standalone signer"
)]
struct Cli {
    #[arg(long, global = true)]
    profile: Option<String>,
    #[arg(long="output",global=true,value_parser=["table","json"])]
    output_format: Option<String>,
    #[arg(long, global = true, conflicts_with = "no_cli_auto_prompt")]
    cli_auto_prompt: bool,
    #[arg(long, global = true)]
    no_cli_auto_prompt: bool,
    /// Wallet directory (defaults to $SIGNET_DIR or ~/.signet/wallet).
    #[arg(long, global = true)]
    dir: Option<PathBuf>,

    /// Read the wallet passphrase from a private file. Otherwise prompt on the terminal.
    #[arg(long, global = true)]
    passphrase_file: Option<PathBuf>,
    /// Read from a dedicated pipe during local wallet setup. Never pass secrets in argv.
    #[arg(long, global = true, conflicts_with = "passphrase_file")]
    passphrase_stdin: bool,
    /// Explicit loopback TCP base including /api/v1. Defaults to owner.sock.
    #[arg(long, global = true, default_value = "")]
    owner_url: String,
    /// Optional path to an Ed25519 private JWK used by the CLI to sign
    /// owner-protected mutations and approvals (never stored in the wallet).
    #[arg(long, global = true)]
    owner_sign_key: Option<PathBuf>,
    /// Public A2A endpoint for caller invocation
    #[arg(long, global = true, default_value = "http://127.0.0.1:8090/a2a")]
    a2a_url: String,
    #[command(subcommand)]
    cmd: Command,
}

#[derive(Subcommand)]
enum PackCommand {
    /// Search the public registry without sending wallet credentials.
    Search { query: String },
    #[command(flatten)]
    Live(owner_cli::PackAction),
    /// Install an unsigned example bundle in an isolated development wallet.
    AddDevelopment {
        /// Qualified example name, e.g. example/demo
        name: String,
        #[arg(long)]
        version: u32,
        #[arg(long, required_unless_present = "live", conflicts_with = "live")]
        bundle: Option<PathBuf>,
        /// Fetch the pinned example directly from registry.signetlock.dev.
        #[arg(long)]
        live: bool,
        /// Exact bundle digest from independently reviewed source
        #[arg(long)]
        confirm_sha256: String,
    },
    Add {
        directory: PathBuf,
        #[arg(long)]
        publisher: Option<String>,
        #[arg(long)]
        allow_unsigned: bool,
        #[arg(long)]
        history_dir: Option<PathBuf>,
    },
}
#[derive(Subcommand)]
enum ManifestCommand {
    Add {
        input: PathBuf,
    },
    /// Print the deterministic authority summary for a manifest file
    /// (no wallet required).
    Inspect {
        input: PathBuf,
        /// Print the plain-language rendering instead of the JSON card.
        #[arg(long)]
        plain: bool,
    },
}
#[derive(Subcommand)]
enum AccountCommand {
    #[command(flatten)]
    Live(owner_cli::AccountAction),
    /// Read one JSON credential from stdin and seal it under this handle.
    Add { handle: String },
}

#[derive(Subcommand)]
enum PolicyCommand {
    #[command(flatten)]
    Live(owner_cli::PolicyAction),
    /// Evaluate the enabled local policies or a draft without applying the outcome.
    Test {
        #[arg(long)]
        input: PathBuf,
        #[arg(long)]
        policy: Option<PathBuf>,
    },
    /// Print editable example facts for an operation.
    Sample {
        #[arg(long)]
        op: String,
        /// JSON file with example invocation arguments for the installed operation.
        #[arg(long)]
        args: Option<PathBuf>,
    },
}

async fn policy_command(directory: &Path, command: &PolicyCommand) -> Result<()> {
    let database = directory.join("policy.sqlite");
    let output = match command {
        PolicyCommand::Live(_) => unreachable!(),
        PolicyCommand::Sample { op, args } => {
            let arguments = args.as_deref().map(read_policy_input).transpose()?;
            SqlitePolicyStore::read_policy_sample(&database, op, arguments).await?
        }
        PolicyCommand::Test { input, policy } => {
            let (_, settings, installed) =
                SqlitePolicyStore::read_policy_snapshot(&database).await?;
            let input = read_policy_input(input)?;
            let source = policy
                .as_ref()
                .map(|path| {
                    Ok::<_, anyhow::Error>(String::from_utf8(read_policy_file(
                        path,
                        pdp::MAX_POLICY_BYTES,
                    )?)?)
                })
                .transpose()?;
            serde_json::to_value(
                pdp::simulate(
                    &SqlitePolicyStore::read_registry(&database).await?,
                    &settings,
                    &installed,
                    &input,
                    source,
                )
                .await?,
            )?
        }
    };
    println!("{}", serde_json::to_string_pretty(&output)?);
    Ok(())
}

fn read_policy_input(path: &Path) -> Result<Value> {
    let bytes = read_policy_file(path, pdp::MAX_SIMULATION_INPUT_BYTES)?;
    Ok(serde_json::from_slice(&bytes)?)
}

fn read_policy_file(path: &Path, limit: usize) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    fs::File::open(path)?
        .take(limit as u64 + 1)
        .read_to_end(&mut bytes)?;
    ensure!(bytes.len() <= limit, "file exceeds {limit} byte limit");
    Ok(bytes)
}

/// Print the deterministic authority summary for a manifest file. Reads only
/// the file — no wallet, no passphrase (like `history-name`).
fn inspect_manifest(input: &Path, plain: bool) -> Result<()> {
    ensure!(
        fs::metadata(input)?.len() <= 128 * 1024,
        "manifest too large"
    );
    let adapter =
        signet_core::providers::declarative::DeclarativeAdapter::parse(&fs::read(input)?)?;
    let inspection = adapter.inspection();
    if plain {
        println!("{}", inspection.summary);
    } else {
        println!("{}", serde_json::to_string_pretty(&inspection)?);
    }
    Ok(())
}

#[derive(Subcommand)]
enum Command {
    /// Generate shell completions without accessing a wallet.
    Completion { shell: clap_complete::Shell },
    /// Create, validate, inspect and simulate Cedar restrictions.
    Policy {
        #[command(subcommand)]
        command: PolicyCommand,
    },
    Pack {
        #[command(subcommand)]
        command: PackCommand,
    },
    /// Connect and inspect accounts. Use add for offline import.
    Account {
        #[command(subcommand)]
        command: AccountCommand,
    },
    /// Install a reviewed capability into an offline wallet.
    Manifest {
        #[command(subcommand)]
        command: ManifestCommand,
    },
    /// Select a named local wallet.
    Configure {
        #[command(subcommand)]
        action: Option<profiles::Action>,
    },
    Wallet {
        #[command(subcommand)]
        action: Wallet,
    },
    #[command(flatten)]
    Live(Live),
    /// Standalone signer: read exact JSON-RPC POST body from stdin and output `request-proof+jwt`.
    SignRequest {
        #[arg(long)]
        wallet: String,
        #[arg(long)]
        ags_typ: bool,
        /// Emit RFC 9421 + RFC 9530 headers (JSON object) instead of a bearer JWS.
        #[arg(long)]
        rfc9421: bool,
    },
    /// Standalone signer: create a generic proof and signed payload for Connect Signet.
    SignConnect {
        #[arg(long)]
        wallet: String,
        #[arg(long)]
        app_origin: String,
        #[arg(long)]
        account_label: String,
        #[arg(long)]
        challenge: String,
        #[arg(long)]
        callback_url: String,
    },
    /// Case 5A: Update wallet service endpoint (and optionally rotate authentication key) under same DID.
    MigrateService {
        #[arg(long)]
        service_url: String,
        #[arg(long)]
        rotate_key: bool,
    },
    /// Case 5B: Portable domain rename (`did:webvh` migration preserving SCID and grants).
    MigrateDomain {
        #[arg(long)]
        new_address: String,
        #[arg(long)]
        service_url: String,
        #[arg(long)]
        rotate_key: bool,
    },
    /// Print this wallet's signed A2A 1.0 Agent Card JSON.
    AgentCard {
        #[arg(long)]
        public_url: Option<String>,
        #[arg(long, default_value = "minimal")]
        visibility: String,
    },
    /// Create an encrypted offline backup. With --handoff, retire this source before publishing.
    Export {
        output: PathBuf,
        #[arg(long)]
        handoff: bool,
    },
    /// Restore to a new directory. Only the latest planned handoff may retain active grants.
    Restore {
        input: PathBuf,
        #[arg(long)]
        resume_handoff: bool,
    },
    /// Print the filename used by a local public-history mirror.
    HistoryName { did: String },
    /// Verify public discovery at the exact task-bound wallet endpoint.
    InspectDiscoveryPeer {
        #[arg(long)]
        wallet: String,
        #[arg(long)]
        endpoint: String,
    },
    /// Verify a personalized card against the chosen wallet, caller and original JSON-RPC body digest.
    VerifyDiscovery {
        #[arg(long)]
        wallet: String,
        #[arg(long)]
        caller: String,
        #[arg(long)]
        request_sha256: String,
    },
    /// Verify public wallet discovery and, optionally, a returned browser proof from stdin.
    VerifyWallet {
        #[arg(long)]
        wallet: String,
    },
}

#[derive(Subcommand)]
#[allow(clippy::large_enum_variant)] // One foreground service configuration per invocation.
enum Wallet {
    Status,
    /// Create a portable wallet or standalone signing identity and write its public DID history.
    Create {
        /// Opt a new, empty --dir into unsigned Registry development imports.
        #[arg(long, conflicts_with = "agent_jwk_stdin")]
        development: bool,
        #[arg(long)]
        address: Option<String>,
        #[arg(long)]
        service_url: Option<String>,
        #[arg(long)]
        p256: bool,
        /// Import an agent-owned Ed25519 private JWK from stdin when initializing a standalone signer.
        #[arg(long, conflicts_with_all = ["p256", "service_url"])]
        agent_jwk_stdin: bool,
        /// Enroll an Owner Key at creation (Proposal 34). JSON file with an
        /// ed25519 JWK or WebAuthn COSE public key; required unless
        /// `--unprotected` (or `--agent-jwk-stdin`) is passed.
        #[arg(long, conflicts_with = "unprotected")]
        owner_key: Option<PathBuf>,
        /// Explicitly create an unprotected disposable wallet without an Owner
        /// Key (not recommended for real credentials).
        #[arg(long, conflicts_with = "owner_key")]
        unprotected: bool,
    },
    /// Break-glass offline Owner Key recovery on a stopped wallet (Proposal 34).
    /// Requires the vault passphrase. Increments generation and invalidates all
    /// active grants, delegated approvers, bridge tokens, listings and pending tasks.
    ResetOwner {
        /// Confirm invalidation of all derived authority.
        #[arg(long)]
        yes: bool,
        /// JSON file describing the replacement Owner Key.
        #[arg(long)]
        owner_key: PathBuf,
    },
    /// Generate an external Ed25519 Owner Key pair for headless/CLI signing.
    GenerateOwnerKey {
        /// Path for the private Ed25519 JWK (store outside the wallet dir).
        #[arg(long)]
        private_out: PathBuf,
        /// Path for the public `--owner-key` JSON file.
        #[arg(long)]
        public_out: PathBuf,
    },
    /// Sign a wallet challenge JSON (from `/owner/challenge`, `authorization_challenge`,
    /// or `approval_request_jws`) with an external Ed25519 private JWK.
    SignConsent {
        /// Path to the private Ed25519 JWK.
        #[arg(long)]
        key: PathBuf,
        /// Path to the challenge JSON (or `-` for stdin).
        #[arg(long)]
        challenge: PathBuf,
    },
    /// Run the headless wallet (local Owner Control API + public A2A 1.0 Agent Surface).
    Start {
        #[arg(long)]
        owner: Option<SocketAddr>,
        /// Also serve bridge-only requests on PATH ending in /bridge.sock (Linux only).
        #[cfg(target_os = "linux")]
        #[arg(long, conflicts_with = "owner")]
        bridge_socket: Option<PathBuf>,
        #[arg(long, default_value = "127.0.0.1:8090")]
        listen: SocketAddr,
        #[arg(long, default_value = "localhost,127.0.0.1", value_delimiter = ',')]
        allowed_host: Vec<String>,
        /// Public base URL advertised in the signed Agent Card (e.g. https://alice-wallet.example).
        #[arg(long)]
        public_url: Option<String>,
        /// Agent Card skill visibility: `minimal` (privacy default) or `full`.
        #[arg(long, default_value = "minimal")]
        visibility: String,
        /// Owner-controlled offline mirror of DID histories, named by DID hash.
        #[arg(long)]
        history_dir: Option<PathBuf>,
        /// Optional outbound webhook URL receiving JSON task approval events.
        #[arg(long)]
        approval_webhook: Option<url::Url>,
        /// Optional OTLP/HTTP JSON endpoint base URL (overrides OTEL_EXPORTER_OTLP_ENDPOINT).
        #[arg(long)]
        otlp_endpoint: Option<String>,
        /// Structured log output format on stdout: `text` or `json` (overrides SIGNET_LOG).
        #[arg(long)]
        log_format: Option<String>,
        /// Sign periodic digests of custody decisions with the wallet identity.
        #[arg(long)]
        audit_checkpoints: bool,
    },
}
fn resolve_wallet_dir(dir: Option<PathBuf>) -> Result<PathBuf> {
    if let Some(dir) = dir {
        return Ok(dir);
    }
    if let Some(env_dir) = std::env::var_os("SIGNET_DIR")
        && !env_dir.is_empty()
    {
        return Ok(PathBuf::from(env_dir));
    }
    if let Some(home) = std::env::var_os("HOME")
        && !home.is_empty()
    {
        return Ok(PathBuf::from(home).join(".signet").join("wallet"));
    }
    anyhow::bail!("--dir or SIGNET_DIR is required when HOME is unset")
}

mod development_registry;
/// The caller must enforce wallet mode before installation.
async fn verify_development(
    path: Option<&Path>,
    name: &str,
    version: u32,
    pin: &str,
) -> Result<signet_core::packs::VerifiedPack> {
    use signet_core::packs::{Bundle, Index, MAX_BUNDLE_BYTES, read_limited, strict_json};
    let bytes = match path {
        Some(file) => read_limited(file, MAX_BUNDLE_BYTES)?,
        None => development_registry::download(name, version, pin).await?,
    };
    ensure!(
        identity::sha256_hex(&bytes) == pin,
        "bundle SHA-256 mismatch"
    );
    let bundle: Bundle = serde_json::from_value(strict_json(&bytes)?)?;
    let index: Index = serde_json::from_value(bundle.index.clone())?;
    ensure!(
        name == format!("example/{}", index.pack_id) && index.version == version,
        "development pack name or version mismatch"
    );
    ensure!(
        bundle.index.get("publisher_did") == Some(&Value::Null)
            && bundle.index.get("signatures").is_none(),
        "development requires an unsigned example"
    );
    bundle.verify(None, true, None).await
}

#[tokio::main]
async fn main() {
    let cli = Cli::parse();
    if let Err(error) = execute(cli).await {
        let (status, code) = owner_cli::failure_code(&error);
        eprintln!("{code}: {error:#}");
        if status == 6 {
            eprintln!("Reconcile activity and task or receipt state before retrying.");
        }
        std::process::exit(status);
    }
}

async fn execute(mut c: Cli) -> Result<()> {
    if c.passphrase_stdin {
        ensure!(
            matches!(
                &c.cmd,
                Command::Wallet {
                    action: Wallet::Create {
                        address: Some(_),
                        agent_jwk_stdin: false,
                        ..
                    } | Wallet::Start { .. }
                } | Command::Pack {
                    command: PackCommand::AddDevelopment { .. }
                }
            ),
            "passphrase pipe requires wallet create --address, wallet start or pack add-development"
        );
    }
    if let Command::Completion { shell } = &c.cmd {
        use clap::CommandFactory;
        clap_complete::generate(
            *shell,
            &mut Cli::command(),
            "signet",
            &mut std::io::stdout(),
        );
        return Ok(());
    }
    if c.cli_auto_prompt {
        use std::io::IsTerminal;
        ensure!(
            std::io::stdin().is_terminal(),
            "auto-prompt requires a terminal"
        );
        ensure!(
            matches!(
                &c.cmd,
                Command::Live(Live::Grants {
                    action: owner_cli::GrantAction::Create {
                        agent: None,
                        account: None,
                        op: None,
                        from: None,
                        target: None,
                        generate_cli_skeleton: None,
                        prepare: false,
                        ..
                    }
                })
            ),
            "use --cli-auto-prompt with grant create and no draft"
        );
    }
    let profile = c
        .profile
        .clone()
        .or_else(|| std::env::var("SIGNET_PROFILE").ok());
    if let Command::Configure { action } = &c.cmd {
        return profiles::configure(
            profile.as_deref().unwrap_or("default"),
            action,
            c.dir.as_deref(),
        );
    }
    let profile = if profile.is_none()
        && c.dir.is_none()
        && std::env::var_os("SIGNET_DIR").is_none()
        && profiles::has_default()?
    {
        Some("default".into())
    } else {
        profile
    };
    let mut expected = None;
    if let Some(name) = &profile {
        ensure!(c.dir.is_none(), "choose --profile or --dir");
        let config = profiles::read(name)?;
        use std::io::IsTerminal;
        if std::io::stdout().is_terminal() && c.output_format.is_none() {
            c.output_format = config.output;
        }
        if let Command::Wallet {
            action: Wallet::Start { history_dir, .. },
        } = &mut c.cmd
            && history_dir.is_none()
            && let Some(saved) = config.history_dir
        {
            ensure!(saved.is_dir(), "profile history directory unavailable");
            *history_dir = Some(saved);
        }
        c.dir = Some(config.directory);
        expected = config.expected_did;
    }
    if matches!(
        &c.cmd,
        Command::Wallet {
            action: Wallet::Status
        }
    ) && c.owner_url.is_empty()
    {
        let dir = resolve_wallet_dir(c.dir.clone())?;
        if !dir.join("owner.sock").try_exists()? {
            println!(
                "{}",
                serde_json::json!({"schema_version":1,"status":"unavailable","initialized":dir.join("wallet.age").is_file(),"expected_did":expected})
            );
            return Ok(());
        }
    }
    let owner_sign_key = c.owner_sign_key.clone().or_else(|| {
        std::env::var_os("SIGNET_OWNER_SIGN_KEY")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
    });
    owner_cli::options(
        c.output_format.as_deref(),
        c.no_cli_auto_prompt,
        expected.clone(),
        profile.clone(),
        owner_sign_key,
    );
    if let Command::Wallet {
        action:
            Wallet::GenerateOwnerKey {
                private_out,
                public_out,
            },
    } = &c.cmd
    {
        return signet_core::owner_cli::generate_owner_key(private_out, public_out);
    }
    if let Command::Wallet {
        action: Wallet::SignConsent { key, challenge },
    } = &c.cmd
    {
        return signet_core::owner_cli::sign_consent_cli(key, challenge);
    }
    if let Command::Manifest {
        command: ManifestCommand::Inspect { input, plain },
    } = &c.cmd
    {
        return inspect_manifest(input, *plain);
    }
    // Owner-journey commands drive a RUNNING wallet's Owner Control API:
    // no passphrase, no lock, dispatched before any wallet access. --dir
    // holds owner.token; --agent-dir holds the caller's signing identity.
    if let Command::Pack {
        command: PackCommand::Search { query },
    } = &c.cmd
    {
        owner_cli::print_json(&development_registry::search(query).await?);
        return Ok(());
    }
    let live = match &c.cmd {
        Command::Live(command) => Some(command.clone()),
        Command::Wallet {
            action: Wallet::Status,
        } => Some(Live::Wallet),
        Command::Pack {
            command: PackCommand::Live(action),
        } => Some(Live::Packs {
            action: action.clone(),
        }),
        Command::Account {
            command: AccountCommand::Live(action),
        } => Some(Live::Accounts {
            action: action.clone(),
        }),
        Command::Policy {
            command: PolicyCommand::Live(action),
        } => Some(Live::Policies {
            action: action.clone(),
        }),
        _ => None,
    };
    if let Some(command) = live {
        let dir = resolve_wallet_dir(c.dir.clone())?;
        return signet_core::owner_cli::run(
            &dir,
            &c.owner_url,
            &c.a2a_url,
            c.passphrase_file.clone(),
            command.clone(),
        )
        .await;
    }
    if matches!(
        &c.cmd,
        Command::Wallet {
            action: Wallet::Create {
                development: true,
                ..
            }
        } | Command::Pack {
            command: PackCommand::AddDevelopment { .. }
        }
    ) {
        ensure!(c.dir.is_some(), "development requires an explicit --dir");
    }
    let dir = resolve_wallet_dir(c.dir)?;
    if let Command::Policy { command } = &c.cmd {
        return policy_command(&dir, command).await;
    }
    if let Command::HistoryName { did } = &c.cmd {
        println!("{}", runtime::identity_filename(did));
        return Ok(());
    }
    if let Command::InspectDiscoveryPeer { wallet, endpoint } = &c.cmd {
        let raw = identity::fetch_history(wallet).await?;
        let history = identity::validate_history(wallet, &raw)?;
        ensure!(
            !history.deactivated && history.service_endpoints.contains(endpoint),
            "unbound peer endpoint"
        );
        let url =
            signet_core::http_auth::https_url(endpoint)?.join("/.well-known/agent-card.json")?;
        let client = signet_core::providers::EgressClient::hardened()?;
        let response = client
            .send(client.client().get(url).build()?)
            .await?
            .error_for_status()?;
        let card = signet_core::providers::bounded_json(response).await?;
        identity::verify_agent_card(&card, &history)?;
        ensure!(
            card["supportedInterfaces"][0]["url"] == endpoint.as_str()
                && card["capabilities"]["extendedAgentCard"] == true
                && card["capabilities"]["extensions"]
                    .as_array()
                    .is_some_and(|items| items
                        .iter()
                        .any(|item| item["uri"] == signet_core::discovery::URI)),
            "peer does not advertise signed operation discovery"
        );
        println!("{}", serde_json::to_string(&raw)?);
        return Ok(());
    }
    if let Command::VerifyDiscovery {
        wallet,
        caller,
        request_sha256,
    } = &c.cmd
    {
        #[derive(serde::Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Evidence {
            history: String,
            card: Value,
        }
        let evidence: Evidence = serde_json::from_reader(std::io::stdin().take(1024 * 1024))?;
        let history = identity::validate_history(wallet, &evidence.history)?;
        let operations =
            signet_core::discovery::verify_card(&evidence.card, &history, caller, request_sha256)?;
        println!("{}", serde_json::to_string(operations)?);
        return Ok(());
    }
    if let Command::VerifyWallet { wallet } = &c.cmd {
        #[derive(serde::Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Evidence {
            history: String,
            card: Value,
            connect_proof: Option<String>,
        }
        let evidence: Evidence = serde_json::from_reader(std::io::stdin().take(1024 * 1024))?;
        let hist = identity::validate_history(wallet, &evidence.history)?;
        identity::verify_agent_card(&evidence.card, &hist)?;
        let endpoint = evidence.card["supportedInterfaces"][0]["url"]
            .as_str()
            .context("missing A2A endpoint")?;
        ensure!(
            hist.service_endpoints.iter().any(|url| url == endpoint),
            "endpoint outside wallet DID document"
        );
        let digest = identity::sha256_hex(&identity::canonical_json_bytes(&evidence.card)?);
        let mut result = serde_json::json!({"endpoint": endpoint, "wallet_scid": hist.scid, "card_sha256": digest});
        if let Some(jwt) = evidence.connect_proof {
            let (hdr, claims) = identity::inspect::<identity::ConnectProofClaims>(&jwt)?;
            identity::verify(&jwt, &hdr, identity::CONNECT_PROOF_TYP, &hist)?;
            let now = identity::now();
            ensure!(
                claims.iss == *wallet
                    && claims.wallet_scid == hist.scid
                    && claims.card_sha256 == digest
                    && claims.iat <= now + 30
                    && claims.exp > now
                    && (1..=120).contains(&claims.exp.saturating_sub(claims.iat)),
                "invalid wallet confirmation"
            );
            result["claims"] = serde_json::to_value(claims)?;
        }
        println!("{result}");
        return Ok(());
    }
    if matches!(
        &c.cmd,
        Command::Wallet {
            action: Wallet::Create {
                agent_jwk_stdin: true,
                ..
            }
        }
    ) {
        ensure!(
            c.passphrase_file.is_some(),
            "--agent-jwk-stdin requires --passphrase-file"
        );
    }
    if c.no_cli_auto_prompt && !c.passphrase_stdin {
        ensure!(
            c.passphrase_file.is_some(),
            "supply --passphrase-file when prompts are disabled"
        );
    }
    let pass = if c.passphrase_stdin {
        signet_core::vault::read_pass_pipe()?
    } else {
        read_pass(c.passphrase_file.as_deref())?
    };
    match c.cmd {
        Command::Completion { .. }
        | Command::Live(_)
        | Command::Wallet {
            action: Wallet::Status | Wallet::GenerateOwnerKey { .. } | Wallet::SignConsent { .. },
        }
        | Command::Account {
            command: AccountCommand::Live(_),
        }
        | Command::Configure { .. } => {
            unreachable!("owner commands are dispatched before wallet setup")
        }
        Command::Wallet {
            action:
                Wallet::Create {
                    development,
                    address,
                    service_url,
                    p256,
                    agent_jwk_stdin,
                    owner_key,
                    unprotected,
                },
        } => {
            if !agent_jwk_stdin {
                ensure!(
                    owner_key.is_some() || unprotected,
                    "protected wallet required by default: supply --owner-key <FILE> or explicitly opt into --unprotected"
                );
            }
            // Validate the Owner Key before creating any wallet files on disk.
            let parsed_owner = match &owner_key {
                Some(path) => Some(signet_core::runtime::parse_owner_key(
                    &std::fs::read_to_string(path)?,
                )?),
                None => None,
            };
            let address = match address {
                Some(v) => v,
                None => {
                    use std::io::{IsTerminal, Write};
                    ensure!(
                        !c.no_cli_auto_prompt && std::io::stdin().is_terminal(),
                        "supply --address"
                    );
                    eprint!("DID HTTPS address > ");
                    std::io::stderr().flush()?;
                    let mut input = String::new();
                    std::io::stdin().read_line(&mut input)?;
                    input.trim().to_owned()
                }
            };
            ensure!(!dir.join("wallet.age").exists(), "wallet already exists");
            if !dir.exists() {
                let mut builder = fs::DirBuilder::new();
                #[cfg(unix)]
                {
                    use std::os::unix::fs::DirBuilderExt;
                    builder.mode(0o700);
                }
                builder.recursive(true).create(&dir)?;
            }
            ensure_owner_only_dir(&dir)?;
            if development || parsed_owner.is_some() {
                ensure!(
                    fs::read_dir(&dir)?.next().is_none(),
                    "protected or development setup requires an empty wallet directory"
                );
            }
            let key = if agent_jwk_stdin {
                use didwebvh_rs::prelude::Secret;
                let jwk: Value = serde_json::from_reader(std::io::stdin().take(4096))
                    .map_err(|_| anyhow::anyhow!("invalid agent JWK"))?;
                ensure!(
                    jwk["kty"] == "OKP" && jwk["crv"] == "Ed25519" && jwk["d"].is_string(),
                    "expected a private Ed25519 JWK"
                );
                let key = Secret::from_jwk_value("authentication", &jwk)
                    .map_err(|_| anyhow::anyhow!("invalid agent authentication key"))?;
                LocalIdentity::create_with_authentication(&address, None, None, key).await?
            } else {
                LocalIdentity::create_with_service(&address, p256, service_url.as_deref(), None)
                    .await?
            };
            let did = key.did.clone();
            let history = key.history.clone();
            Vault {
                unprotected,
                development,
                identity: Some(key),
                ..Default::default()
            }
            .save(&dir.join("wallet.age"), &pass, true)?;
            private_write(&dir.join("did.jsonl"), history.as_bytes(), false)?;
            if let Some(raw) = &parsed_owner {
                match signet_core::runtime::enroll_initial_owner(&dir, pass.clone(), raw).await {
                    Ok(report) => eprintln!(
                        "Wallet {} owner fingerprint {}",
                        did, report["owner_key_sha256"]
                    ),
                    Err(err) => {
                        let _ = fs::remove_file(dir.join("wallet.age"));
                        let _ = fs::remove_file(dir.join("did.jsonl"));
                        let _ = fs::remove_file(dir.join("policy.sqlite"));
                        return Err(err);
                    }
                }
            } else if !agent_jwk_stdin {
                eprintln!(
                    "WARNING: wallet created without owner protection (--unprotected); local session token can create or widen authority."
                );
            }
            if let Some(name) = &profile {
                let profile = profiles::read(name)?;
                ensure!(profile.directory == dir, "profile changed during setup");
                profiles::save(
                    name,
                    &dir,
                    Some(did.clone()),
                    profile.output,
                    profile.history_dir,
                    true,
                )?;
            }
            println!("{did}");
        }
        Command::Wallet {
            action: Wallet::ResetOwner { owner_key, yes },
        } => {
            eprintln!(
                "Reset invalidates sessions, grants, approvers, listings, bridge tokens and pending tasks. Issued artifacts may remain usable until expiry."
            );
            ensure!(yes, "review the consequences and repeat with --yes");
            let raw = signet_core::runtime::parse_owner_key(&fs::read_to_string(&owner_key)?)?;
            let report = signet_core::runtime::reset_owner(&dir, pass, &raw).await?;
            println!("{}", serde_json::to_string_pretty(&report)?);
        }
        Command::Wallet {
            action:
                Wallet::Start {
                    owner: addr,
                    #[cfg(target_os = "linux")]
                    bridge_socket,
                    listen,
                    allowed_host,
                    public_url,
                    visibility,
                    history_dir,
                    approval_webhook,
                    otlp_endpoint,
                    log_format,
                    audit_checkpoints,
                },
        } => {
            ensure!(
                addr.is_none_or(|a| a.ip().is_loopback()),
                "owner interface requires loopback"
            );
            let vis = CardVisibility::parse(&visibility)?;
            let mut otel = OtelConfig::from_env(otlp_endpoint.as_deref(), log_format.as_deref())?;
            otel.audit_checkpoints |= audit_checkpoints;
            if let Some(ref mirror) = history_dir {
                fs::create_dir_all(mirror)?;
            }
            let cfg = RuntimeConfig {
                public_base_url: public_url,
                visibility: Some(vis),
                history_dir,
                approval_webhook,
                otel: Some(otel),
                ..RuntimeConfig::default()
            };
            // Bind both listeners before touching wallet state: a failed bind
            // (port already in use by a running instance) must exit without
            // invalidating owner.token for the healthy wallet still serving.
            let tcp = match addr {
                Some(addr) => Some(
                    tokio::net::TcpListener::bind(addr)
                        .await
                        .context("binding owner interface")?,
                ),
                None => None,
            };
            let bound_owner = match &tcp {
                Some(l) => l.local_addr()?,
                None => "127.0.0.1:8091".parse()?,
            };
            let public_listener = tokio::net::TcpListener::bind(listen)
                .await
                .with_context(|| format!("binding public interface {listen} (already in use?)"))?;
            let w = runtime::open_with_config(&dir, pass, cfg).await?;
            if !w.is_protected().await? {
                eprintln!(
                    "WARNING: wallet is unprotected; local session token can create or widen authority. Run `signet wallet reset-owner --owner-key <FILE>` to enable owner protection."
                );
            }
            if let Some(pin) = &expected {
                ensure!(
                    *pin == w.store.wallet_did(),
                    "configured wallet identity mismatch"
                );
            }
            #[cfg(unix)]
            let local = if tcp.is_none() {
                Some(signet_core::local_owner::bind(&dir)?)
            } else {
                None
            };
            #[cfg(not(unix))]
            ensure!(tcp.is_some(), "choose an explicit --owner loopback address");
            #[cfg(target_os = "linux")]
            let bridge = bridge_socket
                .as_deref()
                .map(signet_core::local_owner::bind_bridge)
                .transpose()?;
            private_write(&dir.join("owner.token"), w.owner_token.as_bytes(), true)?;
            let wallet_did = w.store.wallet_did();
            let id = didwebvh_rs::url::WebVHURL::parse_did_url(&wallet_did)?;
            let publication =
                id.get_fetch_url("did.jsonl", didwebvh_rs::prelude::HostPolicy::PublicOnly)?;
            let pub_path = publication.path().to_owned();
            let w_for_hist = w.clone();
            let mut public = a2a::router(w.clone(), allowed_host);
            if pub_path != "/.well-known/did.jsonl" {
                public = public.route(
                    &pub_path,
                    get(move || async move {
                        (
                            [("content-type", "application/jsonl")],
                            w_for_hist.current_history(),
                        )
                    }),
                );
            }
            eprintln!(
                "Owner Control API at {} · A2A 1.0 Wallet Agent at {listen}",
                if tcp.is_some() {
                    format!("http://{bound_owner}/api/v1")
                } else {
                    dir.join("owner.sock").display().to_string()
                }
            );
            let service = w.clone();
            #[cfg(target_os = "linux")]
            let bridge_service = w.clone();
            let servers = async move {
                tokio::try_join!(
                    async move {
                        #[cfg(target_os = "linux")]
                        if let Some(listener) = bridge {
                            return axum::serve(
                                listener,
                                owner::bridge_router(bridge_service, bound_owner),
                            )
                            .await;
                        }
                        std::future::pending::<std::io::Result<()>>().await
                    },
                    async move {
                        let router = owner::router(w, bound_owner);
                        #[cfg(unix)]
                        if let Some(l) = local {
                            return axum::serve(l, router).await;
                        }
                        axum::serve(
                            tcp.expect("explicit TCP"),
                            router.into_make_service_with_connect_info::<SocketAddr>(),
                        )
                        .await
                    },
                    axum::serve(
                        public_listener,
                        public.into_make_service_with_connect_info::<SocketAddr>()
                    ),
                )
            };
            let sweeper = async {
                loop {
                    tokio::time::sleep(std::time::Duration::from_secs(30)).await;
                    if service.sweep_expired(identity::now()).await.is_err() {
                        eprintln!("wallet expiration sweep failed");
                    }
                }
            };
            tokio::select! {
                result=servers => { result?; },
                _=sweeper => {},
                result=shutdown_signal()=>{ result?; }
            }
            service.telemetry.flush().await;
        }
        Command::SignRequest {
            wallet,
            ags_typ,
            rfc9421,
        } => {
            ensure!(
                !(ags_typ && rfc9421),
                "--ags-typ and --rfc9421 are mutually exclusive"
            );
            let _lock = transfer::lock(&dir)?;
            transfer::active(&dir)?;
            let mut body = Vec::new();
            std::io::stdin().take(65_537).read_to_end(&mut body)?;
            ensure!(body.len() <= 65_536, "request body exceeds 64 KiB cap");
            let key = Vault::open(&dir.join("wallet.age"), &pass)?
                .identity
                .context("missing signing identity")?;
            if rfc9421 {
                let proof = key.sign_http_message(&wallet, &body).await?;
                println!("{}", serde_json::to_string(&proof)?);
            } else {
                let typ = if ags_typ {
                    AGS_REQUEST_PROOF_TYP
                } else {
                    REQUEST_PROOF_TYP
                };
                let signed = key.sign_request(wallet, &body, typ).await?;
                println!("{signed}");
            }
        }
        Command::SignConnect {
            wallet,
            app_origin,
            account_label,
            challenge,
            callback_url,
        } => {
            let _lock = transfer::lock(&dir)?;
            transfer::active(&dir)?;
            let key = Vault::open(&dir.join("wallet.age"), &pass)?
                .identity
                .context("missing signing identity")?;
            let payload = ConnectPayload {
                wallet_did: wallet.clone(),
                app_origin,
                account_id_hash: identity::sha256_hex(account_label.as_bytes()),
                account_label,
                challenge,
                callback_url,
            };
            payload.check(&wallet)?;
            let payload_json = serde_json::to_string(&payload)?;
            let proof_jws = key
                .sign_request(wallet, payload_json.as_bytes(), REQUEST_PROOF_TYP)
                .await?;
            println!(
                "{}",
                serde_json::to_string(&SignedConnectRequest {
                    proof_jws,
                    payload_json
                })?
            );
        }
        Command::Account {
            command: AccountCommand::Add { handle },
        } => {
            let service = runtime::open(&dir, pass, None).await?;
            let mut bytes = zeroize::Zeroizing::new(Vec::new());
            std::io::stdin().take(65537).read_to_end(&mut bytes)?;
            ensure!(bytes.len() <= 65536, "credential exceeds 64 KiB");
            let credential = serde_json::from_slice(&bytes)
                .map_err(|_| anyhow::anyhow!("invalid credential document"))?;
            let summary = service.connect_account(handle, credential).await?;
            println!("{}", serde_json::to_string(&summary)?);
        }
        Command::Pack { command } => {
            let (pack, development) = match command {
                PackCommand::Live(_) | PackCommand::Search { .. } => unreachable!(),
                PackCommand::Add {
                    directory,
                    publisher,
                    allow_unsigned,
                    history_dir,
                } => (
                    signet_core::packs::Bundle::from_dir(&directory)?
                        .verify(publisher.as_deref(), allow_unsigned, history_dir.as_deref())
                        .await?,
                    None,
                ),
                PackCommand::AddDevelopment {
                    name,
                    version,
                    bundle,
                    live: _,
                    confirm_sha256,
                } => (
                    verify_development(bundle.as_deref(), &name, version, &confirm_sha256).await?,
                    Some((name, confirm_sha256)),
                ),
            };
            let _lock = transfer::lock(&dir)?;
            transfer::active(&dir)?;
            let vault = Vault::open(&dir.join("wallet.age"), &pass)?;
            ensure!(
                development.is_none() || vault.development,
                "requires a development wallet created with wallet create --development"
            );
            let receipt = if vault.ownership.is_some() {
                drop(_lock);
                let service = signet_core::runtime::open(&dir, pass, None).await?;
                owner_cli::install_offline_pack(service, pack).await?
            } else {
                ensure!(vault.unprotected, "missing ownership decision");
                let id = vault.identity.context("missing wallet identity")?;
                let store = SqlitePolicyStore::open(
                    &dir.join("policy.sqlite"),
                    id.did.clone(),
                    id.scid()?,
                    None,
                )
                .await?;
                serde_json::to_value(store.install_pack(pack, None).await?.0)?
            };
            if let Some((name, digest)) = development {
                println!(
                    "{}",
                    serde_json::json!({"trust":"development","publisher_verified":false,"name":name,"bundle_sha256":digest,"receipt":receipt})
                );
            } else {
                println!("{}", serde_json::to_string(&receipt)?);
            }
        }
        Command::Manifest {
            command: ManifestCommand::Inspect { .. },
        } => {
            // Handled early in main; unreachable here.
            unreachable!("manifest inspect is dispatched before wallet setup")
        }
        Command::Manifest {
            command: ManifestCommand::Add { input },
        } => {
            let _lock = transfer::lock(&dir)?;
            transfer::active(&dir)?;
            let vault = Vault::open(&dir.join("wallet.age"), &pass)?;
            ensure!(vault.unprotected, "use a signed pack on a protected wallet");
            let key = vault.identity.context("missing wallet identity")?;
            let store = SqlitePolicyStore::open(
                &dir.join("policy.sqlite"),
                key.did.clone(),
                key.scid()?,
                None,
            )
            .await?;
            anyhow::ensure!(
                std::fs::metadata(&input)?.len() <= 128 * 1024,
                "manifest too large"
            );
            println!("{}", store.install_manifest(&std::fs::read(input)?).await?);
        }
        Command::MigrateService {
            service_url,
            rotate_key,
        } => {
            let _lock = transfer::lock(&dir)?;
            transfer::active(&dir)?;
            let mut v = Vault::open(&dir.join("wallet.age"), &pass)?;
            let mut key = v.identity.take().context("missing identity")?;
            let old_did = key.did.clone();
            key.update_endpoint_or_domain(None, Some(&service_url), rotate_key, None)
                .await?;
            let did = key.did.clone();
            let history = key.history.clone();
            let scid = identity::validate_history(&did, &history)?.scid;
            v.identity = Some(key);
            v.save(&dir.join("wallet.age"), &pass, false)?;
            private_write(&dir.join("did.jsonl"), history.as_bytes(), true)?;
            if dir.join("policy.sqlite").exists() {
                let store = SqlitePolicyStore::open(
                    &dir.join("policy.sqlite"),
                    did.clone(),
                    scid.clone(),
                    Some(service_url.trim_end_matches("/a2a")),
                )
                .await?;
                store.pool.close().await;
            }
            emit_portability_event(
                std::sync::Arc::new(signet_core::custody::LocalCustody::new(
                    dir.join("wallet.age"),
                    pass.clone(),
                    v,
                )),
                did.clone(),
                scid,
                "signet.portability.migrate_service",
                "wallet.migrated_service",
                Some(old_did),
                Some(did.clone()),
                Some(rotate_key),
            )
            .await;
            println!("{did}");
        }
        Command::MigrateDomain {
            new_address,
            service_url,
            rotate_key,
        } => {
            let _lock = transfer::lock(&dir)?;
            transfer::active(&dir)?;
            let mut v = Vault::open(&dir.join("wallet.age"), &pass)?;
            let mut key = v.identity.take().context("missing identity")?;
            let old_did = key.did.clone();
            let old_scid = key.scid()?;
            key.update_endpoint_or_domain(Some(&new_address), Some(&service_url), rotate_key, None)
                .await?;
            let new_did = key.did.clone();
            let new_history = key.history.clone();
            v.identity = Some(key);
            v.save(&dir.join("wallet.age"), &pass, false)?;
            private_write(&dir.join("did.jsonl"), new_history.as_bytes(), true)?;
            if dir.join("policy.sqlite").exists() {
                let store = SqlitePolicyStore::open(
                    &dir.join("policy.sqlite"),
                    new_did.clone(),
                    old_scid.clone(),
                    Some(service_url.trim_end_matches("/a2a")),
                )
                .await?;
                store.update_wallet_did(&new_did).await?;
                store.pool.close().await;
            }
            emit_portability_event(
                std::sync::Arc::new(signet_core::custody::LocalCustody::new(
                    dir.join("wallet.age"),
                    pass.clone(),
                    v,
                )),
                new_did.clone(),
                old_scid,
                "signet.portability.migrate_domain",
                "wallet.migrated_domain",
                Some(old_did),
                Some(new_did.clone()),
                Some(rotate_key),
            )
            .await;
            println!("{new_did}");
        }
        Command::AgentCard {
            public_url,
            visibility,
        } => {
            let cfg = RuntimeConfig {
                public_base_url: public_url,
                visibility: Some(CardVisibility::parse(&visibility)?),
                ..RuntimeConfig::default()
            };
            let w = runtime::open_with_config(&dir, pass, cfg).await?;
            let card: Value = w.build_signed_agent_card().await?;
            println!("{}", serde_json::to_string_pretty(&card)?);
        }
        Command::Export { output, handoff } => {
            transfer::export(&dir, &output, &pass, handoff).await?
        }
        Command::Restore {
            input,
            resume_handoff,
        } => transfer::restore(&dir, &input, &pass, resume_handoff).await?,
        Command::Policy { .. }
        | Command::HistoryName { .. }
        | Command::VerifyWallet { .. }
        | Command::InspectDiscoveryPeer { .. }
        | Command::VerifyDiscovery { .. } => unreachable!(),
    }
    Ok(())
}

async fn shutdown_signal() -> std::io::Result<()> {
    #[cfg(unix)]
    {
        let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
        tokio::select! { signal=tokio::signal::ctrl_c()=>signal, _=term.recv()=>Ok(()) }
    }
    #[cfg(not(unix))]
    tokio::signal::ctrl_c().await
}

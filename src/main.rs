use anyhow::{Context, Result, ensure};
use axum::routing::get;
use clap::{Parser, Subcommand};
use serde_json::Value;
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
    /// Wallet directory (defaults to $SIGNET_DIR or ~/.signet/wallet).
    #[arg(long, global = true)]
    dir: Option<PathBuf>,
    /// Caller identity directory for `owner invoke` (paired agent wallet)
    #[arg(long, global = true)]
    agent_dir: Option<PathBuf>,
    /// Read the wallet passphrase from a private file. Otherwise prompt on the terminal.
    #[arg(long, global = true)]
    passphrase_file: Option<PathBuf>,
    /// Owner Control API base for `owner` commands (loopback)
    #[arg(long, global = true, default_value = "http://127.0.0.1:8091/api/v1")]
    owner_url: String,
    /// Public A2A endpoint for `owner invoke` (loopback)
    #[arg(long, global = true, default_value = "http://127.0.0.1:8090/a2a")]
    a2a_url: String,
    #[command(subcommand)]
    cmd: Command,
}

#[derive(Subcommand)]
enum PackCommand {
    /// Install an unsigned example bundle in an isolated development wallet.
    AddDevelopment {
        /// Qualified example name, e.g. example/stripe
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
    /// Read one JSON credential from stdin and seal it under this handle.
    Add { handle: String },
}

#[derive(Subcommand)]
enum PolicyCommand {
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
    /// Create sample policy input or evaluate policies without unlocking the wallet.
    Policy {
        #[command(subcommand)]
        command: PolicyCommand,
    },
    Pack {
        #[command(subcommand)]
        command: PackCommand,
    },
    /// Manage credentials while the wallet is stopped.
    Account {
        #[command(subcommand)]
        command: AccountCommand,
    },
    /// Install a reviewed capability into an offline wallet.
    Manifest {
        #[command(subcommand)]
        command: ManifestCommand,
    },
    /// Drive a running wallet: packs, accounts, pairing, listings, grants, tasks, invocations
    Owner {
        #[command(subcommand)]
        command: signet_core::owner_cli::Command,
    },
    /// Create a portable wallet or standalone signing identity and write its public DID history.
    Init {
        /// Opt a new, empty --dir into unsigned Registry development imports.
        #[arg(long, conflicts_with = "agent_jwk_stdin")]
        development: bool,
        #[arg(long)]
        address: String,
        #[arg(long)]
        service_url: Option<String>,
        #[arg(long)]
        p256: bool,
        /// Import an agent-owned Ed25519 private JWK from stdin when initializing a standalone signer.
        #[arg(long, conflicts_with_all = ["p256", "service_url"])]
        agent_jwk_stdin: bool,
    },
    /// Run the headless wallet (loopback Owner Control API + public A2A 1.0 Agent Surface).
    Serve {
        #[arg(long, default_value = "127.0.0.1:8091")]
        owner: SocketAddr,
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
async fn main() -> Result<()> {
    let c = Cli::parse();
    if let Command::Manifest {
        command: ManifestCommand::Inspect { input, plain },
    } = &c.cmd
    {
        return inspect_manifest(input, *plain);
    }
    // Owner-journey commands drive a RUNNING wallet's Owner Control API:
    // no passphrase, no lock, dispatched before any wallet access. --dir
    // holds owner.token; --agent-dir holds the caller's signing identity.
    if let Command::Owner { command } = &c.cmd {
        let dir = resolve_wallet_dir(c.dir.clone())?;
        let agent_dir = c.agent_dir.clone().unwrap_or_else(|| dir.join("agent"));
        return signet_core::owner_cli::run(
            &dir,
            &agent_dir,
            &c.owner_url,
            &c.a2a_url,
            c.passphrase_file.clone(),
            command.clone(),
        )
        .await;
    }
    if matches!(
        &c.cmd,
        Command::Init {
            development: true,
            ..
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
        Command::Init {
            agent_jwk_stdin: true,
            ..
        }
    ) {
        ensure!(
            c.passphrase_file.is_some(),
            "--agent-jwk-stdin requires --passphrase-file"
        );
    }
    let pass = read_pass(c.passphrase_file.as_deref())?;
    match c.cmd {
        Command::Owner { .. } => {
            unreachable!("owner commands are dispatched before wallet setup")
        }
        Command::Init {
            development,
            address,
            service_url,
            p256,
            agent_jwk_stdin,
        } => {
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
            if development {
                ensure!(
                    fs::read_dir(&dir)?.next().is_none(),
                    "development requires an empty wallet directory"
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
                development,
                identity: Some(key),
                ..Default::default()
            }
            .save(&dir.join("wallet.age"), &pass, true)?;
            private_write(&dir.join("did.jsonl"), history.as_bytes(), false)?;
            println!("{did}");
        }
        Command::Serve {
            owner: addr,
            listen,
            allowed_host,
            public_url,
            visibility,
            history_dir,
            approval_webhook,
            otlp_endpoint,
            log_format,
            audit_checkpoints,
        } => {
            ensure!(addr.ip().is_loopback(), "owner interface requires loopback");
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
            let owner_listener = tokio::net::TcpListener::bind(addr)
                .await
                .with_context(|| format!("binding owner interface {addr} (already in use?)"))?;
            let bound_owner = owner_listener.local_addr()?;
            let public_listener = tokio::net::TcpListener::bind(listen)
                .await
                .with_context(|| format!("binding public interface {listen} (already in use?)"))?;
            let w = runtime::open_with_config(&dir, pass, cfg).await?;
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
                "Owner Control API at http://{bound_owner}/api/v1 · Bearer token in owner.token · A2A 1.0 Wallet Agent at {listen}"
            );
            let service = w.clone();
            let servers = async move {
                tokio::try_join!(
                    axum::serve(
                        owner_listener,
                        owner::router(w, bound_owner)
                            .into_make_service_with_connect_info::<SocketAddr>()
                    ),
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
                "requires a development wallet created with init --development"
            );
            let id = vault.identity.context("missing wallet identity")?;
            let store = SqlitePolicyStore::open(
                &dir.join("policy.sqlite"),
                id.did.clone(),
                id.scid()?,
                None,
            )
            .await?;
            let receipt = store.install_pack(pack, None).await?.0;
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

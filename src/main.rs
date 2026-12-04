use age::secrecy::SecretString;
use anyhow::{Context, Result, ensure};
use axum::{Router, routing::get};
use clap::{Parser, Subcommand};
use serde_json::{Value, json};
use signet_core::{
    identity::{
        self, ACCESS_REQUEST_TYP, AccessRequestClaims, AttemptQuery, ENROLL_TYP, INTENT_TYP,
        Intent, LocalIdentity, RESULT_TYP,
    },
    mcp, owner,
    providers::ProviderRegistry,
    runtime::{self, RuntimeConfig},
    transfer::{self, private_write},
    vault::{Vault, ensure_owner_only_dir},
};
use std::{
    fs,
    io::Read,
    net::SocketAddr,
    path::{Path, PathBuf},
    time::Duration,
};
use zeroize::Zeroizing;

#[derive(Parser)]
#[command(
    version,
    about = "Portable headless agent wallet and standalone signer"
)]
struct Cli {
    #[arg(long)]
    dir: PathBuf,
    /// Read the wallet passphrase from a private file. Otherwise prompt on the terminal.
    #[arg(long, global = true)]
    passphrase_file: Option<PathBuf>,
    #[command(subcommand)]
    cmd: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Create a wallet or standalone signing identity and write its public DID history.
    Init {
        #[arg(long)]
        address: String,
        #[arg(long)]
        p256: bool,
    },
    /// Run the headless wallet (loopback Owner Control API + public Agent API / MCP).
    Serve {
        #[arg(long, default_value = "127.0.0.1:8091")]
        owner: SocketAddr,
        #[arg(long, default_value = "127.0.0.1:8090")]
        listen: SocketAddr,
        #[arg(long, default_value = "localhost,127.0.0.1", value_delimiter = ',')]
        allowed_host: Vec<String>,
        /// Owner-controlled offline mirror of DID histories, named by DID hash.
        #[arg(long)]
        history_dir: Option<PathBuf>,
        /// Optional outbound webhook URL receiving JSON step-up approval events.
        #[arg(long)]
        approval_webhook: Option<url::Url>,
        /// Maximum synchronous wait (milliseconds) on step-up calls before returning 202 pending.
        #[arg(long, default_value_t = runtime::DEFAULT_STEP_UP_WAIT_MS)]
        step_up_wait_ms: u64,
    },
    /// Standalone signer: answer the wallet's fresh enrollment challenge (`signet-enroll+jwt`).
    EnrollProof {
        #[arg(long)]
        wallet: String,
        #[arg(long)]
        challenge: String,
    },
    /// Standalone signer: read the tool arguments as JSON from stdin (`signet-intent+jwt`).
    Sign {
        #[arg(long)]
        wallet: String,
        #[arg(long)]
        grant: String,
        #[arg(long)]
        op: String,
    },
    /// Standalone signer: sign an async attempt result query (`signet-attempt-query+jwt`).
    SignAttemptQuery {
        #[arg(long)]
        wallet: String,
        #[arg(long)]
        attempt_id: String,
    },
    /// Standalone signer: sign a JIT wallet access request (`signet-access-request+jwt`); reads target JSON from stdin.
    SignAccessRequest {
        #[arg(long)]
        wallet: String,
        #[arg(long)]
        host_id: String,
        #[arg(long)]
        request_id: String,
        #[arg(long)]
        op: String,
        #[arg(long, default_value_t = 1)]
        limit: i64,
        #[arg(long)]
        daily_limit: Option<i64>,
        #[arg(long, default_value_t = 900)]
        expires_in: i64,
        #[arg(long)]
        step_up: Option<bool>,
    },
    /// Standalone signer: compute deterministic `attempt_id` from a signed intent's `jti` for lost-response recovery.
    AttemptId {
        #[arg(long)]
        jti: String,
    },
    /// Create an encrypted offline backup. With --handoff, retire this source before publishing the bundle.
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
}

fn read_pass(path: Option<&Path>) -> Result<SecretString> {
    let text = match path {
        Some(p) => {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                ensure!(
                    fs::metadata(p)?.permissions().mode() & 0o077 == 0,
                    "passphrase file must be owner-only"
                );
            }
            Zeroizing::new(fs::read_to_string(p)?)
        }
        None => Zeroizing::new(rpassword::prompt_password("Wallet passphrase: ")?),
    };
    let phrase = text.trim_end_matches(['\r', '\n']);
    ensure!(
        phrase.len() >= 15,
        "use a passphrase of at least 15 characters"
    );
    Ok(SecretString::from(phrase.to_owned()))
}

#[tokio::main]
async fn main() -> Result<()> {
    let c = Cli::parse();
    if let Command::HistoryName { did } = &c.cmd {
        println!("{}", runtime::identity_filename(did));
        return Ok(());
    }
    let pass = read_pass(c.passphrase_file.as_deref())?;
    match c.cmd {
        Command::Init { address, p256 } => {
            ensure!(!c.dir.join("wallet.age").exists(), "wallet already exists");
            if !c.dir.exists() {
                let mut builder = fs::DirBuilder::new();
                #[cfg(unix)]
                {
                    use std::os::unix::fs::DirBuilderExt;
                    builder.mode(0o700);
                }
                builder.create(&c.dir)?;
            }
            ensure_owner_only_dir(&c.dir)?;
            let key = LocalIdentity::create(&address, p256).await?;
            let did = key.did.clone();
            let history = key.history.clone();
            Vault {
                identity: Some(key),
                ..Default::default()
            }
            .save(&c.dir.join("wallet.age"), &pass, true)?;
            private_write(&c.dir.join("did.jsonl"), history.as_bytes(), false)?;
            println!("{did}");
        }
        Command::Serve {
            owner: addr,
            listen,
            allowed_host,
            history_dir,
            approval_webhook,
            step_up_wait_ms,
        } => {
            ensure!(addr.ip().is_loopback(), "owner interface requires loopback");
            let cfg = RuntimeConfig {
                history_dir,
                approval_webhook,
                step_up_wait: Duration::from_millis(step_up_wait_ms),
                ..RuntimeConfig::default()
            };
            let w = runtime::open_with_config(&c.dir, pass, cfg).await?;
            private_write(&c.dir.join("owner.token"), w.owner_token.as_bytes(), true)?;
            let public_history = w.public_history.clone();
            let id = didwebvh_rs::url::WebVHURL::parse_did_url(w.store.wallet_did())?;
            let publication =
                id.get_fetch_url("did.jsonl", didwebvh_rs::prelude::HostPolicy::PublicOnly)?;
            let public =
                mcp::router(w.clone(), allowed_host).merge(Router::new().route(
                    publication.path(),
                    get(move || async move {
                        ([("content-type", "application/jsonl")], public_history)
                    }),
                ));
            let owner_listener = tokio::net::TcpListener::bind(addr).await?;
            let bound_owner = owner_listener.local_addr()?;
            let public_listener = tokio::net::TcpListener::bind(listen).await?;
            eprintln!(
                "Owner Control API at http://{bound_owner}/api/v1 · Bearer token in owner.token · Agent API & MCP at {listen}"
            );
            tokio::try_join!(
                axum::serve(owner_listener, owner::router(w, bound_owner)),
                axum::serve(
                    public_listener,
                    public.into_make_service_with_connect_info::<SocketAddr>(),
                )
            )?;
        }
        Command::EnrollProof { wallet, challenge } => {
            // L1 + M3 fix: acquire directory lock and verify 0700 directory permissions.
            let _lock = transfer::lock(&c.dir)?;
            transfer::active(&c.dir)?;
            let v = Vault::open(&c.dir.join("wallet.age"), &pass)?;
            let key = v.identity.context("missing signing identity")?;
            let now = identity::now();
            let claims = json!({
                "iss": key.did,
                "aud": wallet,
                "nonce": challenge,
                "purpose": "agent-authentication",
                "iat": now,
                "exp": now + 120
            });
            println!("{}", key.sign(ENROLL_TYP, &claims).await?);
        }
        Command::Sign { wallet, grant, op } => {
            let _lock = transfer::lock(&c.dir)?;
            transfer::active(&c.dir)?;
            let mut body = String::new();
            std::io::stdin().take(4097).read_to_string(&mut body)?;
            ensure!(body.len() <= 4096, "argument envelope too large");
            let args: Value = serde_json::from_str(&body)?;
            ProviderRegistry::default_registry()
                .get(&op)?
                .validate_args(&args)?;
            let key = Vault::open(&c.dir.join("wallet.age"), &pass)?
                .identity
                .context("missing signing identity")?;
            let t = identity::now();
            let intent = Intent {
                ver: 1,
                iss: key.did.clone(),
                aud: wallet,
                sub: grant,
                op,
                args,
                iat: t,
                exp: t + 60,
                jti: identity::nonce(),
            };
            let signed = key.sign(INTENT_TYP, &serde_json::to_value(intent)?).await?;
            ensure!(signed.len() <= 6144, "intent exceeds transport size");
            println!("{signed}");
        }
        Command::AttemptId { jti } => {
            let _lock = transfer::lock(&c.dir)?;
            transfer::active(&c.dir)?;
            let key = Vault::open(&c.dir.join("wallet.age"), &pass)?
                .identity
                .context("missing signing identity")?;
            println!("{}", identity::attempt_id_for(&key.did, &jti));
        }
        Command::SignAttemptQuery { wallet, attempt_id } => {
            let _lock = transfer::lock(&c.dir)?;
            transfer::active(&c.dir)?;
            let key = Vault::open(&c.dir.join("wallet.age"), &pass)?
                .identity
                .context("missing signing identity")?;
            let t = identity::now();
            let query = AttemptQuery {
                ver: 1,
                iss: key.did.clone(),
                aud: wallet,
                attempt_id,
                iat: t,
                exp: t + 60,
                jti: identity::nonce(),
            };
            let signed = key.sign(RESULT_TYP, &serde_json::to_value(query)?).await?;
            println!("{signed}");
        }
        Command::SignAccessRequest {
            wallet,
            host_id,
            request_id,
            op,
            limit,
            daily_limit,
            expires_in,
            step_up,
        } => {
            let _lock = transfer::lock(&c.dir)?;
            transfer::active(&c.dir)?;
            let mut body = String::new();
            std::io::stdin().take(4097).read_to_string(&mut body)?;
            ensure!(body.len() <= 4096, "target envelope too large");
            let target: Value = serde_json::from_str(&body)?;
            ProviderRegistry::default_registry()
                .get(&op)?
                .validate_grant_target(&target)?;
            let key = Vault::open(&c.dir.join("wallet.age"), &pass)?
                .identity
                .context("missing signing identity")?;
            let t = identity::now();
            let req = AccessRequestClaims {
                ver: 1,
                iss: key.did.clone(),
                aud: wallet,
                host_id,
                request_id,
                op,
                target,
                limit,
                daily_limit,
                expires_in,
                step_up,
                iat: t,
                exp: t + 60,
                jti: identity::nonce(),
            };
            let signed = key
                .sign(ACCESS_REQUEST_TYP, &serde_json::to_value(req)?)
                .await?;
            ensure!(
                signed.len() <= 6144,
                "access request exceeds transport size"
            );
            println!("{signed}");
        }
        Command::Export { output, handoff } => {
            transfer::export(&c.dir, &output, &pass, handoff).await?
        }
        Command::Restore {
            input,
            resume_handoff,
        } => transfer::restore(&c.dir, &input, &pass, resume_handoff).await?,
        Command::HistoryName { .. } => unreachable!(),
    }
    Ok(())
}

mod mcp;
mod owner;
mod transfer;
use age::secrecy::SecretString;
use anyhow::{Context, Result, ensure};
use axum::{Router, routing::get};
use clap::{Parser, Subcommand};
use serde_json::{Value, json};
use signet_core::{
    identity::{self, Intent, LocalIdentity},
    providers::Operation,
    runtime,
    vault::Vault,
};
use std::{
    fs,
    io::{Read, Write},
    net::SocketAddr,
    path::{Path, PathBuf},
};
use zeroize::Zeroizing;

#[derive(Parser)]
#[command(version, about = "Portable agent wallet and standalone signer")]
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
    /// Run the wallet. Terminate public TLS at a trusted reverse proxy.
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
    },
    /// Standalone signer: answer the wallet's fresh enrollment challenge.
    EnrollProof {
        #[arg(long)]
        wallet: String,
        #[arg(long)]
        challenge: String,
    },
    /// Standalone signer: read the tool arguments as JSON from stdin.
    Sign {
        #[arg(long)]
        wallet: String,
        #[arg(long)]
        grant: String,
        #[arg(long)]
        op: String,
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
fn private_write(path: &Path, data: &[u8], replace: bool) -> Result<()> {
    let mut f = tempfile::NamedTempFile::new_in(
        path.parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new(".")),
    )?;
    f.write_all(data)?;
    f.as_file().sync_all()?;
    if replace {
        f.persist(path)?;
    } else {
        f.persist_noclobber(path)?;
    }
    fs::File::open(
        path.parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new(".")),
    )?
    .sync_all()?;
    Ok(())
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
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                ensure!(
                    fs::metadata(&c.dir)?.permissions().mode() & 0o077 == 0,
                    "wallet directory must be owner-only"
                );
            }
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
        } => {
            ensure!(addr.ip().is_loopback(), "owner interface requires loopback");
            let _lock = transfer::lock(&c.dir)?;
            transfer::active(&c.dir)?;
            let w = runtime::open(&c.dir, pass, history_dir).await?;
            private_write(&c.dir.join("owner.token"), w.owner_token.as_bytes(), true)?;
            let public_history = w.public_history.clone();
            let id = didwebvh_rs::url::WebVHURL::parse_did_url(&w.store.wallet)?;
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
            let public_listener = tokio::net::TcpListener::bind(listen).await?;
            eprintln!(
                "Owner UI at http://{addr}/ · owner.token in wallet directory · MCP at {listen}/mcp"
            );
            tokio::try_join!(
                axum::serve(owner_listener, owner::router(w)),
                axum::serve(public_listener, public)
            )?;
        }
        Command::EnrollProof { wallet, challenge } => {
            transfer::active(&c.dir)?;
            let v = Vault::open(&c.dir.join("wallet.age"), &pass)?;
            let key = v.identity.context("missing signing identity")?;
            let now = identity::now();
            let claims = json!({"iss":key.did,"aud":wallet,"nonce":challenge,"purpose":"agent-authentication","iat":now,"exp":now+120});
            println!(
                "{}",
                key.sign("ags-agent-authentication+jwt", &claims).await?
            );
        }
        Command::Sign { wallet, grant, op } => {
            transfer::active(&c.dir)?;
            let mut body = String::new();
            std::io::stdin().take(4097).read_to_string(&mut body)?;
            ensure!(body.len() <= 4096, "argument envelope too large");
            let args: Value = serde_json::from_str(&body)?;
            Operation::parse(&op, args.clone())?;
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
            let signed = key
                .sign("signet-intent+jwt", &serde_json::to_value(intent)?)
                .await?;
            ensure!(signed.len() <= 6144, "intent exceeds transport size");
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

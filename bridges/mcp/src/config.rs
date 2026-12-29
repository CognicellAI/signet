use anyhow::{Context, Result, bail, ensure};
use clap::Parser;
use serde::Deserialize;
use std::path::{Path, PathBuf};
use url::Url;

#[derive(Parser)]
#[command(version, about)]
pub struct Flags {
    /// Verify the peer and signed operation catalog, then exit without invoking.
    #[arg(long)]
    pub doctor: bool,
    #[arg(long)]
    config: Option<PathBuf>,
    #[arg(long)]
    wallet: Option<String>,
    #[arg(long)]
    endpoint: Option<String>,
    #[arg(long)]
    agent_did: Option<String>,
    #[arg(long)]
    agent_dir: Option<PathBuf>,
    #[arg(long)]
    passphrase_file: Option<PathBuf>,
    #[arg(long)]
    agent_key_file: Option<PathBuf>,
    /// Either "cli" (with --agent-dir), or an absolute Unix socket path.
    #[arg(long)]
    local_signer: Option<String>,
    #[arg(long)]
    signet: Option<PathBuf>,
    #[arg(long)]
    cache_dir: Option<PathBuf>,
    #[arg(long)]
    tool_namespace: Option<String>,
    #[arg(long)]
    allow_loopback: bool,
}
#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct FileConfig {
    #[serde(alias = "wallet")]
    wallet_did: Option<String>,
    #[serde(alias = "endpoint")]
    wallet_endpoint: Option<String>,
    agent_did: Option<String>,
    verify: Option<String>,
    identity: Option<Identity>,
    cache_dir: Option<PathBuf>,
    tool_namespace: Option<String>,
    max_operations: Option<usize>,
    signet: Option<PathBuf>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Identity {
    mode: String,
    path: PathBuf,
    passphrase_file: Option<PathBuf>,
    agent_did: Option<String>,
}
pub enum Custody {
    Cli(PathBuf, PathBuf),
    Key(PathBuf),
    Socket(PathBuf),
}
pub struct Config {
    pub wallet: String,
    pub endpoint: Url,
    pub agent: String,
    pub signet: PathBuf,
    pub custody: Custody,
    pub cache_dir: Option<PathBuf>,
    pub namespace: String,
    pub max_ops: usize,
    pub local: bool,
}
fn expand(path: PathBuf) -> PathBuf {
    if let Ok(rest) = path.strip_prefix("~")
        && let Some(home) = std::env::var_os("HOME")
    {
        return Path::new(&home).join(rest);
    }
    path
}
impl Flags {
    pub fn load(self) -> Result<Config> {
        let f: FileConfig = match self.config {
            Some(path) => serde_json::from_slice(&std::fs::read(path)?)?,
            None => FileConfig::default(),
        };
        let mut directory = self.agent_dir;
        let mut pass = self.passphrase_file;
        let mut key = self.agent_key_file;
        let mut local_signer = self.local_signer;
        let mut agent = self.agent_did.or(f.agent_did);
        if let Some(id) = f.identity {
            agent = agent.or(id.agent_did);
            pass = pass.or(id.passphrase_file);
            match id.mode.as_str() {
                "key-file" => key = key.or(Some(id.path)),
                "cli" => directory = directory.or(Some(id.path)),
                "socket" => {
                    local_signer = local_signer.or(Some(id.path.to_string_lossy().into_owned()))
                }
                _ => bail!("Unknown identity mode"),
            }
        }
        let custody = match (directory, key, local_signer.as_deref()) {
            (Some(dir), None, None | Some("cli")) => Custody::Cli(
                expand(dir),
                expand(pass.context("Expected --passphrase-file")?),
            ),
            (None, Some(path), None) => Custody::Key(expand(path)),
            (None, None, Some(socket)) if Path::new(socket).is_absolute() => {
                Custody::Socket(socket.into())
            }
            _ => bail!(
                "Choose exactly one agent signing directory, key file, or local signer socket"
            ),
        };
        let wallet = self
            .wallet
            .or(f.wallet_did)
            .context("Expected wallet DID")?;
        let agent = agent.context("Expected agent DID")?;
        ensure!(
            wallet.starts_with("did:webvh:") && agent.starts_with("did:webvh:"),
            "Expected did:webvh identities"
        );
        let endpoint = Url::parse(
            &self
                .endpoint
                .or(f.wallet_endpoint)
                .context("Expected wallet endpoint")?,
        )?;
        ensure!(
            endpoint.path() == "/a2a"
                && endpoint.username().is_empty()
                && endpoint.password().is_none()
                && endpoint.query().is_none()
                && endpoint.fragment().is_none(),
            "Expected exact A2A endpoint"
        );
        ensure!(
            matches!(f.verify.as_deref(), None | Some("https" | "loopback")),
            "Unknown verification mode"
        );
        let local = self.allow_loopback || f.verify.as_deref() == Some("loopback");
        if local {
            ensure!(
                endpoint.scheme() == "http"
                    && matches!(endpoint.host(),Some(url::Host::Ipv4(a)) if a.is_loopback())
                    || endpoint.scheme() == "http"
                        && matches!(endpoint.host(),Some(url::Host::Ipv6(a)) if a.is_loopback()),
                "Expected numeric HTTP loopback"
            );
        } else {
            ensure!(endpoint.scheme() == "https", "Expected HTTPS wallet");
        }
        let namespace = self
            .tool_namespace
            .or(f.tool_namespace)
            .unwrap_or("wallet".into());
        ensure!(
            namespace != "signet"
                && !namespace.is_empty()
                && namespace.len() <= 32
                && namespace
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_'),
            "Invalid tool namespace"
        );
        let max_ops = f.max_operations.unwrap_or(32);
        ensure!((1..=32).contains(&max_ops), "Invalid operation limit");
        Ok(Config {
            wallet,
            endpoint,
            agent,
            signet: self.signet.or(f.signet).unwrap_or("signet".into()),
            custody,
            cache_dir: self.cache_dir.or(f.cache_dir).map(expand),
            namespace,
            max_ops,
            local,
        })
    }
}

use age::{scrypt, secrecy::SecretString};
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, fs, io::Write, path::Path};
use url::Url;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

#[derive(Serialize, Deserialize, Clone, Zeroize, ZeroizeOnDrop)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum Credential {
    HttpAuth {
        provider: String,
        origin: String,
        auth: Box<crate::http_auth::HttpAuthScheme>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[zeroize(skip)]
        network: Option<Box<crate::network::Network>>,
    },
    Sigv4 {
        provider: String,
        service: String,
        region: String,
        endpoint: String,
        access_key: String,
        secret_key: Zeroizing<String>,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AccountSummary {
    pub handle: String,
    pub provider: String,
    pub operations: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub network_approved: Option<bool>,
}

impl Credential {
    pub(crate) fn connection(&self) -> Option<crate::network::Connection> {
        match self {
            Self::HttpAuth {
                provider,
                origin,
                network: Some(network),
                ..
            } => Some(crate::network::Connection {
                provider: provider.clone(),
                origin: origin.clone(),
                network: (**network).clone(),
            }),
            _ => None,
        }
    }

    pub(crate) fn network_mut(&mut self) -> Option<&mut crate::network::Network> {
        match self {
            Self::HttpAuth { network, .. } => network.as_deref_mut(),
            _ => None,
        }
    }

    pub fn provider_kind(&self) -> &str {
        match self {
            Self::HttpAuth { provider, .. } => provider,
            Self::Sigv4 { provider, .. } => provider,
        }
    }

    pub fn validate(&self) -> Result<()> {
        match self {
            Self::HttpAuth {
                provider,
                origin,
                auth,
                network,
            } => {
                ensure!(
                    crate::identity::valid_request_id(provider),
                    "invalid provider"
                );
                if let Some(network) = network {
                    ensure!(
                        provider != "authzen" && auth.kind() != "oauth2",
                        "public-only infrastructure"
                    );
                    network.validate(origin)?;
                } else {
                    crate::http_auth::origin(origin)?;
                    crate::http_auth::https_url(origin)?;
                }
                if let crate::http_auth::HttpAuthScheme::OAuth2 { client, .. } = auth.as_ref()
                    && let Some(resource) = &client.resource
                {
                    ensure!(
                        crate::http_auth::https_url(resource)?
                            .origin()
                            .ascii_serialization()
                            == *origin,
                        "OAuth resource origin mismatch"
                    );
                }
                auth.validate()
            }
            Self::Sigv4 {
                provider,
                service,
                region,
                endpoint,
                access_key,
                secret_key,
            } => {
                ensure!(
                    crate::identity::valid_request_id(provider)
                        && !service.is_empty()
                        && service.len() <= 64
                        && service
                            .bytes()
                            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-'),
                    "invalid signing scope"
                );
                ensure!(
                    !region.is_empty()
                        && region.len() <= 64
                        && region
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'),
                    "invalid SigV4 region"
                );
                ensure!(
                    !access_key.is_empty()
                        && access_key.len() <= 256
                        && access_key.bytes().all(|b| (0x21..=0x7e).contains(&b)),
                    "invalid SigV4 access key"
                );
                ensure!(
                    !secret_key.is_empty()
                        && secret_key.len() <= 512
                        && secret_key.bytes().all(|b| (0x21..=0x7e).contains(&b)),
                    "invalid SigV4 secret key"
                );
                validate_signing_endpoint(endpoint)
            }
        }
    }
}

pub fn validate_signing_endpoint(raw: &str) -> Result<()> {
    let parsed = Url::parse(raw)?;
    ensure!(
        parsed.username().is_empty()
            && parsed.password().is_none()
            && parsed.query().is_none()
            && parsed.fragment().is_none(),
        "SigV4 endpoint must not contain credentials, query, or fragment"
    );
    let host = parsed
        .host_str()
        .ok_or_else(|| anyhow::anyhow!("SigV4 endpoint requires host"))?;
    match parsed.scheme() {
        "https" => Ok(()),
        "http" => {
            let loopback = matches!(host, "127.0.0.1" | "localhost" | "::1" | "[::1]")
                || host == "host.docker.internal";
            ensure!(
                loopback,
                "insecure HTTP SigV4 endpoint is permitted only on loopback/local test hosts"
            );
            Ok(())
        }
        _ => anyhow::bail!("unsupported SigV4 endpoint scheme"),
    }
}

pub fn ensure_owner_only_dir(dir: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(dir)?.permissions().mode();
        ensure!(mode & 0o077 == 0, "wallet directory must be owner-only");
    }
    #[cfg(not(unix))]
    {
        let _ = dir;
    }
    Ok(())
}

pub fn set_owner_only_file(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if path.exists() {
            fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
        }
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
    Ok(())
}

#[derive(Serialize, Deserialize, Default)]
pub struct Vault {
    /// Explicit opt-in at creation. Legacy wallets default to normal mode.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub development: bool,
    pub identity: Option<crate::identity::LocalIdentity>,
    pub credentials: BTreeMap<String, Credential>,
    /// Sealed owner-authority binding (Proposal 34). Cross-checked against the
    /// policy database at every unlock so stripping or rolling back the
    /// unencrypted ownership rows fails closed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ownership: Option<OwnershipBinding>,
    /// Only an explicit disposable-wallet choice permits unsigned operation.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub unprotected: bool,
}

/// Tamper-evident summary of the wallet's owner-authority state.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct OwnershipBinding {
    pub protected: bool,
    pub owner_key_sha256: String,
    pub owner_key_json: String,
    pub generation: i64,
}

// Deliberately contains no account data. A marker surviving a crash requires
// the same offline authority reset as an interrupted ownership change.
pub(crate) const ACCOUNT_PENDING: &str = "account-change.pending";

pub(crate) fn check_account_change(dir: &Path) -> Result<()> {
    ensure!(
        !dir.join(ACCOUNT_PENDING).try_exists()?,
        crate::decisions::OwnerConsentError::AccountInterrupted
    );
    Ok(())
}

pub(crate) fn begin_account_change(dir: &Path) -> Result<()> {
    crate::transfer::private_write(&dir.join(ACCOUNT_PENDING), b"pending\n", false)
}

pub(crate) fn finish_account_change(dir: &Path) -> Result<()> {
    fs::remove_file(dir.join(ACCOUNT_PENDING))?;
    fs::File::open(dir)?.sync_all()?;
    Ok(())
}

impl Vault {
    pub fn open(path: &Path, pass: &SecretString) -> Result<Self> {
        let bytes = fs::read(path)?;
        let plain = Zeroizing::new(age::decrypt(&scrypt::Identity::new(pass.clone()), &bytes)?);
        // Do not reject opening the entire wallet if a legacy credential entry fails current
        // validation rules—owners must always be able to open, inspect, delete/repair, or export.
        // Credentials are validated strictly at `insert`/`connect` and at dispatch time.
        serde_json::from_slice(&plain).map_err(|_| anyhow::anyhow!("unsupported or invalid wallet contents; preserve the vault and use the version that wrote it to review credentials"))
    }

    pub fn encrypt_bytes(&self, pass: &SecretString) -> Result<Vec<u8>> {
        let plain = Zeroizing::new(serde_json::to_vec(self)?);
        Ok(age::encrypt(&scrypt::Recipient::new(pass.clone()), &plain)?)
    }

    pub fn write_encrypted(path: &Path, bytes: &[u8], create: bool) -> Result<()> {
        let dir = path
            .parent()
            .ok_or_else(|| anyhow::anyhow!("missing wallet directory"))?;
        let mut tmp = tempfile::NamedTempFile::new_in(dir)?;
        tmp.write_all(bytes)?;
        set_owner_only_file(tmp.path())?;
        tmp.as_file().sync_all()?;
        if create {
            tmp.persist_noclobber(path)?;
        } else {
            tmp.persist(path)?;
        }
        set_owner_only_file(path)?;
        fs::File::open(dir)?.sync_all()?;
        Ok(())
    }

    pub fn save(&self, path: &Path, pass: &SecretString, create: bool) -> Result<()> {
        let bytes = self.encrypt_bytes(pass)?;
        Self::write_encrypted(path, &bytes, create)
    }

    pub fn staged_path(path: &Path) -> std::path::PathBuf {
        path.with_extension("age.staged")
    }

    pub fn stage_ownership(
        &self,
        path: &Path,
        pass: &SecretString,
        binding: OwnershipBinding,
    ) -> Result<()> {
        let mut staged = Self {
            development: self.development,
            identity: self.identity.clone(),
            credentials: self.credentials.clone(),
            ownership: Some(binding),
            unprotected: false,
        };
        let bytes = staged.encrypt_bytes(pass)?;
        staged.ownership = None;
        Self::write_encrypted(&Self::staged_path(path), &bytes, false)
    }

    pub fn commit_staged_ownership(path: &Path) -> Result<()> {
        let staged = Self::staged_path(path);
        fs::rename(&staged, path)?;
        set_owner_only_file(path)?;
        if let Some(dir) = path.parent() {
            fs::File::open(dir)?.sync_all()?;
        }
        Ok(())
    }

    pub fn abort_staged_ownership(path: &Path) {
        let _ = fs::remove_file(Self::staged_path(path));
    }

    pub fn insert(&mut self, id: String, mut value: Credential) -> Result<()> {
        ensure!(
            !id.is_empty()
                && id.len() <= 80
                && id
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
                && !self.credentials.contains_key(&id),
            "invalid or duplicate credential handle"
        );
        value.validate()?;
        if let Some(network) = value.network_mut() {
            network.initialize()?;
        }
        self.credentials.insert(id, value);
        Ok(())
    }
}

pub fn read_pass(path: Option<&Path>) -> Result<SecretString> {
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
    checked_pass(&text)
}

/// Accept a passphrase over a dedicated pipe from a local launcher.
pub fn read_pass_pipe() -> Result<SecretString> {
    use std::io::{IsTerminal, Read};
    let input = std::io::stdin();
    ensure!(!input.is_terminal(), "passphrase pipe required");
    let mut text = Zeroizing::new(String::new());
    input.lock().take(4097).read_to_string(&mut text)?;
    ensure!(text.len() <= 4096, "passphrase too long");
    checked_pass(&text)
}

fn checked_pass(text: &str) -> Result<SecretString> {
    let phrase = text.trim_end_matches(['\r', '\n']);
    ensure!(
        phrase.len() >= 15,
        "use a passphrase of at least 15 characters"
    );
    Ok(SecretString::from(phrase.to_owned()))
}

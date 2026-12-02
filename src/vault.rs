use age::{scrypt, secrecy::SecretString};
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, fs, io::Write, path::Path};
use zeroize::Zeroizing;

#[derive(Serialize, Deserialize, Clone)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum Credential {
    Github {
        token: String,
    },
    S3 {
        region: String,
        endpoint: String,
        access_key: String,
        secret_key: String,
    },
}
#[derive(Serialize, Deserialize, Default)]
pub struct Vault {
    pub identity: Option<crate::identity::LocalIdentity>,
    pub credentials: BTreeMap<String, Credential>,
}
impl Vault {
    pub fn open(path: &Path, pass: &SecretString) -> Result<Self> {
        let bytes = fs::read(path)?;
        let plain = Zeroizing::new(age::decrypt(&scrypt::Identity::new(pass.clone()), &bytes)?);
        Ok(serde_json::from_slice(&plain)?)
    }
    pub fn save(&self, path: &Path, pass: &SecretString, create: bool) -> Result<()> {
        let dir = path
            .parent()
            .ok_or_else(|| anyhow::anyhow!("missing wallet directory"))?;
        let plain = Zeroizing::new(serde_json::to_vec(self)?);
        let bytes = age::encrypt(&scrypt::Recipient::new(pass.clone()), &plain)?;
        let mut tmp = tempfile::NamedTempFile::new_in(dir)?;
        tmp.write_all(&bytes)?;
        tmp.as_file().sync_all()?;
        if create {
            tmp.persist_noclobber(path)?;
        } else {
            tmp.persist(path)?;
        }
        fs::File::open(dir)?.sync_all()?;
        Ok(())
    }
    pub fn insert(&mut self, id: String, value: Credential) -> Result<()> {
        ensure!(
            !id.is_empty() && id.len() <= 80 && !self.credentials.contains_key(&id),
            "invalid or duplicate credential handle"
        );
        self.credentials.insert(id, value);
        Ok(())
    }
}

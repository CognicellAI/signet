//! Custodians dispatch approved operations by handle. Agent-facing code never receives a provider secret.
use crate::{
    providers::{COMMENT, GET, Operation},
    vault::{Credential, Vault},
};
use age::secrecy::SecretString;
use anyhow::{Context, Result};
use async_trait::async_trait;
use serde_json::Value;
use std::{collections::BTreeMap, path::PathBuf};
use tokio::sync::Mutex;

#[async_trait]
pub trait CustodyBackend: Send + Sync {
    /// Owner-visible account handles and their supported operation.
    async fn accounts(&self) -> BTreeMap<String, String>;
    async fn connect(&self, handle: String, credential: Credential) -> Result<()>;
    async fn use_credential(
        &self,
        handle: &str,
        operation: &Operation,
        remaining_seconds: u64,
    ) -> Result<Value>;
}

pub struct LocalCustody {
    path: PathBuf,
    passphrase: SecretString,
    vault: Mutex<Vault>,
}
impl LocalCustody {
    pub fn new(path: PathBuf, passphrase: SecretString, vault: Vault) -> Self {
        Self {
            path,
            passphrase,
            vault: Mutex::new(vault),
        }
    }
}
#[async_trait]
impl CustodyBackend for LocalCustody {
    async fn accounts(&self) -> BTreeMap<String, String> {
        self.vault
            .lock()
            .await
            .credentials
            .iter()
            .map(|(id, c)| {
                let operation = match c {
                    Credential::Github { .. } => COMMENT,
                    Credential::S3 { .. } => GET,
                };
                (id.clone(), operation.to_owned())
            })
            .collect()
    }
    async fn connect(&self, handle: String, credential: Credential) -> Result<()> {
        let mut vault = self.vault.lock().await;
        vault.insert(handle.clone(), credential)?;
        let saved = vault.save(&self.path, &self.passphrase, false);
        if saved.is_err() {
            vault.credentials.remove(&handle);
        }
        saved
    }
    async fn use_credential(
        &self,
        handle: &str,
        operation: &Operation,
        remaining_seconds: u64,
    ) -> Result<Value> {
        let credential = self
            .vault
            .lock()
            .await
            .credentials
            .get(handle)
            .cloned()
            .context("credential unavailable")?;
        operation.execute(&credential, remaining_seconds).await
    }
}

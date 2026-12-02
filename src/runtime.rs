use crate::{
    custody::{CustodyBackend, LocalCustody},
    identity::{self, Intent},
    policy::PolicyStore,
    providers,
    vault::Vault,
};
use age::secrecy::SecretString;
use anyhow::{Result, anyhow, ensure};
use serde_json::Value;
use std::{
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use tokio::sync::Mutex;

pub struct Runtime {
    pub store: PolicyStore,
    pub custody: Arc<dyn CustodyBackend>,
    pub public_history: String,
    pub history_dir: Option<PathBuf>,
    pub owner_token: String,
    pub session: String,
    pub csrf: String,
    pub dispatch: Mutex<()>,
}

impl Runtime {
    pub async fn history(&self, did: &str) -> Result<String> {
        if let Some(dir) = &self.history_dir {
            let name = identity_filename(did);
            let path = dir.join(name);
            if path.try_exists()? {
                ensure!(
                    std::fs::metadata(&path)?.len() <= 1_048_576,
                    "history too large"
                );
                return Ok(tokio::fs::read_to_string(path).await?);
            }
        }
        identity::fetch_history(did).await
    }
    pub async fn invoke(&self, token: &str, name: &str, args: Value) -> Result<Value> {
        let (header, intent) = identity::inspect::<Intent>(token)?;
        intent.check(&self.store.wallet, name, &args, identity::now())?;
        let (hist, refreshed) = self.store.pinned(&intent.iss).await?;
        let age = identity::now() - refreshed;
        if age >= 300
            || (age >= 10 && identity::verify(token, &header, "signet-intent+jwt", &hist).is_err())
        {
            let raw = self.history(&intent.iss).await?;
            self.store.refresh(&intent.iss, &raw).await?;
        }
        let action = self.store.authorize(token, name, &args).await?;
        if action.pending {
            loop {
                let state: String = sqlx::query_scalar("SELECT state FROM attempts WHERE id=?")
                    .bind(&action.id)
                    .fetch_one(&self.store.pool)
                    .await?;
                if state == "ready" {
                    break;
                }
                ensure!(
                    state == "pending" && identity::now() < intent.exp,
                    "approval unavailable"
                );
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
        }
        let _guard = self.dispatch.lock().await;
        let remaining = self.store.claim(&action.id).await?;
        let result = self
            .custody
            .use_credential(&action.credential, &action.op, remaining)
            .await;
        let outcome = if result.is_err() {
            "uncertain"
        } else if name == providers::GET {
            "capability_issued"
        } else {
            "executed"
        };
        let status = if name == providers::COMMENT {
            match &result {
                Ok(_) => Some(201),
                Err(e) => e.downcast_ref::<providers::ProviderStatus>().map(|e| e.0),
            }
        } else {
            None
        };
        self.store.finish(&action.id, outcome, status).await?;
        result
    }
}
pub fn identity_filename(did: &str) -> String {
    use sha2::{Digest, Sha256};
    format!("{:x}.jsonl", Sha256::digest(did.as_bytes()))
}
pub async fn open(
    dir: &Path,
    pass: SecretString,
    history_dir: Option<PathBuf>,
) -> Result<Arc<Runtime>> {
    let vault = Vault::open(&dir.join("wallet.age"), &pass)?;
    let identity = vault
        .identity
        .as_ref()
        .ok_or_else(|| anyhow!("wallet identity missing"))?;
    let public_history = identity.history.clone();
    let store = PolicyStore::open(&dir.join("policy.sqlite"), identity.did.clone()).await?;
    sqlx::query("UPDATE attempts SET state=CASE WHEN state='dispatching' THEN 'uncertain' ELSE 'interrupted' END,pending_args=NULL WHERE state IN ('pending','ready','dispatching')").execute(&store.pool).await?;
    Ok(Arc::new(Runtime {
        store,
        public_history,
        custody: Arc::new(LocalCustody::new(dir.join("wallet.age"), pass, vault)),
        history_dir,
        owner_token: identity::nonce(),
        session: identity::nonce(),
        csrf: identity::nonce(),
        dispatch: Mutex::new(()),
    }))
}

//! Single-owner offline transfer (`backup` & planned `handoff`, ADR-0004 / ADR-0007).
//! Source and destination must never serve concurrently.

use crate::{
    identity,
    policy::{PolicyStore, SqlitePolicyStore},
    vault::{Vault, ensure_owner_only_dir, set_owner_only_file},
};
use age::{scrypt, secrecy::SecretString};
use anyhow::{Context, Result, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize};
use sqlx::{ConnectOptions as _, Connection as _, SqlitePool};
use std::{fs, io::Write, path::Path};
use zeroize::Zeroizing;

const LIMIT: u64 = 64 * 1024 * 1024;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Bundle {
    version: u8,
    kind: String,
    wallet: String,
    wallet_scid: String,
    policy_sqlite: String,
    wallet_age: String,
}

pub fn private_write(path: &Path, data: &[u8], replace: bool) -> Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let mut f = tempfile::NamedTempFile::new_in(parent)?;
    f.write_all(data)?;
    set_owner_only_file(f.path())?;
    f.as_file().sync_all()?;
    if replace {
        f.persist(path)?;
    } else {
        f.persist_noclobber(path)?;
    }
    set_owner_only_file(path)?;
    fs::File::open(parent)?.sync_all()?;
    Ok(())
}

pub fn lock(dir: &Path) -> Result<fs::File> {
    ensure_owner_only_dir(dir)?;
    let lock_path = dir.join("instance.lock");
    let lock = fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(&lock_path)?;
    set_owner_only_file(&lock_path)?;
    lock.try_lock()
        .context("stop the running wallet before opening a second instance")?;
    Ok(lock)
}

pub fn active(dir: &Path) -> Result<()> {
    ensure_owner_only_dir(dir)?;
    ensure!(
        !dir.join("handed-off").try_exists()?,
        "this wallet was handed off"
    );
    Ok(())
}

async fn check(pool: &SqlitePool) -> Result<()> {
    let result: Vec<String> = sqlx::query_scalar("PRAGMA integrity_check")
        .fetch_all(pool)
        .await?;
    ensure!(result == ["ok"], "invalid policy database");
    ensure!(
        sqlx::query("PRAGMA foreign_key_check")
            .fetch_optional(pool)
            .await?
            .is_none(),
        "inconsistent policy database"
    );
    Ok(())
}

pub async fn export(dir: &Path, output: &Path, pass: &SecretString, handoff: bool) -> Result<()> {
    let _lock = lock(dir)?;
    active(dir)?;
    ensure!(!output.try_exists()?, "output already exists");
    let audit_vault = Vault::open(&dir.join("wallet.age"), pass)?;
    let key = audit_vault.identity.as_ref().context("missing identity")?;
    let scid = key.scid()?;
    let store = SqlitePolicyStore::open(
        &dir.join("policy.sqlite"),
        key.did.clone(),
        scid.clone(),
        None,
    )
    .await?;
    crate::runtime::verify_ownership_binding(dir, &store, &audit_vault).await?;
    check(&store.pool).await?;
    store.validate_policy_restore().await?;
    let temp = tempfile::tempdir_in(dir)?;
    let db = temp.path().join("snapshot.sqlite");
    sqlx::query("VACUUM INTO ?")
        .bind(db.to_str().context("invalid snapshot path")?)
        .execute(&store.pool)
        .await?;
    set_owner_only_file(&db)?;
    store.pool.close().await;
    // Sanitize only the offline copy. Repack it so even free SQLite pages
    // cannot carry transport verifiers or active review challenges.
    let mut snapshot = sqlx::sqlite::SqliteConnectOptions::new()
        .filename(&db)
        .connect()
        .await?;
    crate::policy::bridge::forget_installation(&mut snapshot).await?;
    let db = temp.path().join("portable.sqlite");
    sqlx::query("VACUUM INTO ?")
        .bind(db.to_str().context("invalid bundle path")?)
        .execute(&mut snapshot)
        .await?;
    snapshot.close().await?;
    set_owner_only_file(&db)?;
    ensure!(
        fs::metadata(&db)?.len() + fs::metadata(dir.join("wallet.age"))?.len() < LIMIT / 2,
        "wallet exceeds v3 bundle size limit"
    );
    let wallet_did = key.did.clone();
    let wallet_scid = scid.clone();
    let bundle = Bundle {
        version: 4,
        kind: if handoff { "handoff" } else { "backup" }.into(),
        wallet: key.did.clone(),
        wallet_scid: scid,
        policy_sqlite: STANDARD.encode(fs::read(db)?),
        wallet_age: STANDARD.encode(fs::read(dir.join("wallet.age"))?),
    };
    let plain = Zeroizing::new(serde_json::to_vec(&bundle)?);
    let pass_clone = pass.clone();
    let encrypted = tokio::task::spawn_blocking(move || {
        age::encrypt(&scrypt::Recipient::new(pass_clone), &plain)
    })
    .await??;

    // Publish a handoff only after the source is durably fenced.
    if handoff {
        private_write(&dir.join("handed-off"), &encrypted, false)?;
    }
    private_write(output, &encrypted, false)?;
    crate::telemetry::emit_portability_event(
        std::sync::Arc::new(crate::custody::LocalCustody::new(
            dir.join("wallet.age"),
            pass.clone(),
            audit_vault,
        )),
        wallet_did,
        wallet_scid,
        "signet.portability.export",
        if handoff {
            "wallet.exported_handoff"
        } else {
            "wallet.exported_backup"
        },
        None,
        None,
        None,
    )
    .await;
    Ok(())
}

pub async fn restore(dir: &Path, input: &Path, pass: &SecretString, resume: bool) -> Result<()> {
    ensure!(
        !dir.try_exists()?,
        "restore requires a new wallet directory"
    );
    ensure!(fs::metadata(input)?.len() <= LIMIT, "oversized transfer");
    let cipher = fs::read(input)?;
    let pass_clone = pass.clone();
    let plain = tokio::task::spawn_blocking(move || {
        age::decrypt(&scrypt::Identity::new(pass_clone), &cipher).map(Zeroizing::new)
    })
    .await??;
    let b: Bundle = serde_json::from_slice(&plain)?;
    ensure!(
        b.version == 4 && matches!(b.kind.as_str(), "backup" | "handoff"),
        "unsupported transfer format"
    );
    ensure!(
        !resume || b.kind == "handoff",
        "active grants require a planned handoff"
    );
    let parent = dir
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let tmp = tempfile::tempdir_in(parent)?;
    let path = tmp.path();
    private_write(
        &path.join("wallet.age"),
        &STANDARD.decode(b.wallet_age)?,
        false,
    )?;
    let mut audit_vault = Vault::open(&path.join("wallet.age"), pass)?;
    // Approval is local to the source network. Rotate even pending reviews.
    let mut changed = false;
    for credential in audit_vault.credentials.values_mut() {
        if let Some(network) = credential.network_mut() {
            network.reset(false);
            credential.validate()?;
            changed = true;
        }
    }
    if changed {
        audit_vault.save(&path.join("wallet.age"), pass, false)?;
    }
    let key = audit_vault.identity.as_ref().context("missing identity")?;
    ensure!(key.did == b.wallet, "bundle identity mismatch");
    let hist = identity::validate_history(&key.did, &key.history)?;
    ensure!(hist.scid == b.wallet_scid, "bundle SCID mismatch");
    private_write(&path.join("did.jsonl"), key.history.as_bytes(), false)?;
    private_write(
        &path.join("policy.sqlite"),
        &STANDARD.decode(b.policy_sqlite)?,
        false,
    )?;
    let wallet_did = key.did.clone();
    let wallet_scid = hist.scid.clone();
    let store = SqlitePolicyStore::open(
        &path.join("policy.sqlite"),
        key.did.clone(),
        hist.scid,
        None,
    )
    .await?;
    crate::runtime::verify_ownership_binding(path, &store, &audit_vault).await?;
    check(&store.pool).await?;
    store.restore_manifests().await?;
    store.validate_policy_restore().await?;
    let remote = store.settings().await?.authorization.authzen;
    if let Some(remote) = &remote
        && let Some(handle) = &remote.credential_handle
    {
        let credential = audit_vault
            .credentials
            .get(handle)
            .context("missing AuthZEN credential")?;
        credential.validate()?;
        ensure!(
            matches!(credential,crate::vault::Credential::HttpAuth{provider,origin,auth,network:None}
                if provider=="authzen" && auth.kind()=="bearer" &&
                crate::http_auth::https_url(origin)?.origin()==remote.pdp_url.origin()),
            "invalid AuthZEN credential binding"
        );
    }
    let custody = std::sync::Arc::new(crate::custody::LocalCustody::new(
        dir.join("wallet.age"),
        pass.clone(),
        audit_vault,
    ));
    if let Some(remote) = &remote {
        crate::pdp::reconnect_authzen(
            remote,
            &crate::providers::EgressClient::hardened()?,
            custody.as_ref(),
        )
        .await?;
    }
    let now = identity::now();
    let mut tx = store.pool.begin_with("BEGIN IMMEDIATE").await?;
    crate::policy::bridge::forget_installation(&mut tx).await?;
    sqlx::query("UPDATE agents SET refreshed=0")
        .execute(&mut *tx)
        .await?;
    sqlx::query(
        "UPDATE tasks SET state='TASK_STATE_FAILED', error='outcome_unknown', updated_at=?1
         WHERE state='TASK_STATE_WORKING'",
    )
    .bind(now)
    .execute(&mut *tx)
    .await?;
    sqlx::query(
        "UPDATE tasks SET state='TASK_STATE_CANCELED', error='interrupted', updated_at=?1
         WHERE state='TASK_STATE_AUTH_REQUIRED'",
    )
    .bind(now)
    .execute(&mut *tx)
    .await?;
    sqlx::query("UPDATE tasks SET decision_json=NULL,normalized_args=NULL,caller_kid=NULL")
        .execute(&mut *tx)
        .await?;
    crate::policy::pdp_store::bump_policy_revision(&mut tx).await?;
    if !resume {
        sqlx::query("DELETE FROM operation_listings")
            .execute(&mut *tx)
            .await?;
        sqlx::query(
            "UPDATE grants SET revoked=1, version=version+1, updated_at=?1 WHERE revoked=0",
        )
        .bind(now)
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await?;

    let final_db = path.join("restored.sqlite");
    sqlx::query("VACUUM INTO ?")
        .bind(final_db.to_str().context("invalid restore path")?)
        .execute(&store.pool)
        .await?;
    set_owner_only_file(&final_db)?;
    store.pool.close().await;

    let mut new_dir = fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        new_dir.mode(0o700);
    }
    new_dir.create(dir)?;
    let _lock = lock(dir)?;
    fs::rename(&final_db, dir.join("policy.sqlite"))?;
    set_owner_only_file(&dir.join("policy.sqlite"))?;
    if path.join("manifests").exists() {
        fs::rename(path.join("manifests"), dir.join("manifests"))?;
    }
    for name in ["did.jsonl", "wallet.age"] {
        fs::rename(path.join(name), dir.join(name))?;
        set_owner_only_file(&dir.join(name))?;
    }
    fs::File::open(dir)?.sync_all()?;
    fs::File::open(parent)?.sync_all()?;
    crate::telemetry::emit_portability_event(
        custody,
        wallet_did,
        wallet_scid,
        "signet.portability.restore",
        if resume {
            "wallet.restored_handoff"
        } else {
            "wallet.restored_backup"
        },
        None,
        None,
        None,
    )
    .await;
    Ok(())
}

//! Reviewed connector manifests. SQLite carries the portable copy and the grant pin.
use crate::{
    policy::{PolicyDenied, SqlitePolicyStore},
    providers::{CapabilityAdapter, CapabilityRegistry, declarative::DeclarativeAdapter},
    transfer::private_write,
    vault::ensure_owner_only_dir,
};
use anyhow::{Context, Result, ensure};
use sqlx::Row;
use std::fs;

impl SqlitePolicyStore {
    fn manifest_file(&self, digest: &str) -> Result<std::path::PathBuf> {
        ensure!(
            digest.len() == 64 && digest.bytes().all(|b| b.is_ascii_hexdigit()),
            "manifest_drift"
        );
        Ok(self.manifest_dir.join(format!("{digest}.json")))
    }

    fn read_manifest(&self, op: &str, digest: &str) -> Result<DeclarativeAdapter> {
        ensure!(
            fs::symlink_metadata(&self.manifest_dir)?.is_dir(),
            "manifest_drift"
        );
        let file = self.manifest_file(digest)?;
        let meta = fs::symlink_metadata(&file).context("manifest_drift")?;
        ensure!(meta.is_file() && meta.len() <= 128 * 1024, "manifest_drift");
        ensure_owner_only_dir(&self.manifest_dir)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            ensure!(
                meta.permissions().mode() & 0o077 == 0,
                "manifest permissions"
            );
        }
        let adapter = DeclarativeAdapter::parse(&fs::read(file)?).context("manifest_drift")?;
        ensure!(
            adapter.operation() == op && adapter.manifest_digest() == Some(digest),
            "manifest_drift"
        );
        Ok(adapter)
    }

    fn write_manifest(&self, digest: &str, raw: &[u8]) -> Result<()> {
        let mut dir = fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            dir.mode(0o700);
        }
        if !self.manifest_dir.exists() {
            dir.create(&self.manifest_dir)?;
        }
        ensure!(
            fs::symlink_metadata(&self.manifest_dir)?.is_dir(),
            "invalid manifest directory"
        );
        ensure_owner_only_dir(&self.manifest_dir)?;
        let file = self.manifest_file(digest)?;
        if !file.exists() {
            private_write(&file, raw, false)?;
        }
        Ok(())
    }

    pub async fn install_manifest(&self, raw: &[u8]) -> Result<String> {
        let a = DeclarativeAdapter::parse(raw)?;
        let op = a.operation();
        let digest = a.manifest_digest().expect("declarative manifest digest");
        ensure!(op != "s3.presign.get.v1", "reserved native operation");
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let existing: Option<String> =
            sqlx::query_scalar("SELECT manifest_sha256 FROM manifests WHERE operation=?")
                .bind(op)
                .fetch_optional(&mut *tx)
                .await?;
        if let Some(existing) = existing {
            ensure!(
                existing == digest,
                "operation already pinned; choose a new operation version"
            );
            self.read_manifest(op, digest)?;
        } else {
            let active:i64=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM grants WHERE op=?1 AND revoked=0 AND expires_at>unixepoch() UNION ALL SELECT 1 FROM tasks WHERE op=?1 AND state IN ('TASK_STATE_AUTH_REQUIRED','TASK_STATE_WORKING'))").bind(op).fetch_one(&mut *tx).await?;
            ensure!(active == 0, "operation has active grants or pending tasks");
            self.write_manifest(digest, raw)?;
            self.read_manifest(op, digest)?;
            sqlx::query(
                "INSERT INTO manifests(operation,version,manifest_sha256,document) VALUES(?,?,?,?)",
            )
            .bind(op)
            .bind(a.version())
            .bind(digest)
            .bind(raw)
            .execute(&mut *tx)
            .await?;
        }
        tx.commit().await?;
        Ok(digest.to_owned())
    }

    pub async fn capability_registry(&self) -> Result<CapabilityRegistry> {
        let mut registry = CapabilityRegistry::default_registry();
        for row in sqlx::query("SELECT operation,version,manifest_sha256,document FROM manifests")
            .fetch_all(&self.pool)
            .await?
        {
            let a =
                self.read_manifest(row.try_get("operation")?, row.try_get("manifest_sha256")?)?;
            ensure!(
                a.version() == row.try_get::<u32, _>("version")?,
                "manifest_drift"
            );
            let portable = DeclarativeAdapter::parse(row.try_get::<&[u8], _>("document")?)
                .context("manifest_drift")?;
            ensure!(
                portable.manifest_digest() == a.manifest_digest(),
                "manifest_drift"
            );
            registry.register_manifest(a);
        }
        Ok(registry)
    }

    pub(crate) async fn restore_manifests(&self) -> Result<()> {
        for row in sqlx::query("SELECT operation,manifest_sha256,document FROM manifests")
            .fetch_all(&self.pool)
            .await?
        {
            let raw: Vec<u8> = row.try_get("document")?;
            let a = DeclarativeAdapter::parse(&raw)?;
            let digest: &str = row.try_get("manifest_sha256")?;
            ensure!(
                a.operation() == row.try_get::<&str, _>("operation")?
                    && a.manifest_digest() == Some(digest),
                "manifest_drift"
            );
            self.write_manifest(digest, &raw)?;
        }
        self.capability_registry().await?;
        Ok(())
    }

    pub(crate) async fn verify_pin(
        &self,
        tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
        op: &str,
        active: Option<&str>,
        grant: Option<&str>,
    ) -> Result<()> {
        let drift = || PolicyDenied("manifest_drift".into());
        if active != grant {
            return Err(drift().into());
        }
        let saved: Option<String> =
            sqlx::query_scalar("SELECT manifest_sha256 FROM manifests WHERE operation=?")
                .bind(op)
                .fetch_optional(&mut **tx)
                .await?;
        if saved.as_deref() != active {
            return Err(drift().into());
        }
        if let Some(pin) = active {
            self.read_manifest(op, pin).map_err(|_| drift())?;
        }
        Ok(())
    }
}

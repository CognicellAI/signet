//! Reviewed operation manifests. SQLite carries the portable copy and the grant pin.
use crate::{
    packs::InstallConflict,
    policy::{PolicyDenied, SqlitePolicyStore},
    providers::{CapabilityAdapter, CapabilityRegistry, declarative::DeclarativeAdapter},
    transfer::private_write,
    vault::ensure_owner_only_dir,
};
use anyhow::{Context, Result, ensure};
use sqlx::Row;
use std::fs;

// Only for unadmitted standalone/legacy documents. Admitted packs publish the
// complete schema without filtering out constraints at discovery time.
fn has_choices(schema: &serde_json::Value) -> bool {
    schema.get("enum").is_some()
        || schema.get("items").is_some_and(has_choices)
        || schema["properties"]
            .as_object()
            .is_some_and(|p| p.values().any(has_choices))
}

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
        let adapter = DeclarativeAdapter::parse(raw)?;
        let digest = adapter.manifest_digest().unwrap().to_string();
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        ensure!(
            Self::read_binding(&mut tx).await?.is_none(),
            "protected wallets require signed pack installation"
        );
        if self.check_install(&mut tx, &adapter).await? {
            self.check_capacity(&mut tx, 1).await?;
            self.insert_manifest(&mut tx, &adapter, raw).await?;
        }
        tx.commit().await?;
        Ok(digest)
    }

    async fn check_capacity(
        &self,
        tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
        added: i64,
    ) -> Result<()> {
        let count: i64 = sqlx::query_scalar("SELECT count(*) FROM manifests")
            .fetch_one(&mut **tx)
            .await?;
        ensure!(
            added == 0 || count + added <= crate::packs::MAX_MANIFESTS,
            "wallet manifest limit reached"
        );
        Ok(())
    }

    async fn check_install(
        &self,
        tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
        a: &DeclarativeAdapter,
    ) -> Result<bool> {
        let op = a.operation();
        let digest = a.manifest_digest().unwrap();
        let existing: Option<String> =
            sqlx::query_scalar("SELECT manifest_sha256 FROM manifests WHERE operation=?")
                .bind(op)
                .fetch_optional(&mut **tx)
                .await?;
        if let Some(old) = existing {
            ensure!(
                old == digest,
                InstallConflict(format!(
                    "{op} already pinned; choose a new operation version"
                ))
            );
            self.read_manifest(op, digest)?;
            return Ok(false);
        }
        let active:i64=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM grants WHERE op=?1 AND revoked=0 AND (expires_at IS NULL OR expires_at>unixepoch()) UNION ALL SELECT 1 FROM tasks WHERE op=?1 AND state IN ('TASK_STATE_AUTH_REQUIRED','TASK_STATE_WORKING'))").bind(op).fetch_one(&mut **tx).await?;
        ensure!(
            active == 0,
            InstallConflict(format!("{op} has active grants or pending tasks"))
        );
        Ok(true)
    }

    async fn insert_manifest(
        &self,
        tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
        a: &DeclarativeAdapter,
        raw: &[u8],
    ) -> Result<()> {
        let digest = a.manifest_digest().unwrap();
        self.write_manifest(digest, raw)?;
        self.read_manifest(a.operation(), digest)?;
        sqlx::query(
            "INSERT INTO manifests(operation,version,manifest_sha256,document) VALUES(?,?,?,?)",
        )
        .bind(a.operation())
        .bind(a.version())
        .bind(digest)
        .bind(raw)
        .execute(&mut **tx)
        .await?;
        Ok(())
    }

    pub async fn list_packs(&self) -> Result<Vec<serde_json::Value>> {
        let mut result = Vec::new();
        for row in sqlx::query("SELECT * FROM manifest_packs ORDER BY pack_id")
            .fetch_all(&self.pool)
            .await?
        {
            result.push(serde_json::json!({"pack_id":row.get::<String,_>("pack_id"),"version":row.get::<i64,_>("version"),
                "publisher_did":row.get::<Option<String>,_>("publisher_did"),"pack_sha256":row.get::<String,_>("pack_sha256"),
                "operations":serde_json::from_str::<Vec<String>>(row.get("operations"))?}));
        }
        Ok(result)
    }

    /// A live install starts with the active snapshot. Build its successor before committing.
    pub async fn install_pack(
        &self,
        pack: crate::packs::VerifiedPack,
        live: Option<CapabilityRegistry>,
    ) -> Result<(crate::packs::Receipt, CapabilityRegistry)> {
        self.install_pack_tx(pack, live, None).await
    }

    pub(crate) async fn install_pack_consented(
        &self,
        pack: crate::packs::VerifiedPack,
        live: Option<CapabilityRegistry>,
        pending: Option<&crate::decisions::PendingAdminConsent>,
        _consent: &crate::decisions::OwnerConsent,
    ) -> Result<(crate::packs::Receipt, CapabilityRegistry)> {
        self.install_pack_tx(pack, live, pending).await
    }

    async fn install_pack_tx(
        &self,
        pack: crate::packs::VerifiedPack,
        live: Option<CapabilityRegistry>,
        pending: Option<&crate::decisions::PendingAdminConsent>,
    ) -> Result<(crate::packs::Receipt, CapabilityRegistry)> {
        let live_install = live.is_some();
        let mut registry = match live {
            Some(r) => r,
            None => self.capability_registry().await?,
        };
        let r = pack.receipt;
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let binding = Self::read_binding(&mut tx).await?;
        if let Some(expected) = self.sealed_owner.get() {
            ensure!(expected == &binding, "ownership state mismatch");
        }
        ensure!(
            binding.is_some() == pending.is_some(),
            "owner consent required"
        );
        if let Some(pending) = pending {
            crate::decisions::consume_admin_tx(&mut tx, pending).await?;
        }
        if let Some(old) = sqlx::query(
            "SELECT version,publisher_did,pack_sha256 FROM manifest_packs WHERE pack_id=?",
        )
        .bind(&r.pack_id)
        .fetch_optional(&mut *tx)
        .await?
        {
            let version = old.get::<u32, _>("version");
            ensure!(
                r.publisher_did == old.get::<Option<String>, _>("publisher_did")
                    && (r.version > version
                        || r.version == version
                            && r.pack_sha256 == old.get::<String, _>("pack_sha256")),
                InstallConflict(format!(
                    "{} has a conflicting publisher or version",
                    r.pack_id
                ))
            );
        } else {
            let count: i64 = sqlx::query_scalar("SELECT count(*) FROM manifest_packs")
                .fetch_one(&mut *tx)
                .await?;
            ensure!(
                count < crate::packs::MAX_MANIFESTS,
                "wallet pack limit reached"
            );
        }
        let mut admitted = Vec::new();
        let mut additions = 0;
        let mut operations = Vec::new();
        for raw in pack.manifests {
            let adapter = DeclarativeAdapter::parse(&raw)?;
            operations.push(adapter.operation().to_owned());
            if self.check_install(&mut tx, &adapter).await? {
                ensure!(
                    !live_install || registry.get(adapter.operation()).is_err(),
                    InstallConflict(format!(
                        "live install cannot replace {}",
                        adapter.operation()
                    ))
                );
                additions += 1;
                admitted.push((adapter, Some(raw)));
            } else {
                admitted.push((adapter, None));
            }
        }
        self.check_capacity(&mut tx, additions).await?;
        for (adapter, raw) in admitted {
            if let Some(raw) = raw {
                self.insert_manifest(&mut tx, &adapter, &raw).await?;
            }
            sqlx::query(
                "INSERT OR REPLACE INTO pack_disclosures(operation,manifest_sha256) VALUES(?,?)",
            )
            .bind(adapter.operation())
            .bind(adapter.manifest_digest())
            .execute(&mut *tx)
            .await?;
            registry.register_manifest(adapter);
        }
        sqlx::query("INSERT INTO manifest_packs(pack_id,version,publisher_did,pack_sha256,operations) VALUES(?,?,?,?,?)
            ON CONFLICT(pack_id) DO UPDATE SET version=excluded.version,pack_sha256=excluded.pack_sha256,operations=excluded.operations")
            .bind(&r.pack_id).bind(r.version).bind(&r.publisher_did).bind(&r.pack_sha256)
            .bind(serde_json::to_string(&operations)?).execute(&mut *tx).await?;
        sqlx::query("INSERT OR REPLACE INTO settings(key,value) VALUES('owner_change_sequence',?)")
            .bind(crate::identity::nonce())
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok((r, registry))
    }

    pub async fn capability_registry(&self) -> Result<CapabilityRegistry> {
        let mut registry = CapabilityRegistry::default_registry();
        for row in sqlx::query("SELECT m.*, d.manifest_sha256 IS NOT NULL AS admitted FROM manifests m LEFT JOIN pack_disclosures d USING(operation,manifest_sha256)")
            .fetch_all(&self.pool)
            .await?
        {
            let mut a =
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
            // A legacy grant must never silently reveal previously hidden literals.
            if !row.try_get::<bool,_>("admitted")? {
                a.discovery_eligible &= !has_choices(&a.input_schema());
            }
            registry.register_manifest(a);
        }
        crate::pdp::schema::registry_schema(&registry)?;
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

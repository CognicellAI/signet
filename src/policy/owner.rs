//! Owner-authority invariant (Proposal 34). A protected wallet requires a fresh
//! Owner Key signature for every state transition that creates, expands, redirects
//! or transfers delegated authority. The local session token can only read state,
//! prepare and simulate drafts, and trigger immediate authority reduction.
use super::*;
use crate::decisions::Approver;
use crate::vault::OwnershipBinding;

pub(crate) const OWNER_ROW: &str = "owner_key";

impl SqlitePolicyStore {
    pub(crate) async fn ownership_get(&self, key: &str) -> Result<Option<String>> {
        sqlx::query_scalar::<_, String>("SELECT value FROM ownership WHERE key=?")
            .bind(key)
            .fetch_optional(&self.pool)
            .await
            .map_err(Into::into)
    }

    pub(crate) async fn protected(&self) -> Result<bool> {
        Ok(self.ownership_get("protected").await?.as_deref() == Some("1"))
    }

    /// Monotonic ownership generation. Zero on an unprotected wallet.
    pub(crate) async fn generation(&self) -> Result<i64> {
        Ok(self
            .ownership_get("generation")
            .await?
            .and_then(|v| v.parse().ok())
            .unwrap_or(0))
    }

    pub(crate) async fn owner_key(&self) -> Result<Option<Approver>> {
        let Some(json) = self.ownership_get(OWNER_ROW).await? else {
            return Ok(None);
        };
        Ok(Some(serde_json::from_str(&json)?))
    }

    fn binding(owner_json: &str, generation: i64) -> OwnershipBinding {
        OwnershipBinding {
            protected: true,
            owner_key_sha256: identity::sha256_hex(owner_json.as_bytes()),
            generation,
        }
    }

    /// The sealed vault binding an offline or runtime writer must match.
    pub(crate) async fn ownership_binding(&self) -> Result<Option<OwnershipBinding>> {
        let Some(owner_json) = self.ownership_get(OWNER_ROW).await? else {
            return Ok(None);
        };
        let protected = self.protected().await?;
        ensure!(protected, "owner key present without protected flag");
        Ok(Some(Self::binding(
            &owner_json,
            self.generation().await?,
        )))
    }

    /// Consume a single-use owner consent id. Returns false when the id was
    /// already spent: administrative mutations are never retry-safe.
    pub(crate) async fn consume_owner_nonce(
        &self,
        jti: &str,
        hash: &str,
        expires_at: i64,
    ) -> Result<bool> {
        let now = identity::now();
        let (mut tx, _lease) = self.begin_write().await?;
        sqlx::query("DELETE FROM owner_nonces WHERE expires_at<=?")
            .bind(now)
            .execute(&mut *tx)
            .await?;
        let inserted = sqlx::query(
            "INSERT INTO owner_nonces(jti,envelope_sha256,expires_at) VALUES(?,?,?)
             ON CONFLICT DO NOTHING",
        )
        .bind(jti)
        .bind(hash)
        .bind(expires_at)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(inserted.rows_affected() == 1)
    }

    /// Enroll or replace the Owner Key offline and invalidate every piece of
    /// derived operational authority. Caller owns the single-writer lock.
    pub(crate) async fn protect_owner(&self, key: &Approver) -> Result<i64> {
        key.validate()?;
        ensure!(
            key.approver_id == "owner",
            "owner key must use the reserved owner identity"
        );
        let owner_json = serde_json::to_string(key)?;
        let (mut tx, _lease) = self.begin_write().await?;
        let now = identity::now();
        let generation: i64 = sqlx::query_scalar(
            "SELECT COALESCE((SELECT CAST(value AS INTEGER) FROM ownership WHERE key='generation'),0)+1",
        )
        .fetch_one(&mut *tx)
        .await?;
        for (key, value) in [
            ("protected", "1".to_owned()),
            ("generation", generation.to_string()),
            (OWNER_ROW, owner_json.clone()),
        ] {
            sqlx::query("INSERT INTO ownership(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value")
                .bind(key)
                .bind(value)
                .execute(&mut *tx)
                .await?;
        }
        // Recovery invalidates all derived operational authority.
        sqlx::query("UPDATE grants SET revoked=1,updated_at=? WHERE wallet_scid=? AND revoked=0")
            .bind(now)
            .bind(&self.wallet_scid)
            .execute(&mut *tx)
            .await?;
        sqlx::query("UPDATE approvers SET revoked_at=? WHERE revoked_at IS NULL")
            .bind(now)
            .execute(&mut *tx)
            .await?;
        sqlx::query("UPDATE bridge_tokens SET revoked_at=? WHERE revoked_at IS NULL")
            .bind(now)
            .execute(&mut *tx)
            .await?;
        sqlx::query("DELETE FROM approval_reviews").execute(&mut *tx).await?;
        sqlx::query("DELETE FROM settings WHERE key GLOB 'authorization_challenge:*'")
            .execute(&mut *tx)
            .await?;
        sqlx::query("INSERT OR REPLACE INTO settings(key,value) VALUES('owner_change_sequence',?)")
            .bind(identity::nonce())
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(generation)
    }
}

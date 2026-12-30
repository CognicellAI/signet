//! Owner-authority invariant (Proposal 34). A protected wallet requires a fresh
//! Owner Key signature for every state transition that creates, expands, redirects
//! or transfers delegated authority. The local session token can only read state,
//! prepare and simulate drafts, and trigger immediate authority reduction.
use super::*;
use crate::decisions::{Approver, OWNER_ID, OwnerConsentError};
use crate::vault::OwnershipBinding;

pub(crate) const OWNER_ROW: &str = "owner_key";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RecoveryMode {
    /// Initial enrollment on a fresh wallet (generation must be 0).
    Initial,
    /// Break-glass offline recovery via the vault passphrase: bumps generation
    /// and invalidates every piece of derived operational authority.
    ResetOwner,
}

impl SqlitePolicyStore {
    pub(crate) async fn ownership_get(&self, key: &str) -> Result<Option<String>> {
        sqlx::query_scalar::<_, String>("SELECT value FROM ownership WHERE key=?")
            .bind(key)
            .fetch_optional(&self.pool)
            .await
            .map_err(Into::into)
    }

    pub(crate) async fn protected(&self) -> Result<bool> {
        let binding = self.ownership_binding().await?;
        if let Some(expected) = self.sealed_owner.get() {
            ensure!(expected == &binding, "ownership state mismatch");
        }
        Ok(binding.is_some())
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

    pub(crate) fn binding(owner_json: &str, generation: i64) -> OwnershipBinding {
        OwnershipBinding {
            protected: true,
            owner_key_sha256: identity::sha256_hex(owner_json.as_bytes()),
            owner_key_json: owner_json.to_owned(),
            generation,
        }
    }

    /// The sealed vault binding an offline or runtime writer must match.
    pub(crate) async fn ownership_binding(&self) -> Result<Option<OwnershipBinding>> {
        Self::read_binding(&mut *self.pool.acquire().await?).await
    }

    pub(crate) async fn read_binding(
        db: &mut sqlx::SqliteConnection,
    ) -> Result<Option<OwnershipBinding>> {
        let rows: std::collections::BTreeMap<String, String> =
            sqlx::query_as::<_, (String, String)>("SELECT key,value FROM ownership")
                .fetch_all(db)
                .await?
                .into_iter()
                .collect();
        if rows.is_empty() {
            return Ok(None);
        }
        ensure!(
            rows.get("protected").map(String::as_str) == Some("1"),
            "ownership state mismatch"
        );
        let generation: i64 = rows
            .get("generation")
            .context("missing owner generation")?
            .parse()?;
        ensure!(generation > 0, "invalid owner generation");
        Ok(Some(Self::binding(
            rows.get(OWNER_ROW).context("missing owner key")?,
            generation,
        )))
    }

    /// Deterministic digest of current authoritative state used to bind
    /// `/api/v1/owner/challenge` to the pre-change state.
    pub(crate) async fn owner_state_digest(&self) -> Result<String> {
        let mut tx = self.pool.begin().await?;
        let digest = Self::owner_state_digest_tx(&mut tx, &self.wallet_scid).await?;
        tx.commit().await?;
        Ok(digest)
    }

    pub(crate) async fn owner_state_digest_tx(
        tx: &mut sqlx::SqliteConnection,
        wallet_scid: &str,
    ) -> Result<String> {
        let generation: Option<String> =
            sqlx::query_scalar("SELECT value FROM ownership WHERE key='generation'")
                .fetch_optional(&mut *tx)
                .await?;
        let sequence: Option<String> =
            sqlx::query_scalar("SELECT value FROM settings WHERE key='owner_change_sequence'")
                .fetch_optional(&mut *tx)
                .await?;
        let policy_rev = pdp_store::policy_revision(tx).await?;
        let counts: (i64, i64, i64, i64, i64, i64) = sqlx::query_as(
            "SELECT
                (SELECT COUNT(*) FROM manifest_packs),
                (SELECT COUNT(*) FROM agents WHERE connected=1 AND deactivated=0),
                (SELECT COUNT(*) FROM operation_listings),
                (SELECT COUNT(*) FROM grants WHERE wallet_scid=?1 AND revoked=0),
                (SELECT COUNT(*) FROM approvers WHERE revoked_at IS NULL),
                (SELECT COUNT(*) FROM bridge_tokens WHERE revoked_at IS NULL)",
        )
        .bind(wallet_scid)
        .fetch_one(&mut *tx)
        .await?;
        let settings: Option<String> =
            sqlx::query_scalar("SELECT value FROM settings WHERE key='authorization_settings'")
                .fetch_optional(&mut *tx)
                .await?;
        let public_base: Option<String> =
            sqlx::query_scalar("SELECT value FROM settings WHERE key='public_base_url'")
                .fetch_optional(&mut *tx)
                .await?;
        let visibility: Option<String> =
            sqlx::query_scalar("SELECT value FROM settings WHERE key='agent_card_visibility'")
                .fetch_optional(&mut *tx)
                .await?;
        Ok(identity::sha256_hex(&identity::canonical_json_bytes(
            &json!({
                "generation": generation,
                "sequence": sequence,
                "policy_rev": policy_rev,
                "counts": counts,
                "settings": settings,
                "public_base": public_base,
                "visibility": visibility,
            }),
        )?))
    }

    pub(crate) async fn allocate_owner_challenge(
        &self,
        action: &str,
        input_digest: &str,
    ) -> Result<Value> {
        let (mut tx, _lease) = self.begin_write().await?;
        ensure!(
            sqlx::query_scalar::<_, String>("SELECT value FROM ownership WHERE key='protected'")
                .fetch_optional(&mut *tx)
                .await?
                .as_deref()
                == Some("1"),
            OwnerConsentError::Invalid
        );
        let generation: i64 = sqlx::query_scalar(
            "SELECT CAST(value AS INTEGER) FROM ownership WHERE key='generation'",
        )
        .fetch_one(&mut *tx)
        .await?;
        let prior_state_digest = Self::owner_state_digest_tx(&mut tx, &self.wallet_scid).await?;
        let now = identity::now();
        let challenge = crate::policy::bridge::secret();
        let exp = now + 300;
        let purpose = crate::decisions::OWNER_ADMIN;
        let template = json!({
            "type": purpose,
            "wallet_scid": self.wallet_scid,
            "generation": generation,
            "prior_state_digest": prior_state_digest,
            "action": action,
            "input_digest": input_digest,
            "challenge": challenge,
            "iat": now,
            "exp": exp,
        });
        sqlx::query(
            "DELETE FROM settings WHERE key GLOB 'owner_challenge:*' AND json_extract(value,'$.exp')<=?",
        )
        .bind(now)
        .execute(&mut *tx)
        .await?;
        sqlx::query("INSERT INTO settings(key,value) VALUES(?,?)")
            .bind(format!("owner_challenge:{challenge}"))
            .bind(template.to_string())
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(template)
    }

    /// Offline enrollment, existing-wallet protection, or break-glass recovery.
    /// Caller holds the single-writer lock and stages the sealed vault binding.
    pub(crate) async fn apply_owner_offline(
        &self,
        key: &Approver,
        mode: RecoveryMode,
        generation: i64,
    ) -> Result<(i64, OwnershipBinding, Value)> {
        key.validate_owner()?;
        let owner_json = serde_json::to_string(key)?;
        let (mut tx, _lease) = self.begin_write().await?;
        let now = identity::now();
        let currently_protected =
            sqlx::query_scalar::<_, String>("SELECT value FROM ownership WHERE key='protected'")
                .fetch_optional(&mut *tx)
                .await?
                .as_deref()
                == Some("1");
        let prev_gen: i64 = sqlx::query_scalar(
            "SELECT COALESCE((SELECT CAST(value AS INTEGER) FROM ownership WHERE key='generation'),0)",
        )
        .fetch_one(&mut *tx)
        .await?;

        match mode {
            RecoveryMode::Initial => {
                ensure!(
                    !currently_protected && prev_gen == 0,
                    "wallet is already protected"
                );
            }
            RecoveryMode::ResetOwner => {}
        }

        ensure!(
            generation > prev_gen && generation > 0,
            "ownership generation changed"
        );
        for (k, v) in [
            ("protected", "1".to_owned()),
            ("generation", generation.to_string()),
            (OWNER_ROW, owner_json.clone()),
        ] {
            sqlx::query(
                "INSERT INTO ownership(key,value) VALUES(?,?)
                 ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            )
            .bind(k)
            .bind(v)
            .execute(&mut *tx)
            .await?;
        }

        let report = if mode == RecoveryMode::ResetOwner {
            let exposure: Option<i64> = sqlx::query_scalar(
                "SELECT MAX(artifact_expires_at) FROM tasks
                 WHERE wallet_scid=? AND artifact_expires_at IS NOT NULL AND artifact_expires_at>?",
            )
            .bind(&self.wallet_scid)
            .bind(now)
            .fetch_one(&mut *tx)
            .await?;
            let revoked_grants = sqlx::query(
                "UPDATE grants SET revoked=1,updated_at=? WHERE wallet_scid=? AND revoked=0",
            )
            .bind(now)
            .bind(&self.wallet_scid)
            .execute(&mut *tx)
            .await?
            .rows_affected();
            let revoked_approvers =
                sqlx::query("UPDATE approvers SET revoked_at=? WHERE revoked_at IS NULL")
                    .bind(now)
                    .execute(&mut *tx)
                    .await?
                    .rows_affected();
            let revoked_bridges =
                sqlx::query("UPDATE bridge_tokens SET revoked_at=? WHERE revoked_at IS NULL")
                    .bind(now)
                    .execute(&mut *tx)
                    .await?
                    .rows_affected();
            let canceled_tasks = sqlx::query(
                "UPDATE tasks SET state=?,error='owner_recovered',updated_at=?
                 WHERE wallet_scid=? AND state=?",
            )
            .bind(STATE_CANCELED)
            .bind(now)
            .bind(&self.wallet_scid)
            .bind(STATE_AUTH_REQUIRED)
            .execute(&mut *tx)
            .await?
            .rows_affected();
            let cleared_listings = sqlx::query("DELETE FROM operation_listings")
                .execute(&mut *tx)
                .await?
                .rows_affected();
            sqlx::query("DELETE FROM approval_reviews")
                .execute(&mut *tx)
                .await?;
            sqlx::query(
                "DELETE FROM settings WHERE key GLOB 'authorization_challenge:*' OR key GLOB 'owner_challenge:*'",
            )
            .execute(&mut *tx)
            .await?;
            sqlx::query(
                "INSERT OR REPLACE INTO settings(key,value) VALUES('owner_change_sequence',?)",
            )
            .bind(identity::nonce())
            .execute(&mut *tx)
            .await?;

            json!({
                "recovered": true,
                "protected": true,
                "generation": generation,
                "profile": key.profile_name(),
                "invalidated": {
                    "revoked_grants": revoked_grants,
                    "revoked_approvers": revoked_approvers,
                    "revoked_bridge_tokens": revoked_bridges,
                    "canceled_pending_tasks": canceled_tasks,
                    "cleared_operation_listings": cleared_listings,
                },
                "residual_exposure": {
                    "artifact_exposure_until": exposure,
                    "note": if exposure.is_some() {
                        "Previously issued external capabilities may remain valid until artifact_exposure_until."
                    } else {
                        "No unexpired external capability artifacts recorded."
                    }
                }
            })
        } else {
            sqlx::query(
                "DELETE FROM settings WHERE key GLOB 'authorization_challenge:*' OR key GLOB 'owner_challenge:*'",
            )
            .execute(&mut *tx)
            .await?;
            sqlx::query(
                "INSERT OR REPLACE INTO settings(key,value) VALUES('owner_change_sequence',?)",
            )
            .bind(identity::nonce())
            .execute(&mut *tx)
            .await?;
            let out = json!({
                "protected": true,
                "generation": generation,
                "profile": key.profile_name(),
            });
            out
        };

        let binding = Self::binding(&owner_json, generation);
        tx.commit().await?;
        Ok((generation, binding, report))
    }

    pub(crate) async fn check_recovered_admin(
        &self,
        jti: &str,
        envelope_hash: &str,
        action: &str,
        input_digest: &str,
    ) -> Result<Option<(Value, Option<String>)>> {
        let row = sqlx::query(
            "SELECT envelope_sha256,claims_json,receipt_jws FROM decision_receipts
             WHERE approver_id=? AND jti=? AND expires_at>?",
        )
        .bind(OWNER_ID)
        .bind(jti)
        .bind(identity::now())
        .fetch_optional(&self.pool)
        .await?;
        let Some(row) = row else {
            return Ok(None);
        };
        ensure!(
            row.try_get::<String, _>(0)? == envelope_hash,
            OwnerConsentError::ReplayConflict
        );
        let claims: Value = serde_json::from_str(row.try_get(1)?)?;
        ensure!(
            claims["action"] == action && claims["input_digest"] == input_digest,
            OwnerConsentError::ReplayConflict
        );
        Ok(Some((claims, row.try_get(2)?)))
    }
}

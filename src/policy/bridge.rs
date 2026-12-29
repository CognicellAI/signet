//! Owner-managed transport access, separate from approver authority.
use super::*;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use rand::{RngCore, rngs::OsRng};
use subtle::ConstantTimeEq;

pub(crate) fn secret() -> String {
    let mut bytes = [0u8; 32];
    OsRng.fill_bytes(&mut bytes);
    B64.encode(bytes)
}

impl SqlitePolicyStore {
    pub(crate) async fn issue_bridge(
        &self,
        label: &str,
        pending: Option<&crate::decisions::PendingAdminConsent>,
        _consent: &crate::decisions::OwnerConsent,
    ) -> Result<Value> {
        ensure!(
            (1..=100).contains(&label.trim().len()) && !label.contains(char::is_control),
            "invalid label"
        );
        let id = identity::nonce();
        let token = format!("{id}.{}", secret());
        let now = identity::now();
        let (mut tx, _lease) = self.begin_write().await?;
        let out = json!({"token_id":id,"token":format!("brg_{token}"),"created_at":now});
        if let Some(pending) = pending {
            crate::decisions::consume_admin_tx(&mut tx, pending).await?;
        }
        sqlx::query("INSERT INTO bridge_tokens(token_id,label,digest,created_at) VALUES(?,?,?,?)")
            .bind(&id)
            .bind(label)
            .bind(identity::sha256_hex(token.as_bytes()))
            .bind(now)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(out)
    }

    pub(crate) async fn bridge_tokens(&self) -> Result<Vec<Value>> {
        sqlx::query("SELECT token_id,label,created_at,last_used_at,revoked_at FROM bridge_tokens ORDER BY created_at")
            .fetch_all(&self.pool).await?.into_iter().map(|r|Ok(json!({
              "token_id":r.try_get::<String,_>(0)?,"label":r.try_get::<String,_>(1)?,
              "created_at":r.try_get::<i64,_>(2)?,"last_used_at":r.try_get::<Option<i64>,_>(3)?,
              "revoked_at":r.try_get::<Option<i64>,_>(4)?
            }))).collect()
    }

    pub(crate) async fn revoke_bridge(&self, id: &str) -> Result<bool> {
        let (mut tx, _lease) = self.begin_write().await?;
        let changed = sqlx::query(
            "UPDATE bridge_tokens SET revoked_at=? WHERE token_id=? AND revoked_at IS NULL",
        )
        .bind(identity::now())
        .bind(id)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(changed.rows_affected() == 1)
    }

    pub(crate) async fn bridge_active(&self, id: &str) -> Result<bool> {
        self.writer_lease()?;
        Ok(sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM bridge_tokens WHERE token_id=? AND revoked_at IS NULL)",
        )
        .bind(id)
        .fetch_one(&self.pool)
        .await?)
    }

    pub(crate) async fn authenticate_bridge(&self, token: &str) -> Result<Option<String>> {
        let (id, _) = token.split_once('.').context("malformed token")?;
        let Some(digest): Option<String> = sqlx::query_scalar(
            "SELECT digest FROM bridge_tokens WHERE token_id=? AND revoked_at IS NULL",
        )
        .bind(id)
        .fetch_optional(&self.pool)
        .await?
        else {
            return Ok(None);
        };
        if !bool::from(
            digest
                .as_bytes()
                .ct_eq(identity::sha256_hex(token.as_bytes()).as_bytes()),
        ) {
            return Ok(None);
        }
        let (mut tx, _lease) = self.begin_write().await?;
        let updated = sqlx::query(
            "UPDATE bridge_tokens SET last_used_at=? WHERE token_id=? AND revoked_at IS NULL",
        )
        .bind(identity::now())
        .bind(id)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok((updated.rows_affected() == 1).then(|| id.to_owned()))
    }

    pub(crate) async fn bridge_agents(&self) -> Result<Vec<Value>> {
        sqlx::query("SELECT did,app_origin,account_label,created_at FROM agents WHERE connected=1 AND deactivated=0")
          .fetch_all(&self.pool).await?.into_iter().map(|r|Ok(json!({
             "agent_did": r.try_get::<String,_>(0)?,"app_origin":r.try_get::<Option<String>,_>(1)?,
             "account_label":r.try_get::<Option<String>,_>(2)?,"connected_at":r.try_get::<i64,_>(3)?
          }))).collect()
    }

    pub(crate) async fn bridge_grants(&self) -> Result<Vec<Value>> {
        let rows=sqlx::query("SELECT g.*, (SELECT MAX(artifact_expires_at) FROM tasks WHERE grant_id=g.id) AS exposure FROM grants g WHERE g.wallet_scid=?")
            .bind(&self.wallet_scid).fetch_all(&self.pool).await?;
        rows.iter().map(|row|{
            let g=Self::row_to_grant(row)?;
            let revoked_at=g.revoked.then(||row.try_get::<i64,_>("updated_at")).transpose()?;
            let exposure=row.try_get::<Option<i64>,_>("exposure")?.filter(|t|*t>identity::now());
            Ok(json!({"grant_id":g.id,"grant_version":g.version,"agent_did":g.agent_did,"op":g.op,
             "target_summary":identity::sha256_hex(&identity::canonical_json_bytes(&g.target)?),
             "limit_calls":g.limit_calls,"used_calls":g.used_calls,"budget_max":g.budget_max,
             "used_budget":g.budget_spent,"budget_unit":g.budget_unit,"expires_at":g.expires_at,
             "revoked_at":revoked_at,"artifact_exposure_until":exposure}))
        }).collect()
    }
}

impl SqlitePolicyStore {
    // Allocate a challenge once per live review. Polling or an untrusted reader
    // cannot rotate another client's challenge before it expires.
    pub(crate) async fn review_challenge(
        &self,
        task: &TaskRecord,
        binding: &str,
    ) -> Result<(String, String, i64, i64)> {
        let (mut tx, _lease) = self.begin_write().await?;
        let now = identity::now();
        ensure!(now<task.expires_at && sqlx::query_scalar::<_,bool>(
            "SELECT EXISTS(SELECT 1 FROM tasks WHERE id=? AND state=? AND canonical_request_digest=?)")
            .bind(&task.id).bind(STATE_AUTH_REQUIRED).bind(&task.canonical_request_digest)
            .fetch_one(&mut *tx).await?, "inactive task");
        sqlx::query("INSERT INTO approval_reviews VALUES(?,?,?,?,?,?)
            ON CONFLICT(task_id) DO UPDATE SET binding=excluded.binding,review_id=excluded.review_id,
             challenge=excluded.challenge,issued_at=excluded.issued_at,expires_at=excluded.expires_at
             WHERE binding<>excluded.binding OR expires_at<=excluded.issued_at")
            .bind(&task.id).bind(binding).bind(identity::nonce()).bind(secret())
            .bind(now).bind(task.expires_at.min(now+300)).execute(&mut *tx).await?;
        let result = sqlx::query_as(
            "SELECT review_id,challenge,issued_at,expires_at FROM approval_reviews WHERE task_id=?",
        )
        .bind(&task.id)
        .fetch_one(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(result)
    }
}

use crate::decisions::Approver;
impl SqlitePolicyStore {
    pub(crate) async fn enroll_approver(
        &self,
        key: &Approver,
        pending: Option<&crate::decisions::PendingAdminConsent>,
        _consent: &crate::decisions::OwnerConsent,
    ) -> Result<()> {
        key.validate()?;
        let (mut tx, _lease) = self.begin_write().await?;
        if let Some(pending) = pending {
            crate::decisions::consume_admin_tx(&mut tx, pending).await?;
        }
        sqlx::query("INSERT INTO approvers(approver_id,profile_json,created_at) VALUES(?,?,?)")
            .bind(&key.approver_id)
            .bind(serde_json::to_string(key)?)
            .bind(identity::now())
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(())
    }
    pub(crate) async fn approvers(&self) -> Result<Vec<Value>> {
        sqlx::query("SELECT profile_json,created_at,revoked_at FROM approvers ORDER BY created_at")
            .fetch_all(&self.pool)
            .await?
            .into_iter()
            .map(|row| {
                let mut profile: Value = serde_json::from_str(row.try_get(0)?)?;
                profile["created_at"] = json!(row.try_get::<i64, _>(1)?);
                profile["revoked_at"] = json!(row.try_get::<Option<i64>, _>(2)?);
                Ok(profile)
            })
            .collect()
    }
    pub(crate) async fn remove_approver(
        &self,
        id: &str,
        pending: Option<&crate::decisions::PendingAdminConsent>,
        _consent: &crate::decisions::OwnerConsent,
    ) -> Result<bool> {
        let (mut tx, _lease) = self.begin_write().await?;
        if let Some(pending) = pending {
            crate::decisions::consume_admin_tx(&mut tx, pending).await?;
        }
        let updated = sqlx::query(
            "UPDATE approvers SET revoked_at=? WHERE approver_id=? AND revoked_at IS NULL",
        )
        .bind(identity::now())
        .bind(id)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(updated.rows_affected() == 1)
    }
}

use crate::decisions::{Action, Command, DecisionError, RECEIPT};
use sqlx::SqliteConnection;

impl SqlitePolicyStore {
    pub(crate) async fn wallet_epoch(&self) -> Result<String> {
        Ok(
            sqlx::query_scalar("SELECT value FROM settings WHERE key='wallet_epoch'")
                .fetch_one(&self.pool)
                .await?,
        )
    }
    pub(crate) async fn active_approver(&self, id: &str) -> Result<Approver> {
        let profile: String = sqlx::query_scalar(
            "SELECT profile_json FROM approvers WHERE approver_id=? AND revoked_at IS NULL",
        )
        .bind(id)
        .fetch_one(&self.pool)
        .await?;
        Ok(serde_json::from_str(&profile)?)
    }

    pub(crate) async fn receipt_entry(
        &self,
        c: &Command,
    ) -> Result<Option<(Value, Option<String>)>> {
        let row = sqlx::query(
            "SELECT envelope_sha256,claims_json,receipt_jws FROM decision_receipts
            WHERE approver_id=? AND jti=? AND expires_at>?",
        )
        .bind(&c.actor)
        .bind(&c.jti)
        .bind(identity::now())
        .fetch_optional(&self.pool)
        .await?;
        let Some(row) = row else { return Ok(None) };
        ensure!(
            row.try_get::<String, _>(0)? == c.hash,
            DecisionError::Conflict
        );
        Ok(Some((
            serde_json::from_str(row.try_get(1)?)?,
            row.try_get(2)?,
        )))
    }

    pub(crate) async fn unsigned_receipts(&self) -> Result<Vec<String>> {
        Ok(sqlx::query_scalar(
            "SELECT claims_json FROM decision_receipts WHERE receipt_jws IS NULL AND expires_at>?",
        )
        .bind(identity::now())
        .fetch_all(&self.pool)
        .await?)
    }
    pub(crate) async fn seal_receipt(
        &self,
        signed: &str,
        claims: &Value,
    ) -> Result<(Value, String)> {
        let (mut tx, _lease) = self.begin_write().await?;
        // A second signer may race recovery (including a non-deterministic
        // hardware signer). Return only the first record actually committed.
        let row=sqlx::query("UPDATE decision_receipts SET claims_json=CASE WHEN receipt_jws IS NULL THEN ? ELSE claims_json END,
            receipt_jws=COALESCE(receipt_jws,?) WHERE approver_id=? AND jti=? AND envelope_sha256=? AND expires_at>?
            RETURNING claims_json,receipt_jws")
          .bind(serde_json::to_string(claims)?).bind(signed).bind(claims["approver_id"].as_str()).bind(claims["decision_jti"].as_str()).bind(claims["decision_sha256"].as_str())
          .bind(identity::now()).fetch_one(&mut *tx).await?;
        tx.commit().await?;
        Ok((serde_json::from_str(row.try_get(0)?)?, row.try_get(1)?))
    }

    pub(crate) async fn task_receipt(&self, id: &str) -> Result<Option<String>> {
        Ok(sqlx::query_scalar("SELECT receipt_jws FROM decision_receipts WHERE json_extract(claims_json,'$.task_id')=?
            AND expires_at>? AND receipt_jws IS NOT NULL").bind(id).bind(identity::now()).fetch_optional(&self.pool).await?)
    }
}

// The unique decision identity and the wallet state transition always share
// one transaction. Neither signature generation nor provider I/O holds this lock.
impl Command {
    pub(super) async fn reserve(
        &self,
        tx: &mut SqliteConnection,
        task: Option<&TaskRecord>,
        grant: Option<&str>,
        revoked: bool,
    ) -> Result<()> {
        let now = identity::now();
        let grant_row=sqlx::query("SELECT version,revoked,updated_at,
            (SELECT MAX(artifact_expires_at) FROM tasks WHERE grant_id=g.id AND artifact_expires_at>?) AS exposure
            FROM grants g WHERE id=?").bind(now).bind(grant).fetch_optional(&mut *tx).await?;
        let version = grant_row.as_ref().map(|r| r.get::<i64, _>("version"));
        if self.bridge.is_some() || self.actor != "local" {
            self.fresh(now)?;
            // Enrollment IDs are immutable. Revocation and consumption serialize
            // here, after any waits for the policy veto or SQLite writer.
            if let Some(id) = &self.bridge {
                let active: bool = sqlx::query_scalar(
                    "SELECT EXISTS(SELECT 1 FROM bridge_tokens WHERE token_id=? AND revoked_at IS NULL)",
                )
                .bind(id)
                .fetch_one(&mut *tx)
                .await?;
                ensure!(active, "revoked authority");
            }
            let actor_active: bool = if self.actor == crate::decisions::OWNER_ID {
                sqlx::query_scalar::<_, String>("SELECT value FROM ownership WHERE key='protected'")
                    .fetch_optional(&mut *tx)
                    .await?
                    .as_deref()
                    == Some("1")
            } else {
                sqlx::query_scalar(
                    "SELECT EXISTS(SELECT 1 FROM approvers WHERE approver_id=? AND revoked_at IS NULL)",
                )
                .bind(&self.actor)
                .fetch_one(&mut *tx)
                .await?
            };
            ensure!(actor_active, "revoked authority");
            if let Some(task) = task {
                let pending = task.decision.as_ref().context("no pending consent")?;
                ensure!(
                    task.expires_at > now
                        && task.grant_id.is_some()
                        && task.action == "invoke"
                        && self.envelope["task_id"] == task.id
                        && self.envelope["grant_id"] == json!(task.grant_id)
                        && self.envelope["request_digest"] == task.canonical_request_digest
                        && version == pending.grant_revision
                        && pending.wallet_policy_epoch == pdp_store::policy_revision(tx).await?,
                    "stale decision"
                );
                let current: bool = sqlx::query_scalar(
                    "SELECT EXISTS(SELECT 1 FROM approval_reviews WHERE task_id=?
                    AND review_id=? AND challenge=? AND expires_at>?)",
                )
                .bind(&task.id)
                .bind(self.envelope["review_id"].as_str())
                .bind(self.envelope["challenge"].as_str())
                .bind(now)
                .fetch_one(&mut *tx)
                .await?;
                ensure!(current, "invalidated review");
            } else {
                let epoch: String =
                    sqlx::query_scalar("SELECT value FROM settings WHERE key='wallet_epoch'")
                        .fetch_one(&mut *tx)
                        .await?;
                ensure!(self.envelope["wallet_epoch"] == epoch, "stale installation");
            }
        }
        let mut claims = json!({"type":RECEIPT,"receipt_id":identity::nonce(),"action":self.action.event(),
            "approver_id":self.actor,"decision_jti":self.jti,"decision_sha256":self.hash,
            "task_id":task.map(|t|&t.id),"grant_id":grant,"grant_version":version,
            "request_digest":task.map(|t|&t.canonical_request_digest),"review_id":self.envelope["review_id"],
            "task_state":null,"outcome_unknown":false,"artifact_exposure_until":null,"decided_at":now});
        if self.action == Action::Revoke {
            let row = grant_row.context("missing grant")?;
            claims["status"] = json!(if revoked {
                "revoked"
            } else {
                "already_revoked"
            });
            claims["revoked_at"] = json!(row.try_get::<i64, _>("updated_at")?);
            claims["artifact_exposure_until"] = json!(row.try_get::<Option<i64>, _>("exposure")?);
        }
        sqlx::query("INSERT INTO decision_receipts(approver_id,jti,envelope_sha256,claims_json,expires_at) VALUES (?,?,?,?,?)")
            .bind(&self.actor).bind(&self.jti).bind(&self.hash).bind(serde_json::to_string(&claims)?)
            .bind(now+86400).execute(&mut *tx).await?;
        Ok(())
    }
}

pub(crate) async fn forget_installation(db: &mut SqliteConnection) -> Result<()> {
    sqlx::query("DELETE FROM bridge_tokens")
        .execute(&mut *db)
        .await?;
    sqlx::query("DELETE FROM approval_reviews")
        .execute(&mut *db)
        .await?;
    sqlx::query("DELETE FROM settings WHERE key IN ('wallet_epoch','bridge_history') OR key GLOB 'owner_challenge:*' OR key GLOB 'authorization_challenge:*'")
        .execute(&mut *db)
        .await?;
    sqlx::query("DELETE FROM decision_receipts WHERE expires_at<=?")
        .bind(identity::now())
        .execute(&mut *db)
        .await?;
    Ok(())
}

impl SqlitePolicyStore {
    pub(crate) async fn activate_bridge(&self, history: &str) -> Result<()> {
        let history_hash = identity::sha256_hex(history.as_bytes());
        let (mut tx, _lease) = self.begin_write().await?;
        let pinned: Option<String> =
            sqlx::query_scalar("SELECT value FROM settings WHERE key='bridge_history'")
                .fetch_optional(&mut *tx)
                .await?;
        if pinned.as_ref() != Some(&history_hash) {
            forget_installation(&mut tx).await?;
            sqlx::query(
                "INSERT INTO settings(key,value) VALUES ('bridge_history',?),('wallet_epoch',?)",
            )
            .bind(history_hash)
            .bind(secret())
            .execute(&mut *tx)
            .await?;
        }
        sqlx::query("DELETE FROM decision_receipts WHERE expires_at<=?")
            .bind(identity::now())
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(())
    }
}

use crate::{
    identity::{self, History, Intent},
    providers::Operation,
};
use anyhow::{Result, anyhow, ensure};
use serde::Deserialize;
use serde_json::Value;
use sqlx::{
    Row, SqlitePool,
    sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions},
};
use std::path::Path;

#[derive(Clone)]
pub struct PolicyStore {
    pub pool: SqlitePool,
    pub wallet: String,
}
#[derive(Deserialize)]
pub struct Grant {
    pub agent: String,
    pub credential: String,
    pub op: String,
    pub target: Value,
    pub expires: i64,
    pub limit: i64,
    pub step_up: bool,
}
pub struct Authorized {
    pub id: String,
    pub credential: String,
    pub pending: bool,
    pub op: Operation,
}
impl PolicyStore {
    pub async fn open(path: &Path, wallet: String) -> Result<Self> {
        didwebvh_rs::url::WebVHURL::parse_did_url(&wallet)?;
        let opts = SqliteConnectOptions::new()
            .filename(path)
            .create_if_missing(true)
            .foreign_keys(true)
            .journal_mode(SqliteJournalMode::Wal)
            .busy_timeout(std::time::Duration::from_secs(5));
        let pool = SqlitePoolOptions::new()
            .max_connections(4)
            .connect_with(opts)
            .await?;
        let mut tx = pool.begin_with("BEGIN IMMEDIATE").await?;
        sqlx::raw_sql(include_str!("../migrations/001_wallet.sql"))
            .execute(&mut *tx)
            .await?;
        sqlx::query("INSERT OR IGNORE INTO settings VALUES('wallet',?)")
            .bind(&wallet)
            .execute(&mut *tx)
            .await?;
        let existing: String = sqlx::query_scalar("SELECT value FROM settings WHERE key='wallet'")
            .fetch_one(&mut *tx)
            .await?;
        ensure!(
            existing == wallet,
            "wallet identity does not match stored identity"
        );
        tx.commit().await?;
        Ok(Self { pool, wallet })
    }
    pub async fn challenge(&self, did: &str) -> Result<String> {
        didwebvh_rs::url::WebVHURL::parse_did_url(did)?;
        let n = identity::nonce();
        sqlx::query("INSERT INTO challenges VALUES(?,?,?)")
            .bind(&n)
            .bind(did)
            .bind(identity::now() + 300)
            .execute(&self.pool)
            .await?;
        Ok(n)
    }
    pub async fn enroll(&self, proof: &str, raw: &str) -> Result<()> {
        let (hdr, p) = identity::inspect::<identity::Enrollment>(proof)?;
        let hist = identity::validate_history(&p.iss, raw)?;
        identity::verify(proof, &hdr, "ags-agent-authentication+jwt", &hist)?;
        let now = identity::now();
        ensure!(
            p.purpose == "agent-authentication"
                && p.aud == self.wallet
                && p.iat <= now + 5
                && p.exp > now
                && (1..=300).contains(&p.exp.saturating_sub(p.iat)),
            "invalid enrollment proof"
        );
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let used = sqlx::query("DELETE FROM challenges WHERE nonce=? AND did=? AND expires>?")
            .bind(&p.nonce)
            .bind(&p.iss)
            .bind(now)
            .execute(&mut *tx)
            .await?;
        ensure!(used.rows_affected() == 1, "unknown or expired enrollment");
        sqlx::query("INSERT INTO agents VALUES(?,?,?)")
            .bind(&p.iss)
            .bind(raw)
            .bind(now)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(())
    }
    pub async fn refresh(&self, did: &str, raw: &str) -> Result<()> {
        let next = identity::validate_history(did, raw)?;
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let old: String = sqlx::query_scalar("SELECT history FROM agents WHERE did=?")
            .bind(did)
            .fetch_one(&mut *tx)
            .await?;
        let previous = identity::validate_history(did, &old)?;
        ensure!(
            next.versions.starts_with(&previous.versions) && !previous.deactivated,
            "history discontinuity or inactive agent"
        );
        sqlx::query("UPDATE agents SET history=?, refreshed=? WHERE did=?")
            .bind(raw)
            .bind(identity::now())
            .bind(did)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(())
    }
    pub async fn pinned(&self, did: &str) -> Result<(History, i64)> {
        let r = sqlx::query("SELECT history,refreshed FROM agents WHERE did=?")
            .bind(did)
            .fetch_one(&self.pool)
            .await?;
        Ok((
            identity::validate_history(did, r.get("history"))?,
            r.get("refreshed"),
        ))
    }
    pub async fn grant(&self, g: &Grant) -> Result<String> {
        ensure!(
            g.limit > 0 && g.expires > identity::now(),
            "invalid grant limits"
        );
        let mut sample = g.target.clone();
        if g.op == crate::providers::COMMENT {
            sample
                .as_object_mut()
                .ok_or_else(|| anyhow!("invalid target"))?
                .insert("body".into(), Value::String("validate".into()));
        }
        ensure!(
            Operation::parse(&g.op, sample)?.target() == g.target,
            "invalid grant target"
        );
        let id = identity::nonce();
        sqlx::query("INSERT INTO grants(id,agent,credential,op,target,expires,step,allowance) VALUES(?,?,?,?,?,?,?,?)")
            .bind(&id).bind(&g.agent).bind(&g.credential).bind(&g.op).bind(g.target.to_string()).bind(g.expires).bind(g.step_up).bind(g.limit).execute(&self.pool).await?;
        Ok(id)
    }
    pub async fn revoke(&self, id: &str) -> Result<()> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        ensure!(
            sqlx::query("UPDATE grants SET revoked=1,version=version+1 WHERE id=? AND revoked=0")
                .bind(id)
                .execute(&mut *tx)
                .await?
                .rows_affected()
                == 1,
            "inactive grant"
        );
        sqlx::query("UPDATE attempts SET state='revoked',pending_args=NULL WHERE grant_id=? AND state IN ('pending','ready')").bind(id).execute(&mut *tx).await?;
        tx.commit().await?;
        Ok(())
    }
    pub async fn authorize(&self, token: &str, tool: &str, args: &Value) -> Result<Authorized> {
        let (hdr, p) = identity::inspect::<Intent>(token)?;
        let op = Operation::parse(tool, args.clone())?;
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let now = identity::now();
        p.check(&self.wallet, tool, args, now)?;
        let row=sqlx::query("SELECT g.*,a.history,a.refreshed FROM grants g JOIN agents a ON a.did=g.agent WHERE g.id=? AND g.agent=? AND g.op=? AND g.revoked=0 AND g.allowance>0 AND g.expires>?")
            .bind(&p.sub).bind(&p.iss).bind(tool).bind(now).fetch_one(&mut *tx).await?;
        ensure!(
            row.get::<i64, _>("refreshed") >= now - 300,
            "stale identity"
        );
        let hist = identity::validate_history(&p.iss, row.get("history"))?;
        identity::verify(token, &hdr, "signet-intent+jwt", &hist)?;
        ensure!(
            serde_json::from_str::<Value>(row.get("target"))? == op.target(),
            "target outside grant"
        );
        let id = identity::nonce();
        let pending = row.get::<bool, _>("step");
        sqlx::query("INSERT INTO attempts VALUES(?,?,?,?,?,?,?,?)")
            .bind(&id)
            .bind(&p.iss)
            .bind(&p.jti)
            .bind(&p.sub)
            .bind(row.get::<i64, _>("version"))
            .bind(p.exp.min(row.get("expires")))
            .bind(if pending { "pending" } else { "ready" })
            .bind(pending.then(|| args.to_string()))
            .execute(&mut *tx)
            .await?;
        let version = hist
            .versions
            .last()
            .ok_or_else(|| anyhow!("missing DID history version"))?;
        sqlx::query(
            "INSERT INTO attempt_evidence(attempt_id,identity_version,decided_at) VALUES(?,?,?)",
        )
        .bind(&id)
        .bind(version)
        .bind(now)
        .execute(&mut *tx)
        .await?;
        sqlx::query("UPDATE grants SET allowance=allowance-1 WHERE id=?")
            .bind(&p.sub)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(Authorized {
            id,
            credential: row.get("credential"),
            pending,
            op,
        })
    }
    pub async fn approve(&self, id: &str) -> Result<()> {
        let now = identity::now();
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let res=sqlx::query("UPDATE attempts SET state='ready',pending_args=NULL WHERE id=? AND state='pending' AND expires>? AND EXISTS(SELECT 1 FROM grants g WHERE g.id=attempts.grant_id AND g.revoked=0 AND g.version=attempts.version AND g.expires>?)")
            .bind(id).bind(now).bind(now).execute(&mut *tx).await?;
        ensure!(res.rows_affected() == 1, "approval expired or revoked");
        sqlx::query("UPDATE attempt_evidence SET approved_at=? WHERE attempt_id=?")
            .bind(now)
            .bind(id)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(())
    }
    pub async fn claim(&self, id: &str) -> Result<u64> {
        let now = identity::now();
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let grant = sqlx::query("SELECT g.expires, a.agent, p.history, p.refreshed, e.identity_version
            FROM grants g JOIN attempts a ON a.grant_id=g.id JOIN agents p ON p.did=a.agent
            JOIN attempt_evidence e ON e.attempt_id=a.id
            WHERE a.id=? AND a.state='ready' AND a.expires>? AND g.expires>? AND g.version=a.version AND g.revoked=0")
            .bind(id).bind(now).bind(now).fetch_one(&mut *tx).await?;
        let current = identity::validate_history(grant.get("agent"), grant.get("history"))?;
        ensure!(
            !current.deactivated
                && grant.get::<i64, _>("refreshed") >= now - 300
                && current.versions.last().map(String::as_str)
                    == Some(grant.get::<&str, _>("identity_version")),
            "agent identity changed before dispatch"
        );
        let expiry: i64 = grant.get("expires");
        sqlx::query("UPDATE attempts SET state='dispatching' WHERE id=?")
            .bind(id)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok((expiry - now) as u64)
    }
    pub async fn finish(&self, id: &str, outcome: &str, status: Option<u16>) -> Result<()> {
        let mut tx = self.pool.begin().await?;
        sqlx::query("UPDATE attempts SET state=? WHERE id=? AND state='dispatching'")
            .bind(outcome)
            .bind(id)
            .execute(&mut *tx)
            .await?;
        sqlx::query("UPDATE attempt_evidence SET provider_status=? WHERE attempt_id=?")
            .bind(status.map(i64::from))
            .bind(id)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(())
    }
}

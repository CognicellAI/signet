//! The authorization purpose is distinct from task approval and revocation.
//! All checks and the receipt reservation run in the same transaction as the write.
use super::*;
use crate::decisions::{Approver, OWNER_ID, OwnerConsentError, Proof, RECEIPT};
use sqlx::SqliteConnection;
const PURPOSE: &str = "signet.authorization.confirm.v1";
const ACTION: &str = "authorization.confirm";

fn hash(value: &Value) -> Result<String> {
    Ok(identity::sha256_hex(&identity::canonical_json_bytes(
        value,
    )?))
}
async fn required(db: &mut SqliteConnection) -> Result<bool> {
    // Only an enrolled Owner Key protects governance changes; delegated task
    // approvers cannot acquire authorization.confirm authority.
    Ok(
        sqlx::query_scalar::<_, String>("SELECT value FROM ownership WHERE key='protected'")
            .fetch_optional(db)
            .await?
            .as_deref()
            == Some("1"),
    )
}
pub(crate) async fn challenge(
    db: &mut SqliteConnection,
    wallet: &str,
    review: &mut Value,
) -> Result<()> {
    if !required(db).await? {
        return Ok(());
    }
    let now = identity::now();
    let key = format!(
        "authorization_challenge:{}",
        review["review_digest"].as_str().context("digest")?
    );
    let generation: i64 =
        sqlx::query_scalar("SELECT CAST(value AS INTEGER) FROM ownership WHERE key='generation'")
            .fetch_one(&mut *db)
            .await?;
    let mut template = json!({
        "type": PURPOSE,
        "wallet_scid": wallet,
        "generation": generation,
        "prepared_digest": review["review_digest"],
        "prior_snapshot_digest": review["prior_snapshot_digest"],
        "acknowledgements": review["required_acknowledgements"],
        "challenge": identity::nonce(),
        "exp": now + 300,
    });
    sqlx::query("DELETE FROM settings WHERE key GLOB 'authorization_challenge:*' AND json_extract(value,'$.exp')<=?").bind(now).execute(&mut *db).await?;
    let stored:String=sqlx::query_scalar("INSERT INTO settings(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=settings.value RETURNING value")
 .bind(key).bind(template.to_string()).fetch_one(db).await?;
    template = serde_json::from_str(&stored)?;
    review["authorization_challenge"] = template;
    Ok(())
}
pub(crate) enum Checked {
    Local,
    Signed(Value),
    Recovered(Value),
}
pub(crate) async fn verify(
    db: &mut SqliteConnection,
    wallet: &str,
    req: &authoring::Confirmation,
) -> Result<Checked> {
    let protected = required(db).await?;
    let Some(raw) = &req.proof else {
        ensure!(!protected, OwnerConsentError::Required);
        return Ok(Checked::Local);
    };
    ensure!(protected, OwnerConsentError::Invalid);
    let proof: Proof = serde_json::from_value(raw.clone())
        .map_err(|_| anyhow::anyhow!(OwnerConsentError::Invalid))?;
    let envelope = proof
        .envelope()
        .map_err(|_| anyhow::anyhow!(OwnerConsentError::Invalid))?;
    let actor = envelope["approver_id"]
        .as_str()
        .ok_or_else(|| anyhow::anyhow!(OwnerConsentError::Invalid))?;
    let jti = envelope["jti"]
        .as_str()
        .ok_or_else(|| anyhow::anyhow!(OwnerConsentError::Invalid))?;
    ensure!(
        actor == OWNER_ID
            && identity::valid_request_id(jti)
            && envelope["type"] == PURPOSE
            && envelope["wallet_scid"] == wallet
            && envelope["prepared_digest"] == req.review_digest
            && envelope["acknowledgements"] == json!(req.acknowledgements),
        OwnerConsentError::Invalid
    );
    let key: String = sqlx::query_scalar("SELECT value FROM ownership WHERE key='owner_key'")
        .fetch_optional(&mut *db)
        .await?
        .ok_or_else(|| anyhow::anyhow!(OwnerConsentError::Unavailable))?;
    serde_json::from_str::<Approver>(&key)?
        .verify(&proof, PURPOSE, ACTION)
        .map_err(|_| anyhow::anyhow!(OwnerConsentError::Invalid))?;
    let digest = hash(&envelope)?;
    let input = hash(&json!([req.change, req.confirm_delete]))?;
    let generation: i64 =
        sqlx::query_scalar("SELECT CAST(value AS INTEGER) FROM ownership WHERE key='generation'")
            .fetch_one(&mut *db)
            .await?;
    ensure!(
        envelope["generation"].as_i64() == Some(generation),
        OwnerConsentError::StaleState
    );
    let prior:Option<(String,String)>=sqlx::query_as("SELECT envelope_sha256,claims_json FROM decision_receipts WHERE approver_id=? AND jti=? AND expires_at>?").bind(actor).bind(jti).bind(identity::now()).fetch_optional(&mut *db).await?;
    if let Some((old, claims)) = prior {
        let claims: Value = serde_json::from_str(&claims)?;
        ensure!(
            old == digest && claims["input_digest"] == input && claims["action"] == ACTION,
            OwnerConsentError::ReplayConflict
        );
        return Ok(Checked::Recovered(claims));
    }
    let challenge: Option<String> =
        sqlx::query_scalar("DELETE FROM settings WHERE key=? RETURNING value")
            .bind(format!("authorization_challenge:{}", req.review_digest))
            .fetch_optional(&mut *db)
            .await?;
    let Some(challenge) = challenge else {
        anyhow::bail!(OwnerConsentError::StaleState);
    };
    let mut expected: Value = serde_json::from_str(&challenge)?;
    expected["approver_id"] = json!(actor);
    expected["jti"] = json!(jti);
    ensure!(
        envelope == expected
            && envelope["exp"]
                .as_i64()
                .is_some_and(|e| e > identity::now()),
        OwnerConsentError::StaleState
    );
    Ok(Checked::Signed(
        json!({"type":RECEIPT,"action":ACTION,"approver_id":actor,"decision_jti":jti,"decision_sha256":digest,"input_digest":input,"receipt_id":identity::nonce(),"decided_at":identity::now(),"prepared_digest":req.review_digest,"prior_snapshot_digest":envelope["prior_snapshot_digest"],"generation":generation}),
    ))
}
pub(crate) async fn reserve(
    db: &mut SqliteConnection,
    mut claims: Value,
    review: &mut Value,
) -> Result<()> {
    ensure!(
        claims["prior_snapshot_digest"] == review["prior_snapshot_digest"],
        "snapshot changed"
    );
    claims["grant_id"] = review["issued"]["id"].clone();
    sqlx::query("INSERT INTO decision_receipts(approver_id,jti,envelope_sha256,claims_json,expires_at) VALUES (?,?,?,?,?)")
 .bind(claims["approver_id"].as_str()).bind(claims["decision_jti"].as_str()).bind(claims["decision_sha256"].as_str()).bind(claims.to_string()).bind(identity::now()+86400).execute(db).await?;
    review["receipt_claims"] = claims;
    Ok(())
}

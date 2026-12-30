//! Wallet-authenticated reviews. Only an explicitly projected operation can be
//! reviewed remotely. In particular a generic adapter summary can contain raw input.
use crate::{
    identity,
    policy::{STATE_AUTH_REQUIRED, TaskRecord},
    runtime::WalletService,
};
use anyhow::{Context, Result};
use serde_json::{Value, json};

pub(crate) const REVIEW: &str = "signet.approval.request.v1";

pub(crate) fn digest(value: &Value) -> Result<String> {
    Ok(identity::sha256_hex(&identity::canonical_json_bytes(
        value,
    )?))
}

pub(crate) struct Review {
    pub claims: Value,
    pub jws: String,
}

impl WalletService {
    pub(crate) fn wallet_version(&self) -> Result<String> {
        Ok(
            identity::validate_history(&self.store.wallet_did(), &self.current_history())?
                .projection(identity::now())?
                .version_id,
        )
    }

    pub(crate) async fn approval_review(&self, t: &TaskRecord) -> Result<Option<Review>> {
        if t.state != STATE_AUTH_REQUIRED || t.action != "invoke" || t.grant_id.is_none() {
            return Ok(None);
        }
        let registry = self.registry();
        if !self
            .store
            .approval_current(t, &registry)
            .await
            .unwrap_or(false)
        {
            return Ok(None);
        }
        let a = &t.payload["args"];
        let Some(summary) = registry
            .get(t.op.as_deref().context("missing operation")?)?
            .review_args(a)
        else {
            return Ok(None);
        };
        let decision = t.decision.as_ref().context("missing decision")?;
        let agent = self
            .store
            .get_agent(&t.iss)
            .await?
            .context("missing agent")?;
        let policy_digest = digest(&json!({"epoch":decision.wallet_policy_epoch,
            "applicable":decision.applicable_policy_revisions,"evaluated":decision.evaluated_policy_revisions,
            "step_up":decision.step_up_policy_ids,"grant_revision":decision.grant_revision,"grant_id":t.grant_id}))?;
        let mut claims = json!({"type":REVIEW,"wallet_scid":t.wallet_scid,
          "wallet_did":self.store.wallet_did(),"wallet_version_id":self.wallet_version()?,
          "agent_did":t.iss,"app_origin":agent.summary.app_origin,"task_id":t.id,
          "grant_id":t.grant_id,"grant_version":decision.grant_revision,
          "policy_snapshot_digest":policy_digest,"op":t.op,"request_digest":t.canonical_request_digest,
          "approval_summary":summary,"summary_sha256":digest(&summary)?});
        let (id, challenge, iat, exp) = self
            .pack_store
            .review_challenge(t, &digest(&claims)?)
            .await?;
        claims["review_id"] = json!(id);
        claims["challenge"] = json!(challenge);
        claims["iat"] = json!(iat);
        claims["exp"] = json!(exp);
        let jws = self.custody.sign_jws(REVIEW, &claims).await?;
        Ok(Some(Review { claims, jws }))
    }
}

use anyhow::{bail, ensure};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use ed25519_dalek::VerifyingKey;
use p256::ecdsa::VerifyingKey as Passkey;
use serde::{Deserialize, Serialize};

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Approver {
    pub approver_id: String,
    profile: String,
    public_key_jwk: Option<Jwk>,
    public_key_cose: Option<String>,
    rp_id: Option<String>,
    #[serde(default)]
    origins: Vec<String>,
    require_uv: Option<bool>,
    allowed_actions: Vec<String>,
    scope: Option<Value>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Jwk {
    kty: String,
    crv: String,
    x: String,
}

impl Approver {
    pub(crate) fn profile_name(&self) -> &str {
        &self.profile
    }
    fn ed_key(&self) -> Result<VerifyingKey> {
        let jwk = self.public_key_jwk.as_ref().context("missing JWK")?;
        ensure!(jwk.kty == "OKP" && jwk.crv == "Ed25519", "wrong JWK type");
        let key = VerifyingKey::from_bytes(B64.decode(&jwk.x)?.as_slice().try_into()?)?;
        ensure!(!key.is_weak(), "invalid key");
        Ok(key)
    }
    fn passkey(&self) -> Result<Passkey> {
        // The fixed, canonical COSE EC2/ES256/P-256 map, no optional parameters.
        let bytes = B64.decode(self.public_key_cose.as_ref().context("missing COSE key")?)?;
        ensure!(
            bytes.len() == 77
                && bytes[..10] == [0xa5, 1, 2, 3, 0x26, 0x20, 1, 0x21, 0x58, 0x20]
                && bytes[42..45] == [0x22, 0x58, 0x20],
            "invalid ES256 COSE key"
        );
        Ok(Passkey::from_sec1_bytes(
            &[&[4u8][..], &bytes[10..42], &bytes[45..]].concat(),
        )?)
    }
    fn validate_common(&self, owner: bool) -> Result<()> {
        ensure!(
            identity::valid_request_id(&self.approver_id)
                && self.approver_id != "local"
                && self.scope.is_none()
                && !self.allowed_actions.is_empty(),
            "invalid authority"
        );
        if owner {
            ensure!(
                self.approver_id == OWNER_ID
                    && self
                        .allowed_actions
                        .iter()
                        .all(|a| matches!(a.as_str(), "authorization.confirm" | "owner.admin"))
                    && ["authorization.confirm", "owner.admin"]
                        .iter()
                        .all(|req| self.allowed_actions.iter().any(|a| a == req)),
                "invalid owner authority"
            );
        } else {
            ensure!(
                self.approver_id != OWNER_ID
                    && self
                        .allowed_actions
                        .iter()
                        .all(|a| matches!(a.as_str(), "approve" | "deny" | "revoke")),
                "invalid delegated approver authority"
            );
        }
        match self.profile.as_str() {
            "ed25519" => {
                ensure!(
                    self.public_key_cose.is_none()
                        && self.rp_id.is_none()
                        && self.origins.is_empty()
                        && self.require_uv.is_none(),
                    "profile mismatch"
                );
                self.ed_key()?;
            }
            "webauthn" => {
                ensure!(
                    self.public_key_jwk.is_none() && !self.origins.is_empty(),
                    "profile mismatch"
                );
                if owner {
                    ensure!(
                        self.require_uv == Some(true),
                        "owner passkey requires user verification (require_uv: true)"
                    );
                }
                let rp = self.rp_id.as_deref().context("missing RP ID")?;
                for origin in &self.origins {
                    let url = url::Url::parse(origin)?;
                    let host = url.domain().context("missing RP host")?;
                    // Owner passkeys allow a fixed local companion port on http://localhost
                    // in addition to https:// origins; IP literals (127.0.0.1) are rejected.
                    let local = owner
                        && url.scheme() == "http"
                        && host.eq_ignore_ascii_case("localhost")
                        && url.port().is_some();
                    ensure!(
                        (url.scheme() == "https" || local)
                            && url.origin().ascii_serialization() == *origin
                            && !rp.is_empty()
                            && (host == rp || host.ends_with(&format!(".{rp}"))),
                        "invalid origin"
                    );
                }
                self.passkey()?;
            }
            _ => bail!("unsupported profile"),
        }
        Ok(())
    }

    /// Validate a delegated task approver (`POST /api/v1/approvers`).
    pub(crate) fn validate(&self) -> Result<()> {
        self.validate_common(false)
    }

    /// Validate an enrolled Owner Key (`approver_id == "owner"`).
    pub(crate) fn validate_owner(&self) -> Result<()> {
        self.validate_common(true)
    }
}

// Only this module can construct a verified command. Persist the envelope digest,
// never a replayable proof or a bearer credential.
use crate::policy::{STATE_WORKING, TaskApproval};
use crate::providers::declarative::document::Document;
use crate::telemetry::TraceContext;

const DECISION: &str = "signet.task.decision.v1";
const REVOKE: &str = "signet.grant.revoke.v1";
pub(crate) const RECEIPT: &str = "signet.decision.receipt.v1";
pub(crate) const OWNER_ADMIN: &str = "signet.owner.admin.v1";
pub(crate) const OWNER_ID: &str = "owner";

/// Parse and validate an Owner Key description. The reserved `owner` identity
/// carries the owner-only actions; delegated task approvers are
/// enrolled separately.
pub(crate) fn parse_owner_key(raw: &str) -> Result<Approver> {
    let mut value: Value =
        serde_json::from_str(raw).map_err(|_| anyhow::anyhow!("invalid owner key document"))?;
    let map = value
        .as_object_mut()
        .ok_or_else(|| anyhow::anyhow!("invalid owner key document"))?;
    let proof: Proof = serde_json::from_value(
        map.remove("proof")
            .context("missing owner key possession proof")?,
    )?;
    ensure!(
        !map.contains_key("approver_id") && !map.contains_key("allowed_actions"),
        "unexpected ownership fields"
    );
    let expected = json!({"type":"signet.owner.enroll.v1", "key":map});
    map.insert("approver_id".to_owned(), json!(OWNER_ID));
    map.insert(
        "allowed_actions".to_owned(),
        json!(["authorization.confirm", "owner.admin"]),
    );
    let key: Approver =
        serde_json::from_value(value).map_err(|_| anyhow::anyhow!("invalid owner key document"))?;
    ensure!(
        proof.envelope()? == expected,
        "owner enrollment key mismatch"
    );
    key.verify(&proof, "signet.owner.enroll.v1", "owner.admin")?;
    Ok(key)
}

/// Freshness window shared by every signed decision envelope.
pub(crate) fn fresh_envelope(e: &Value, now: i64) -> Result<()> {
    let iat = e["iat"].as_i64().context("missing iat")?;
    let exp = e["exp"].as_i64().context("missing exp")?;
    ensure!(
        iat <= now + 30 && exp > now && exp > iat && exp.checked_sub(iat).is_some_and(|v| v <= 300),
        "expired decision"
    );
    Ok(())
}

#[derive(Deserialize)]
#[serde(untagged, deny_unknown_fields)]
pub(crate) enum Proof {
    Jws {
        jws: String,
    },
    Webauthn {
        envelope: Value,
        client_data_json: String,
        authenticator_data: String,
        signature: String,
    },
}

impl Proof {
    pub(crate) fn envelope(&self) -> Result<Value> {
        match self {
            Self::Jws { jws } => Ok(identity::inspect::<Document<false>>(jws)?.1.0),
            Self::Webauthn { envelope, .. } => Ok(envelope.clone()),
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ClientData {
    #[serde(rename = "type")]
    kind: String,
    challenge: String,
    origin: String,
    #[serde(default)]
    cross_origin: bool,
    top_origin: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OwnerConsentError {
    Required,
    Invalid,
    ReplayConflict,
    StaleState,
    AccountInterrupted,
    Unavailable,
}
impl std::fmt::Display for OwnerConsentError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Required => "owner consent signature required for this change",
            Self::Invalid => "owner consent signature rejected",
            Self::ReplayConflict => "owner consent proof replayed",
            Self::StaleState => "wallet state changed since review; request a fresh challenge",
            Self::AccountInterrupted => "interrupted account change; stop the wallet and run signet wallet reset-owner before retrying",
            Self::Unavailable => "ownership state unavailable",
        })
    }
}
impl std::error::Error for OwnerConsentError {}

/// Verified authorization token required by authoritative Class C mutations
/// inside `SqlitePolicyStore` and `WalletService`. Constructible only inside the
/// verification modules so no transport path can bypass owner consent.
pub(crate) struct OwnerConsent {
    _sealed: (),
}

impl OwnerConsent {
    pub(crate) fn from_verified() -> Self {
        Self { _sealed: () }
    }

    pub(crate) fn unprotected() -> Self {
        Self { _sealed: () }
    }
}

pub(crate) struct PendingAdminConsent {
    pub(crate) generation: i64,
    pub(crate) prior_state_digest: String,
    pub(crate) challenge_key: String,
    pub(crate) jti: String,
    pub(crate) envelope_sha256: String,
    pub(crate) claims: Value,
}

pub(crate) enum AdminConsentSession {
    Unprotected(OwnerConsent),
    Verified(PendingAdminConsent, OwnerConsent),
    Recovered(Value),
}

pub(crate) async fn consume_admin_tx(
    tx: &mut sqlx::SqliteConnection,
    pending: &PendingAdminConsent,
) -> Result<()> {
    let protected =
        sqlx::query_scalar::<_, String>("SELECT value FROM ownership WHERE key='protected'")
            .fetch_optional(&mut *tx)
            .await?
            .as_deref()
            == Some("1");
    ensure!(protected, OwnerConsentError::Unavailable);
    let generation: i64 =
        sqlx::query_scalar("SELECT CAST(value AS INTEGER) FROM ownership WHERE key='generation'")
            .fetch_one(&mut *tx)
            .await?;
    ensure!(
        generation == pending.generation,
        OwnerConsentError::StaleState
    );
    let current_state = crate::policy::SqlitePolicyStore::owner_state_digest_tx(
        tx,
        pending.claims["wallet_scid"].as_str().unwrap_or_default(),
    )
    .await?;
    ensure!(
        current_state == pending.prior_state_digest,
        OwnerConsentError::StaleState
    );
    let removed: Option<String> =
        sqlx::query_scalar("DELETE FROM settings WHERE key=? RETURNING value")
            .bind(&pending.challenge_key)
            .fetch_optional(&mut *tx)
            .await?;
    let Some(stored) = removed else {
        anyhow::bail!(OwnerConsentError::StaleState);
    };
    let expected: Value = serde_json::from_str(&stored)?;
    ensure!(
        expected["exp"]
            .as_i64()
            .is_some_and(|e| e > identity::now()),
        OwnerConsentError::StaleState
    );
    sqlx::query("INSERT OR REPLACE INTO settings(key,value) VALUES('owner_change_sequence',?)")
        .bind(identity::nonce())
        .execute(&mut *tx)
        .await?;
    sqlx::query(
        "INSERT INTO decision_receipts(approver_id,jti,envelope_sha256,claims_json,expires_at)
         VALUES(?,?,?,?,?)",
    )
    .bind(OWNER_ID)
    .bind(&pending.jti)
    .bind(&pending.envelope_sha256)
    .bind(pending.claims.to_string())
    .bind(identity::now() + 86_400)
    .execute(&mut *tx)
    .await?;
    Ok(())
}

impl Approver {
    pub(crate) fn verify(&self, proof: &Proof, typ: &str, action: &str) -> Result<()> {
        if self.approver_id == OWNER_ID {
            self.validate_owner()?;
            ensure!(
                self.allowed_actions.iter().any(|a| a == action)
                    || matches!(action, "approve" | "deny" | "revoke"),
                "action not enrolled"
            );
        } else {
            self.validate()?;
            ensure!(
                self.allowed_actions.iter().any(|a| a == action),
                "action not enrolled"
            );
        }
        match (self.profile.as_str(), proof) {
            ("ed25519", Proof::Jws { jws }) => {
                let (header, _) = identity::inspect::<Document<false>>(jws)?;
                ensure!(
                    header.alg == "EdDSA" && header.typ == typ && header.kid == self.approver_id,
                    "wrong signing profile"
                );
                let (input, sig) = jws.rsplit_once('.').context("missing signature")?;
                self.ed_key()?.verify_strict(
                    input.as_bytes(),
                    &ed25519_dalek::Signature::from_slice(&B64.decode(sig)?)?,
                )?;
            }
            (
                "webauthn",
                Proof::Webauthn {
                    envelope,
                    client_data_json,
                    authenticator_data,
                    signature,
                },
            ) => {
                use p256::ecdsa::{Signature, signature::Verifier};
                let client = B64.decode(client_data_json)?;
                let data: ClientData = serde_json::from_slice(&client)?;
                let challenge = identity::sha256_bytes(&identity::canonical_json_bytes(envelope)?);
                ensure!(
                    data.kind == "webauthn.get"
                        && !data.cross_origin
                        && data.top_origin.is_none()
                        && self.origins.contains(&data.origin)
                        && data.challenge == B64.encode(challenge),
                    "wrong ceremony"
                );
                let mut auth = B64.decode(authenticator_data)?;
                let rp = self.rp_id.as_deref().context("missing RP ID")?;
                ensure!(
                    auth.len() == 37 && auth[..32] == identity::sha256_bytes(rp.as_bytes()),
                    "wrong relying party"
                );
                let flags = auth[32];
                ensure!(
                    flags & 1 != 0
                        && flags & 0xc0 == 0
                        && (flags & 0x10 == 0 || flags & 8 != 0)
                        && (!self.require_uv.unwrap_or(true) || flags & 4 != 0),
                    "invalid assertion flags"
                );
                auth.extend_from_slice(&identity::sha256_bytes(&client));
                self.passkey()?
                    .verify(&auth, &Signature::from_der(&B64.decode(signature)?)?)?;
            }
            _ => bail!("profile mismatch"),
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Action {
    Approve,
    Deny,
    Revoke,
}
impl Action {
    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::Approve => "approve",
            Self::Deny => "deny",
            Self::Revoke => "revoke",
        }
    }
    pub(crate) fn event(self) -> &'static str {
        match self {
            Self::Approve => "task.approved",
            Self::Deny => "task.denied",
            Self::Revoke => "grant.revoked",
        }
    }
}

#[derive(Debug, Clone)]
pub struct Command {
    pub(crate) action: Action,
    pub(crate) target: String,
    pub(crate) actor: String,
    pub(crate) jti: String,
    pub(crate) hash: String,
    pub(crate) bridge: Option<String>,
    pub(crate) envelope: Value,
}

impl Command {
    pub(crate) fn local(action: Action, target: &str) -> Self {
        Self {
            action,
            target: target.into(),
            actor: "local".into(),
            jti: identity::nonce(),
            hash: String::new(),
            bridge: None,
            envelope: Value::Null,
        }
    }
    pub(crate) fn fresh(&self, now: i64) -> Result<()> {
        fresh_envelope(&self.envelope, now)
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum DecisionError {
    Conflict,
    UnknownGrant,
    InProgress,
}
impl std::fmt::Display for DecisionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Conflict => "replayed_jti_mismatch",
            Self::UnknownGrant => "unknown_grant",
            Self::InProgress => "decision_in_progress",
        })
    }
}
impl std::error::Error for DecisionError {}

impl WalletService {
    async fn authenticate(
        &self,
        bridge: Option<String>,
        action: Action,
        target: &str,
        proof: Proof,
    ) -> Result<Command> {
        let e = proof.envelope()?;
        let actor = e["approver_id"].as_str().context("missing approver")?;
        let jti = e["jti"].as_str().context("missing decision id")?;
        ensure!(
            identity::valid_request_id(jti) && e["wallet_scid"] == self.store.wallet_scid(),
            "invalid audience"
        );
        let typ = if action == Action::Revoke {
            REVOKE
        } else {
            DECISION
        };
        ensure!(e["type"] == typ, "wrong purpose");
        // Closed schemas keep unsigned overrides and extensions out of the engine.
        let fields: &[&str] = if action == Action::Revoke {
            ensure!(e["grant_id"] == target, "wrong grant");
            &[
                "type",
                "wallet_scid",
                "wallet_did",
                "wallet_epoch",
                "grant_id",
                "approver_id",
                "jti",
                "iat",
                "exp",
            ]
        } else {
            ensure!(
                e["task_id"] == target && e["decision"] == action.name(),
                "wrong task or action"
            );
            &[
                "type",
                "wallet_scid",
                "wallet_did",
                "task_id",
                "grant_id",
                "review_id",
                "challenge",
                "request_digest",
                "summary_sha256",
                "decision",
                "approver_id",
                "jti",
                "iat",
                "exp",
            ]
        };
        let object = e.as_object().context("missing envelope")?;
        ensure!(
            object.len() == fields.len() && fields.iter().all(|f| object.contains_key(*f)),
            "invalid envelope fields"
        );
        let key = if actor == OWNER_ID {
            self.pack_store
                .owner_key()
                .await?
                .context("wallet is not protected")?
        } else {
            self.pack_store.active_approver(actor).await?
        };
        ensure!(key.approver_id == actor, "invalid enrollment");
        key.verify(&proof, typ, action.name())?;
        Ok(Command {
            action,
            target: target.into(),
            actor: actor.to_owned(),
            jti: jti.to_owned(),
            hash: digest(&e)?,
            bridge,
            envelope: e,
        })
    }

    pub(crate) async fn bridge_decision(
        &self,
        bridge: String,
        action: Action,
        target: &str,
        proof: Proof,
        trace: &TraceContext,
    ) -> Result<Value> {
        let cmd = self
            .authenticate(Some(bridge), action, target, proof)
            .await?;
        if let Some(stored) = self.recover_receipt(&cmd).await? {
            return Ok(stored);
        }
        let result = self.apply_remote(&cmd, trace).await;
        // A competing identical request may have won the writer while this one
        // was checking consent. Recover that receipt instead of re-executing.
        match self.recover_receipt(&cmd).await? {
            Some(stored) => Ok(stored),
            None => {
                result?;
                bail!("missing decision")
            }
        }
    }

    /// Once a task leaves the approval queue, only recover the exact signed
    /// decision. Never recompute a review or dispatch from this path. A JIT
    /// task can now have a grant ID, so verify its original signed purpose.
    pub(crate) async fn recover_task_approval(
        &self,
        id: &str,
        approval: &TaskApproval,
        raw: &Value,
        proof: Proof,
    ) -> Result<Value> {
        let envelope = proof.envelope().map_err(|_| OwnerConsentError::Invalid)?;
        if envelope["type"] == DECISION {
            ensure!(
                approval == &TaskApproval::default(),
                crate::policy::StandingGrantOverrides
            );
            let cmd = self
                .authenticate(None, Action::Approve, id, proof)
                .await
                .map_err(|_| OwnerConsentError::Invalid)?;
            let stored = self
                .recover_receipt(&cmd)
                .await?
                .context(OwnerConsentError::StaleState)?;
            return Ok(stored["receipt"].clone());
        }
        let action = match envelope["action"].as_str() {
            Some("task.approve_jit") => "task.approve_jit",
            Some("task.approve_step_up") => "task.approve_step_up",
            _ => bail!(OwnerConsentError::Invalid),
        };
        let input = digest(&json!({"task_id":id,"approval":raw}))?;
        match self
            .begin_admin_consent(action, &input, Some(&proof))
            .await?
        {
            AdminConsentSession::Recovered(out) => Ok(out["receipt"].clone()),
            _ => bail!(OwnerConsentError::StaleState),
        }
    }

    /// Execute a standing-grant task approval on a protected wallet from the
    /// local owner API using a signed `signet.task.decision.v1` proof (from the
    /// Owner Key or an enrolled Task Approver).
    pub(crate) async fn local_signed_decision(
        &self,
        action: Action,
        target: &str,
        proof: Proof,
        trace: &TraceContext,
    ) -> Result<(TaskRecord, Value)> {
        let cmd = self
            .authenticate(None, action, target, proof)
            .await
            .map_err(|_| anyhow::anyhow!(OwnerConsentError::Invalid))?;
        if let Some(stored) = self.recover_receipt(&cmd).await? {
            let task = self.store.get_task(target).await?.context("missing task")?;
            return Ok((task, stored["receipt"].clone()));
        }
        let result = self.apply_remote(&cmd, trace).await;
        match self.recover_receipt(&cmd).await? {
            Some(stored) => {
                let task = self.store.get_task(target).await?.context("missing task")?;
                Ok((task, stored["receipt"].clone()))
            }
            None => {
                result?;
                bail!("missing decision")
            }
        }
    }

    async fn apply_remote(&self, c: &Command, trace: &TraceContext) -> Result<()> {
        let e = &c.envelope;
        c.fresh(identity::now())?;
        ensure!(e["wallet_did"] == self.store.wallet_did(), "wrong DID");
        if c.action == Action::Revoke {
            ensure!(
                e["wallet_epoch"] == self.pack_store.wallet_epoch().await?,
                "old wallet installation"
            );
            return self.revoke_with(c, trace).await;
        }
        let task = self
            .store
            .get_task(&c.target)
            .await?
            .context("missing task")?;
        let review = self
            .approval_review(&task)
            .await?
            .context("no active review")?;
        for field in [
            "grant_id",
            "challenge",
            "review_id",
            "summary_sha256",
            "request_digest",
        ] {
            ensure!(review.claims[field] == e[field], "review changed");
        }
        ensure!(
            e["exp"].as_i64() <= review.claims["exp"].as_i64(),
            "decision outlives review"
        );
        if c.action == Action::Approve {
            self.approve_with(c, TaskApproval::default(), trace).await?;
        } else {
            self.deny_with(c, trace).await?;
        }
        Ok(())
    }
}
impl WalletService {
    // Run only after startup has classified interrupted writes. Owner decisions
    // have no externally held envelope to retry after a crash.
    pub(crate) async fn finish_interrupted_receipts(&self) -> Result<()> {
        for row in self.pack_store.unsigned_receipts().await? {
            self.seal_observation(serde_json::from_str(&row)?).await?;
        }
        Ok(())
    }

    pub(crate) async fn seal_observation(&self, mut claims: Value) -> Result<(Value, String)> {
        if let Some(id) = claims["task_id"].as_str() {
            let t = self
                .store
                .get_task(id)
                .await?
                .context("missing decided task")?;
            ensure!(
                t.state != STATE_WORKING && t.is_terminal(),
                DecisionError::InProgress
            );
            claims["task_state"] = json!(t.state);
            claims["outcome_unknown"] = json!(t.error.as_deref() == Some("outcome_unknown"));
            claims["artifact_exposure_until"] = json!(t.artifact_expires_at);
        }
        claims["wallet_scid"] = json!(self.store.wallet_scid());
        claims["wallet_did"] = json!(self.store.wallet_did());
        claims["wallet_version_id"] = json!(self.wallet_version()?);
        let signed = self.custody.sign_jws(RECEIPT, &claims).await?;
        self.pack_store.seal_receipt(&signed, &claims).await
    }

    // A missing signature after a crash is recoverable from the durable
    // reservation and terminal task. This path can never dispatch a provider call.
    pub(crate) async fn recover_receipt(&self, c: &Command) -> Result<Option<Value>> {
        let Some((claims, signed)) = self.pack_store.receipt_entry(c).await? else {
            return Ok(None);
        };
        let (claims, jws) = if let Some(jws) = signed {
            (claims, jws)
        } else {
            self.seal_observation(claims).await?
        };
        let response = if c.action == Action::Revoke {
            json!({"status":claims["status"],"grant_id":claims["grant_id"],"revoked_at":claims["revoked_at"],
                "artifact_exposure_until":claims["artifact_exposure_until"],"receipt":jws})
        } else {
            json!({"task_id":claims["task_id"],"task_state":claims["task_state"],
                "outcome_unknown":claims["outcome_unknown"],"receipt":jws})
        };
        Ok(Some(response))
    }

    pub(crate) async fn local_task(
        &self,
        action: Action,
        id: &str,
        approval: TaskApproval,
        trace: &TraceContext,
    ) -> Result<(TaskRecord, Value)> {
        let c = Command::local(action, id);
        let task = match action {
            Action::Approve => self.approve_with(&c, approval, trace).await?,
            Action::Deny => self.deny_with(&c, trace).await?,
            Action::Revoke => bail!("invalid task action"),
        };
        let response = self
            .recover_receipt(&c)
            .await?
            .context("missing decision receipt")?;
        Ok((task, response["receipt"].clone()))
    }

    pub(crate) async fn local_revoke(&self, id: &str, trace: &TraceContext) -> Result<Value> {
        let c = Command::local(Action::Revoke, id);
        self.revoke_with(&c, trace).await?;
        self.recover_receipt(&c)
            .await?
            .context("missing revocation receipt")
    }

    /// Verify an administrative Class C proof (or fail closed if protected
    /// status is unavailable) before executing the mutation. Supports identical
    /// retry recovery from `decision_receipts` and enforces single-use
    /// challenges bound to `wallet_scid`, `generation`, `prior_state_digest`,
    /// `action` and `input_digest`.
    pub(crate) async fn begin_admin_consent(
        &self,
        action: &str,
        input_digest: &str,
        proof: Option<&Proof>,
    ) -> Result<AdminConsentSession> {
        let protected = self
            .pack_store
            .protected()
            .await
            .map_err(|_| anyhow::anyhow!(OwnerConsentError::Unavailable))?;
        if !protected {
            ensure!(proof.is_none(), OwnerConsentError::Invalid);
            return Ok(AdminConsentSession::Unprotected(OwnerConsent::unprotected()));
        }
        let Some(proof) = proof else {
            anyhow::bail!(OwnerConsentError::Required);
        };
        let purpose = OWNER_ADMIN;
        let required_perm = "owner.admin";
        const FIELDS: &[&str] = &[
            "type",
            "wallet_scid",
            "approver_id",
            "generation",
            "prior_state_digest",
            "action",
            "input_digest",
            "challenge",
            "jti",
            "iat",
            "exp",
        ];
        let e = proof
            .envelope()
            .map_err(|_| anyhow::anyhow!(OwnerConsentError::Invalid))?;
        let actor = e["approver_id"]
            .as_str()
            .ok_or_else(|| anyhow::anyhow!(OwnerConsentError::Invalid))?;
        let jti = e["jti"]
            .as_str()
            .ok_or_else(|| anyhow::anyhow!(OwnerConsentError::Invalid))?;
        let challenge = e["challenge"]
            .as_str()
            .ok_or_else(|| anyhow::anyhow!(OwnerConsentError::Invalid))?;
        let prior_state = e["prior_state_digest"]
            .as_str()
            .ok_or_else(|| anyhow::anyhow!(OwnerConsentError::Invalid))?;
        ensure!(
            actor == OWNER_ID && identity::valid_request_id(jti) && !challenge.is_empty(),
            OwnerConsentError::Invalid
        );
        let object = e
            .as_object()
            .ok_or_else(|| anyhow::anyhow!(OwnerConsentError::Invalid))?;
        ensure!(
            object.len() == FIELDS.len() && FIELDS.iter().all(|f| object.contains_key(*f)),
            OwnerConsentError::Invalid
        );
        ensure!(
            e["type"] == purpose
                && e["wallet_scid"] == self.store.wallet_scid()
                && e["action"] == action
                && e["input_digest"] == input_digest,
            OwnerConsentError::Invalid
        );
        let key = self
            .pack_store
            .owner_key()
            .await
            .map_err(|_| anyhow::anyhow!(OwnerConsentError::Unavailable))?
            .ok_or_else(|| anyhow::anyhow!(OwnerConsentError::Unavailable))?;
        key.verify(proof, purpose, required_perm)
            .map_err(|_| anyhow::anyhow!(OwnerConsentError::Invalid))?;
        let generation = self
            .pack_store
            .generation()
            .await
            .map_err(|_| anyhow::anyhow!(OwnerConsentError::Unavailable))?;
        ensure!(
            e["generation"].as_i64() == Some(generation),
            OwnerConsentError::StaleState
        );
        fresh_envelope(&e, identity::now())
            .map_err(|_| anyhow::anyhow!(OwnerConsentError::Invalid))?;

        let env_hash = digest(&e)?;
        if let Some((claims, signed)) = self
            .pack_store
            .check_recovered_admin(jti, &env_hash, action, input_digest)
            .await?
        {
            let (claims, jws) = if let Some(jws) = signed {
                (claims, jws)
            } else {
                self.seal_observation(claims).await?
            };
            let mut out = claims.get("result").cloned().unwrap_or_else(|| json!({}));
            if let Some(obj) = out.as_object_mut() {
                obj.insert("receipt".into(), json!(jws));
                obj.insert("recovered".into(), json!(true));
            }
            return Ok(AdminConsentSession::Recovered(out));
        }

        let challenge_key = format!("owner_challenge:{challenge}");
        let stored: Option<String> = sqlx::query_scalar("SELECT value FROM settings WHERE key=?")
            .bind(&challenge_key)
            .fetch_optional(&self.pack_store.pool)
            .await
            .map_err(|_| anyhow::anyhow!(OwnerConsentError::Unavailable))?;
        let Some(stored) = stored else {
            anyhow::bail!(OwnerConsentError::StaleState);
        };
        let mut expected: Value = serde_json::from_str(&stored)?;
        expected["approver_id"] = json!(OWNER_ID);
        expected["jti"] = json!(jti);
        ensure!(e == expected, OwnerConsentError::Invalid);
        let current_state = self
            .pack_store
            .owner_state_digest()
            .await
            .map_err(|_| anyhow::anyhow!(OwnerConsentError::Unavailable))?;
        ensure!(prior_state == current_state, OwnerConsentError::StaleState);

        let claims = json!({
            "type": RECEIPT,
            "receipt_id": identity::nonce(),
            "action": action,
            "wallet_scid":self.store.wallet_scid(),
            "approver_id": OWNER_ID,
            "decision_jti": jti,
            "decision_sha256": env_hash,
            "input_digest": input_digest,
            "generation": generation,
            "prior_state_digest": prior_state,
            "decided_at": identity::now(),
        });
        Ok(AdminConsentSession::Verified(
            PendingAdminConsent {
                generation,
                prior_state_digest: prior_state.to_owned(),
                challenge_key,
                jti: jti.to_owned(),
                envelope_sha256: env_hash,
                claims,
            },
            OwnerConsent::from_verified(),
        ))
    }

    pub(crate) async fn finalize_admin_receipt(
        &self,
        mut pending: PendingAdminConsent,
        result: Value,
    ) -> Result<Value> {
        // The first response may contain a one-time credential or redirect.
        // Never persist those fields in a signed receipt or return them on replay.
        pending.claims["result"] = match pending.claims["action"].as_str() {
            Some("bridge_token.issue") => {
                json!({"token_id":result["token_id"],"created_at":result["created_at"]})
            }
            Some("oauth.start") => json!({"started":true}),
            Some("connect.confirm") => json!({"agent":result["agent"]}),
            _ => result.clone(),
        };
        let (_, receipt) = self.seal_observation(pending.claims).await?;
        let mut out = result;
        if let Some(obj) = out.as_object_mut() {
            obj.insert("receipt".into(), json!(receipt));
        }
        Ok(out)
    }
}

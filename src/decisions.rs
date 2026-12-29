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
    pub(crate) fn validate(&self) -> Result<()> {
        ensure!(
            identity::valid_request_id(&self.approver_id)
                && self.approver_id != "local"
                && self.scope.is_none()
                && !self.allowed_actions.is_empty()
                && self.allowed_actions.iter().all(|a| matches!(
                    a.as_str(),
                    "approve" | "deny" | "revoke" | "authorization.confirm"
                        | "owner.admin"
                        | "owner.replace"
                )),
            "invalid authority"
        );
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
                let rp = self.rp_id.as_deref().context("missing RP ID")?;
                for origin in &self.origins {
                    let url = url::Url::parse(origin)?;
                    let host = url.domain().context("missing RP host")?;
                    // Browsers permit WebAuthn on http://localhost only; a fixed
                    // local companion port is the supported protected-wallet case.
                    let local = url.scheme() == "http" && host.eq_ignore_ascii_case("localhost");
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
pub(crate) const OWNER_REPLACE: &str = "signet.owner.replace.v1";
pub(crate) const OWNER_ID: &str = "owner";

/// Parse and validate an Owner Key description. The reserved `owner` identity
/// carries exactly the three owner-class actions; delegated task approvers are
/// enrolled separately.
pub(crate) fn parse_owner_key(raw: &str) -> Result<Approver> {
    let mut value: Value =
        serde_json::from_str(raw).map_err(|_| anyhow::anyhow!("invalid owner key document"))?;
    let map = value
        .as_object_mut()
        .ok_or_else(|| anyhow::anyhow!("invalid owner key document"))?;
    map.insert("approver_id".to_owned(), json!(OWNER_ID));
    map.insert(
        "allowed_actions".to_owned(),
        json!(["authorization.confirm", "owner.admin", "owner.replace"]),
    );
    let key: Approver = serde_json::from_value(value)
        .map_err(|_| anyhow::anyhow!("invalid owner key document"))?;
    key.validate()?;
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

impl Approver {
    pub(crate) fn verify(&self, proof: &Proof, typ: &str, action: &str) -> Result<()> {
        self.validate()?;
        ensure!(
            self.allowed_actions.iter().any(|a| a == action),
            "action not enrolled"
        );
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

#[derive(Debug)]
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
        bridge: String,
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
        let key = self.pack_store.active_approver(actor).await?;
        ensure!(key.approver_id == actor, "invalid enrollment");
        key.verify(&proof, typ, action.name())?;
        Ok(Command {
            action,
            target: target.into(),
            actor: actor.to_owned(),
            jti: jti.to_owned(),
            hash: digest(&e)?,
            bridge: Some(bridge),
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
        let cmd = self.authenticate(bridge, action, target, proof).await?;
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

    /// Verify a fresh Owner Key signature over an administrative Class C
    /// mutation. The closed envelope binds the wallet, ownership generation,
    /// exact method, path and request body, and a single-use id. A replayed id
    /// is always rejected: administrative mutations are not retry-safe.
    pub(crate) async fn verify_owner_consent(
        &self,
        proof: &Proof,
        purpose: &str,
        method: &str,
        path: &str,
        body: &[u8],
    ) -> Result<()> {
        const FIELDS: &[&str] = &[
            "type",
            "wallet_scid",
            "approver_id",
            "generation",
            "method",
            "path",
            "body_sha256",
            "jti",
            "iat",
            "exp",
        ];
        let e = proof.envelope()?;
        let actor = e["approver_id"].as_str().context("missing approver")?;
        let jti = e["jti"].as_str().context("missing decision id")?;
        ensure!(
            actor == OWNER_ID && identity::valid_request_id(jti),
            "invalid owner proof"
        );
        ensure!(e["type"] == purpose, "wrong owner proof purpose");
        ensure!(
            e["wallet_scid"] == self.store.wallet_scid(),
            "wrong wallet"
        );
        let object = e.as_object().context("missing envelope")?;
        ensure!(
            object.len() == FIELDS.len() && FIELDS.iter().all(|f| object.contains_key(*f)),
            "invalid owner envelope fields"
        );
        ensure!(
            e["method"] == method
                && e["path"] == path
                && e["body_sha256"] == identity::sha256_hex(body),
            "owner proof does not bind this request"
        );
        ensure!(
            e["generation"].as_i64() == Some(self.pack_store.generation().await?),
            "stale ownership generation"
        );
        let key = self
            .pack_store
            .owner_key()
            .await?
            .context("wallet is not protected")?;
        key.verify(proof, purpose, "owner.admin")?;
        fresh_envelope(&e, identity::now())?;
        // Single-use: a reused id is rejected regardless of content so a
        // captured proof can never be replayed against another mutation.
        ensure!(
            self.pack_store
                .consume_owner_nonce(
                    jti,
                    &digest(&e)?,
                    e["exp"].as_i64().unwrap_or_default()
                )
                .await?,
            "owner proof replayed"
        );
        Ok(())
    }

    /// Replace the Owner Key online. The current Owner Key signs the new key's
    /// digest; the replacement bumps the ownership generation so every earlier
    /// session, review and envelope fails closed.
    pub(crate) async fn owner_rekey(&self, proof: &Proof, new_key: &Approver) -> Result<i64> {
        const FIELDS: &[&str] = &[
            "type",
            "wallet_scid",
            "approver_id",
            "generation",
            "new_key_sha256",
            "jti",
            "iat",
            "exp",
        ];
        new_key.validate()?;
        ensure!(
            new_key.approver_id == OWNER_ID,
            "owner key must use the reserved owner identity"
        );
        let new_json = serde_json::to_string(new_key)?;
        let e = proof.envelope()?;
        let jti = e["jti"].as_str().context("missing decision id")?;
        let current = self
            .pack_store
            .owner_key()
            .await?
            .context("wallet is not protected")?;
        let object = e.as_object().context("missing envelope")?;
        ensure!(
            object.len() == FIELDS.len() && FIELDS.iter().all(|f| object.contains_key(*f)),
            "invalid replacement envelope fields"
        );
        ensure!(
            e["type"] == OWNER_REPLACE
                && e["wallet_scid"] == self.store.wallet_scid()
                && e["approver_id"] == OWNER_ID
                && e["generation"].as_i64() == Some(self.pack_store.generation().await?)
                && e["new_key_sha256"] == identity::sha256_hex(new_json.as_bytes()),
            "wrong replacement envelope"
        );
        current.verify(proof, OWNER_REPLACE, "owner.admin")?;
        fresh_envelope(&e, identity::now())?;
        ensure!(
            self.pack_store
                .consume_owner_nonce(
                    jti,
                    &digest(&e)?,
                    e["exp"].as_i64().unwrap_or_default()
                )
                .await?,
            "owner proof replayed"
        );
        let generation = self.pack_store.protect_owner(new_key).await?;
        let binding = self
            .pack_store
            .ownership_binding()
            .await?
            .context("missing ownership binding")?;
        self.custody.persist_ownership(binding).await?;
        Ok(generation)
    }
}

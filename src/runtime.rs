//! Layer-2 transport-agnostic `WalletService` / unified `TaskEngine` (ADR-0007).
//!
//! Zero HTTP, A2A JSON-RPC, or provider SDK types leak into this layer. Coordinates
//! `PolicyStore`, `CustodyBackend`, `CapabilityRegistry`, `EgressClient`, single-instance
//! locking + handoff fencing, per-DID singleflight refresh, browser-mediated Connect,
//! and unified `Task` lifecycle events (`ApprovalNotifier`).

use crate::{
    custody::{CustodyBackend, LocalCustody},
    identity::{
        self, CONNECT_PROOF_TYP, ConnectPayload, ConnectProofClaims, Header,
        PEER_ONBOARDING_PURPOSE, REQUEST_INTEGRITY_PURPOSE, REQUEST_PROOF_TYPS, RequestProofClaims,
        SignedConnectRequest,
    },
    policy::{
        AgentConnection, AgentRecord, AgentSummary, CardVisibility, CreateTaskInput, GrantSummary,
        IdempotentTaskResult, JitGrantRequest, NewGrant, PolicyDenied, PolicyStore,
        STATE_AUTH_REQUIRED, STATE_WORKING, SqlitePolicyStore, TaskApproval, TaskFilter,
        TaskRecord, TaskTransition, WalletSettings,
    },
    providers::{
        CapabilityRegistry, EgressClient, EnforcementBoundary, OperationSpec, ProviderStatus,
        validate_provider_operation,
    },
    telemetry::{
        Attr, AuditFields, ConnectionEventDraft, OtelConfig, SpanRecord, TelemetrySink,
        TraceContext, now_unix_ns,
    },
    transfer,
    vault::{AccountSummary, Credential, Vault, ensure_owner_only_dir},
};
use age::secrecy::SecretString;
use anyhow::{Context, Result, anyhow, ensure};
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::HashMap,
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::sync::{Mutex, broadcast};

use crate::decisions::{Action, Command};
const REFRESH_BACKOFF: Duration = Duration::from_secs(15);

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WalletEvent {
    pub kind: String,
    pub task_id: String,
    pub context_id: String,
    pub iss: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub op: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub grant_id: Option<String>,
    pub state: String,
    pub expires_at: i64,
    pub expires_utc: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub summary: Option<Value>,
}

#[async_trait]
pub trait ApprovalNotifier: Send + Sync {
    async fn notify(&self, event: WalletEvent);
}

pub struct BroadcastWebhookNotifier {
    tx: broadcast::Sender<WalletEvent>,
    webhook_url: Option<url::Url>,
    webhook_client: reqwest::Client,
}

impl BroadcastWebhookNotifier {
    pub fn new(webhook_url: Option<url::Url>) -> Result<(Self, broadcast::Sender<WalletEvent>)> {
        let (tx, _) = broadcast::channel(256);
        let webhook_client = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(5))
            .build()?;
        Ok((
            Self {
                tx: tx.clone(),
                webhook_url,
                webhook_client,
            },
            tx,
        ))
    }
}

#[async_trait]
impl ApprovalNotifier for BroadcastWebhookNotifier {
    async fn notify(&self, event: WalletEvent) {
        let _ = self.tx.send(event.clone());
        if let Some(url) = &self.webhook_url {
            let client = self.webhook_client.clone();
            let target = url.clone();
            tokio::spawn(async move {
                let _ = client.post(target).json(&event).send().await;
            });
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct WalletInfo {
    pub protected: bool,
    pub wallet_did: String,
    pub wallet_scid: String,
    pub public_base_url: String,
    pub agent_card_visibility: CardVisibility,
    pub operations: Vec<OperationSpec>,
    pub authorization: crate::pdp::PolicySettings,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SendMessagePayload {
    pub wallet_did: String,
    #[serde(default)]
    pub request_id: Option<String>,
    pub action: String,
    #[serde(default)]
    pub op: Option<String>,
    #[serde(default)]
    pub grant_id: Option<String>,
    #[serde(default)]
    pub args: Option<Value>,
    #[serde(default)]
    pub jit_grant: Option<JitGrantRequest>,
}

#[derive(Debug, Clone, Serialize)]
pub struct InspectedConnect {
    pub agent_did: String,
    pub app_origin: String,
    pub account_label: String,
    pub account_id_hash: String,
    pub challenge: String,
    pub callback_url: String,
    pub pre_rotation: bool,
    pub portable: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct ConfirmedConnect {
    pub connect_proof: String,
    pub callback_url: String,
    pub agent: AgentSummary,
}

/// Transport-neutral view of the request-proof headers on one `POST /a2a` call.
///
/// Layer 2 never touches HTTP types; the A2A adapter copies raw header field
/// values here (in arrival order, so duplicate headers fail closed inside
/// `verify_a2a_request_traced`).
#[derive(Debug, Clone, Default)]
pub struct RequestProofHeaders {
    pub authorization: Vec<String>,
    pub signature: Vec<String>,
    pub signature_input: Vec<String>,
    pub content_digest: Vec<String>,
    pub a2a_target_did: Vec<String>,
}

impl RequestProofHeaders {
    /// Profile 1: `Authorization: Bearer <request-proof+jwt>` (legacy `SignetProof` accepted).
    pub fn bearer(token: &str) -> Self {
        Self {
            authorization: vec![format!("Bearer {token}")],
            ..Default::default()
        }
    }

    /// Profile 2: RFC 9421 HTTP Message Signatures + RFC 9530 `Content-Digest`.
    pub fn http_message(proof: &crate::identity::HttpMessageProof) -> Self {
        Self {
            authorization: Vec::new(),
            signature: vec![proof.signature.clone()],
            signature_input: vec![proof.signature_input.clone()],
            content_digest: vec![proof.content_digest.clone()],
            a2a_target_did: vec![proof.a2a_target_did.clone()],
        }
    }
}

#[derive(Default)]
struct DidRefreshGate {
    in_flight: HashMap<String, Arc<Mutex<Option<Instant>>>>,
}

impl DidRefreshGate {
    async fn lock_for(&mut self, did: &str) -> Arc<Mutex<Option<Instant>>> {
        if self.in_flight.len() > 2048 {
            self.in_flight.retain(|_, v| Arc::strong_count(v) > 1);
        }
        self.in_flight
            .entry(did.to_owned())
            .or_insert_with(|| Arc::new(Mutex::new(None)))
            .clone()
    }
}

pub struct RuntimeConfig {
    pub public_base_url: Option<String>,
    pub visibility: Option<CardVisibility>,
    pub history_dir: Option<PathBuf>,
    pub approval_webhook: Option<url::Url>,
    pub egress: EgressClient,
    pub otel: Option<OtelConfig>,
}

impl Default for RuntimeConfig {
    fn default() -> Self {
        Self {
            public_base_url: None,
            visibility: None,
            history_dir: None,
            approval_webhook: None,
            egress: EgressClient::hardened().expect("build hardened egress client"),
            otel: None,
        }
    }
}

pub struct WalletService {
    pub store: Arc<dyn PolicyStore>,
    pub custody: Arc<dyn CustodyBackend>,
    registry: std::sync::RwLock<CapabilityRegistry>,
    pub(crate) pack_store: Arc<SqlitePolicyStore>,
    pub(crate) authoring_lock: Mutex<()>,
    pub egress: EgressClient,
    pub public_history: std::sync::RwLock<String>,
    pub history_dir: Option<PathBuf>,
    pub owner_token: String,
    events: broadcast::Sender<WalletEvent>,
    notifier: Arc<dyn ApprovalNotifier>,
    refresh_gate: Mutex<DidRefreshGate>,
    pub telemetry: Arc<TelemetrySink>,
}

impl WalletService {
    pub fn registry(&self) -> CapabilityRegistry {
        self.registry.read().expect("registry lock").clone()
    }

    /// Deterministic authority summary for an installed operation, computed
    /// from the exact manifest digest the registry will execute.
    pub fn operation_inspection(
        &self,
        op: &str,
    ) -> Result<crate::providers::declarative::Inspection> {
        self.registry()
            .get(op)?
            .inspection()
            .ok_or_else(|| anyhow::anyhow!("operation {op} provides no inspection summary"))
    }

    pub async fn is_protected(&self) -> Result<bool> {
        self.pack_store.protected().await
    }

    pub async fn list_packs(&self) -> Result<Vec<Value>> {
        let _guard = self.authoring_lock.lock().await;
        self.pack_store.list_packs().await
    }

    pub async fn install_pack(
        self: Arc<Self>,
        pack: crate::packs::VerifiedPack,
        trace: TraceContext,
    ) -> Result<crate::packs::Receipt> {
        let value = self.install_pack_consented(pack, None, None, trace).await?;
        Ok(serde_json::from_value(value)?)
    }

    pub(crate) async fn install_pack_consented(
        self: Arc<Self>,
        pack: crate::packs::VerifiedPack,
        input_digest: Option<String>,
        consent: Option<crate::decisions::Proof>,
        trace: TraceContext,
    ) -> Result<Value> {
        // Finish the SQLite commit, snapshot publication and receipt even if the HTTP caller disconnects.
        tokio::spawn(async move {
            let _guard = self.authoring_lock.lock().await;
            let digest = match input_digest {
                Some(d) => d,
                None => identity::sha256_hex(&identity::canonical_json_bytes(&json!({
                    "pack_id": pack.receipt.pack_id,
                    "version": pack.receipt.version,
                    "pack_sha256": pack.receipt.pack_sha256,
                }))?),
            };
            let (pending, owner_consent) = match self
                .begin_admin_consent("pack.install", &digest, consent.as_ref())
                .await?
            {
                crate::decisions::AdminConsentSession::Recovered(out) => return Ok(out),
                crate::decisions::AdminConsentSession::Unprotected(c) => (None, c),
                crate::decisions::AdminConsentSession::Verified(p, c) => (Some(p), c),
            };
            let (receipt, next) = self
                .pack_store
                .install_pack_consented(
                    pack,
                    Some(self.registry()),
                    pending.as_ref(),
                    &owner_consent,
                )
                .await?;
            *self.registry.write().expect("registry lock") = next;
            self.telemetry.emit_event(
                &trace,
                ConnectionEventDraft {
                    category: "manifest",
                    event_type: "pack.installed",
                    surface: Some("owner"),
                    outcome: "ok",
                    audit: AuditFields {
                        pack_id: Some(receipt.pack_id.clone()),
                        publisher_did: receipt.publisher_did.clone(),
                        pack_sha256: Some(receipt.pack_sha256.clone()),
                        ..Default::default()
                    },
                    ..Default::default()
                },
            );
            let value = serde_json::to_value(&receipt)?;
            if let Some(pending) = pending {
                return self.finalize_admin_receipt(pending, value).await;
            }
            Ok(value)
        })
        .await?
    }

    pub async fn sweep_expired(&self, now: i64) -> Result<()> {
        let start = now_unix_ns();
        let expired = self.store.sweep_expired_tasks(now).await?;
        if expired.is_empty() {
            return Ok(());
        }
        let trace = TraceContext::from_traceparent(None);
        self.telemetry.record_span(SpanRecord {
            trace_id: trace.trace_id.clone(),
            span_id: trace.span_id.clone(),
            parent_span_id: None,
            name: "signet.task.sweep".into(),
            kind: 1,
            start_unix_ns: start,
            end_unix_ns: now_unix_ns(),
            ok: true,
            status_message: None,
            attributes: vec![Attr::int("signet.expired_tasks", expired.len() as i64)],
        });
        for task in expired {
            self.telemetry
                .metrics
                .record_task_transition(&task.state, task.op.as_deref().unwrap_or("_OTHER"));
            self.telemetry.emit_event(
                &trace,
                ConnectionEventDraft {
                    category: "task",
                    event_type: "task.expired",
                    outcome: "denied",
                    actor: Some("system:sweep".into()),
                    surface: Some("cli"),
                    agent_did: Some(task.iss.clone()),
                    task_id: Some(task.id.clone()),
                    grant_id: task.grant_id.clone(),
                    op: task.op.clone(),
                    reason_code: Some("approval_expired".into()),
                    ..Default::default()
                },
            );
            self.emit_task_event("task_updated", &task, None).await;
        }
        Ok(())
    }

    fn policy_evaluation<'a>(
        &'a self,
        trace: &'a TraceContext,
    ) -> crate::pdp::PolicyEvaluation<'a> {
        crate::pdp::PolicyEvaluation {
            egress: &self.egress,
            custody: self.custody.as_ref(),
            telemetry: self.telemetry.as_ref(),
            trace,
        }
    }

    pub fn subscribe_events(&self) -> broadcast::Receiver<WalletEvent> {
        self.events.subscribe()
    }

    pub fn release_instance_lock(&self) {
        if let Ok(mut guard) = self.pack_store.instance_lock.lock() {
            let _ = guard.take();
        }
    }

    pub fn current_history(&self) -> String {
        self.public_history
            .read()
            .expect("public_history rwlock")
            .clone()
    }

    pub async fn wallet_info(&self) -> Result<WalletInfo> {
        let registry = self.registry();
        let s = self.store.settings().await?;
        Ok(WalletInfo {
            protected: self.is_protected().await?,
            wallet_did: s.wallet_did,
            wallet_scid: s.wallet_scid,
            public_base_url: s.public_base_url,
            agent_card_visibility: s.agent_card_visibility,
            operations: registry.specs(),
            authorization: s.authorization,
        })
    }

    pub async fn update_settings(
        &self,
        public_base_url: Option<&str>,
        visibility: Option<CardVisibility>,
    ) -> Result<WalletSettings> {
        let _guard = self.authoring_lock.lock().await;
        let digest = identity::sha256_hex(&identity::canonical_json_bytes(&json!({
            "public_base_url": public_base_url,
            "agent_card_visibility": visibility.map(|v| v.as_str()),
        }))?);
        let (pending, owner_consent) = match self
            .begin_admin_consent("settings.update", &digest, None)
            .await?
        {
            crate::decisions::AdminConsentSession::Recovered(out) => {
                return Ok(serde_json::from_value(out)?);
            }
            crate::decisions::AdminConsentSession::Unprotected(c) => (None, c),
            crate::decisions::AdminConsentSession::Verified(p, c) => (Some(p), c),
        };
        self.pack_store
            .update_settings_consented(
                public_base_url,
                visibility,
                None,
                pending.as_ref(),
                &owner_consent,
            )
            .await
    }

    pub(crate) async fn update_settings_consented(
        &self,
        raw_input: &Value,
        public_base_url: Option<&str>,
        visibility: Option<CardVisibility>,
        authorization: Option<(&crate::pdp::PolicySettings, &crate::pdp::PolicySettings)>,
        consent: Option<&crate::decisions::Proof>,
    ) -> Result<Value> {
        let _guard = self.authoring_lock.lock().await;
        let digest = identity::sha256_hex(&identity::canonical_json_bytes(raw_input)?);
        let (pending, owner_consent) = match self
            .begin_admin_consent("settings.update", &digest, consent)
            .await?
        {
            crate::decisions::AdminConsentSession::Recovered(out) => return Ok(out),
            crate::decisions::AdminConsentSession::Unprotected(c) => (None, c),
            crate::decisions::AdminConsentSession::Verified(p, c) => (Some(p), c),
        };
        let updated = self
            .pack_store
            .update_settings_consented(
                public_base_url,
                visibility,
                authorization,
                pending.as_ref(),
                &owner_consent,
            )
            .await?;
        let value = serde_json::to_value(updated)?;
        if let Some(pending) = pending {
            return self.finalize_admin_receipt(pending, value).await;
        }
        Ok(value)
    }

    pub async fn list_accounts(&self) -> Vec<AccountSummary> {
        let registry = self.registry();
        let mut accounts = Vec::new();
        for (handle, provider) in self.custody.accounts().await {
            let network_approved = self
                .custody
                .connection(&handle)
                .await
                .map(|c| c.network.active());
            accounts.push(AccountSummary {
                operations: registry.operations_for_provider(&provider),
                handle,
                provider,
                network_approved,
            });
        }
        accounts
    }

    // Record the safe result in the same transaction as the consent so a
    // restart between commit and signing can recover the original receipt.
    async fn record_account_change(
        tx: &mut sqlx::SqliteConnection,
        pending: Option<&mut crate::decisions::PendingAdminConsent>,
        result: &Value,
    ) -> Result<()> {
        if let Some(pending) = pending {
            pending.claims["result"] = result.clone();
            crate::decisions::consume_admin_tx(tx, pending).await?;
        } else {
            sqlx::query(
                "INSERT OR REPLACE INTO settings(key,value) VALUES('owner_change_sequence',?)",
            )
            .bind(identity::nonce())
            .execute(tx)
            .await?;
        }
        Ok(())
    }

    async fn commit_account_change(
        &self,
        tx: sqlx::Transaction<'_, sqlx::Sqlite>,
        protected: bool,
    ) -> Result<()> {
        if !protected {
            return Ok(tx.commit().await?);
        }
        let dir = self
            .pack_store
            .manifest_dir
            .parent()
            .context("missing wallet directory")?;
        tx.commit()
            .await
            .context(crate::decisions::OwnerConsentError::AccountInterrupted)?;
        crate::vault::finish_account_change(dir)
            .context(crate::decisions::OwnerConsentError::AccountInterrupted)
    }

    pub async fn preview_network(&self, handle: &str) -> Result<crate::network::Review> {
        let _lease = self.pack_store.writer_lease()?;
        let connection = self
            .custody
            .connection(handle)
            .await
            .context("no private connection")?;
        connection.probe().await?;
        connection.review(handle)
    }

    pub async fn change_network_trust(
        &self,
        handle: &str,
        review_id: Option<&str>,
        trace: &TraceContext,
    ) -> Result<()> {
        self.change_network_trust_consented(handle, review_id, None, trace)
            .await
            .map(|_| ())
    }

    pub(crate) async fn change_network_trust_consented(
        &self,
        handle: &str,
        review_id: Option<&str>,
        consent: Option<&crate::decisions::Proof>,
        trace: &TraceContext,
    ) -> Result<Value> {
        let _lease = self.pack_store.writer_lease()?;
        let _guard = self.authoring_lock.lock().await;
        let digest = identity::sha256_hex(&identity::canonical_json_bytes(&json!({
            "handle": handle,
            "review_id": review_id,
        }))?);
        let (mut pending, _owner_consent) = match self
            .begin_admin_consent("account.network", &digest, consent)
            .await?
        {
            crate::decisions::AdminConsentSession::Recovered(out) => return Ok(out),
            crate::decisions::AdminConsentSession::Unprotected(c) => (None, c),
            crate::decisions::AdminConsentSession::Verified(p, c) => (Some(p), c),
        };
        if let Some(id) = review_id {
            let connection = self
                .custody
                .connection(handle)
                .await
                .context("no private connection")?;
            ensure!(
                connection.review(handle)?.review_id == id,
                "stale network review"
            );
            connection.probe().await?;
        }
        let (mut tx, _write_lease) = self.pack_store.begin_write().await?;
        let value = json!({"network_approved": review_id.is_some()});
        Self::record_account_change(&mut tx, pending.as_mut(), &value).await?;
        self.custody.set_network_trust(handle, review_id).await?;
        self.commit_account_change(tx, pending.is_some()).await?;
        self.telemetry.emit_event(
            trace,
            ConnectionEventDraft {
                category: "account",
                event_type: if review_id.is_some() {
                    "account.network_approved"
                } else {
                    "account.network_revoked"
                },
                surface: Some("owner"),
                outcome: "ok",
                audit: AuditFields {
                    credential_handle: Some(handle.into()),
                    ..Default::default()
                },
                ..Default::default()
            },
        );
        if let Some(pending) = pending {
            return self.finalize_admin_receipt(pending, value).await;
        }
        Ok(value)
    }

    pub async fn connect_account(
        &self,
        handle: String,
        credential: Credential,
    ) -> Result<AccountSummary> {
        self.connect_account_traced(handle, credential, &TraceContext::from_traceparent(None))
            .await
    }

    pub async fn connect_account_traced(
        &self,
        handle: String,
        credential: Credential,
        trace: &TraceContext,
    ) -> Result<AccountSummary> {
        let value = self
            .connect_account_consented(handle, credential, None, trace)
            .await?;
        Ok(serde_json::from_value(value)?)
    }

    pub(crate) async fn connect_account_consented(
        &self,
        handle: String,
        credential: Credential,
        consent: Option<&crate::decisions::Proof>,
        trace: &TraceContext,
    ) -> Result<Value> {
        let result = self
            .connect_account_inner(handle, credential, consent, trace)
            .await;
        if result.is_err() {
            self.owner_failure(
                trace,
                "account",
                "account.connect_failed",
                "credential_rejected",
                None,
                None,
            );
        }
        result
    }
    async fn connect_account_inner(
        &self,
        handle: String,
        credential: Credential,
        consent: Option<&crate::decisions::Proof>,
        trace: &TraceContext,
    ) -> Result<Value> {
        let registry = self.registry();
        let provider = credential.provider_kind().to_owned();
        let operations = registry.operations_for_provider(&provider);
        let pdp_bearer = matches!(&credential, Credential::HttpAuth { provider, auth, .. }
            if provider == "authzen" && auth.kind() == "bearer");
        ensure!(
            !operations.is_empty() || pdp_bearer,
            "unsupported credential provider"
        );
        let network_approved = credential.connection().map(|_| false);
        let _lease = self.pack_store.writer_lease()?;
        let _guard = self.authoring_lock.lock().await;
        let digest = identity::sha256_hex(&identity::canonical_json_bytes(&json!({
            "handle": handle,
            "credential": credential,
        }))?);
        let (mut pending, _owner_consent) = match self
            .begin_admin_consent("account.connect", &digest, consent)
            .await?
        {
            crate::decisions::AdminConsentSession::Recovered(out) => return Ok(out),
            crate::decisions::AdminConsentSession::Unprotected(c) => (None, c),
            crate::decisions::AdminConsentSession::Verified(p, c) => (Some(p), c),
        };
        let (mut tx, _write_lease) = self.pack_store.begin_write().await?;
        let summary = AccountSummary {
            network_approved,
            handle: handle.clone(),
            provider: provider.clone(),
            operations,
        };
        let value = serde_json::to_value(summary)?;
        Self::record_account_change(&mut tx, pending.as_mut(), &value).await?;
        self.custody.connect(handle.clone(), credential).await?;
        self.commit_account_change(tx, pending.is_some()).await?;
        self.telemetry.emit_event(
            trace,
            ConnectionEventDraft {
                category: "account",
                event_type: "account.connected",
                audit: AuditFields {
                    provider: Some(provider.clone()),
                    credential_handle: Some(handle.clone()),
                    ..Default::default()
                },
                outcome: "ok",
                op: Some(provider.clone()),
                decision: Some("connected".into()),
                ..Default::default()
            },
        );
        if let Some(pending) = pending {
            return self.finalize_admin_receipt(pending, value).await;
        }
        Ok(value)
    }

    pub async fn disconnect_account(&self, handle: &str) -> Result<()> {
        self.disconnect_account_traced(handle, &TraceContext::from_traceparent(None))
            .await
    }
    pub async fn disconnect_account_traced(
        &self,
        handle: &str,
        trace: &TraceContext,
    ) -> Result<()> {
        self.disconnect_account_consented(handle, None, trace)
            .await
            .map(|_| ())
    }
    pub(crate) async fn disconnect_account_consented(
        &self,
        handle: &str,
        consent: Option<&crate::decisions::Proof>,
        trace: &TraceContext,
    ) -> Result<Value> {
        let _lease = self.pack_store.writer_lease()?;
        let _guard = self.authoring_lock.lock().await;
        let digest = identity::sha256_hex(&identity::canonical_json_bytes(&json!({
            "handle": handle,
        }))?);
        let (mut pending, _owner_consent) = match self
            .begin_admin_consent("account.disconnect", &digest, consent)
            .await?
        {
            crate::decisions::AdminConsentSession::Recovered(out) => return Ok(out),
            crate::decisions::AdminConsentSession::Unprotected(c) => (None, c),
            crate::decisions::AdminConsentSession::Verified(p, c) => (Some(p), c),
        };
        // Unissued proposals have no handle yet. Invalidate reviews that
        // could have selected this account before its handle can be reused.
        let accounts = self.custody.accounts().await;
        let provider = accounts.get(handle).context("unknown credential handle")?;
        let operations = self.registry().operations_for_provider(provider);
        let (mut tx, _write_lease) = self.pack_store.begin_write().await?;
        let value = json!({"deleted": handle});
        Self::record_account_change(&mut tx, pending.as_mut(), &value).await?;
        let revoked = self
            .pack_store
            .revoke_credential_tx(&mut tx, handle, &operations)
            .await?;
        self.custody.disconnect(handle).await?;
        self.commit_account_change(tx, pending.is_some()).await?;
        self.telemetry.emit_event(
            trace,
            ConnectionEventDraft {
                category: "account",
                event_type: "account.disconnected",
                outcome: "ok",
                decision: Some("disconnected".into()),
                audit: AuditFields {
                    credential_handle: Some(handle.into()),
                    revoked_grants: Some(i64::try_from(revoked).unwrap_or(i64::MAX)),
                    ..Default::default()
                },
                ..Default::default()
            },
        );
        if let Some(pending) = pending {
            return self.finalize_admin_receipt(pending, value).await;
        }
        Ok(value)
    }

    pub(crate) async fn start_oauth_consented(
        &self,
        oauth: &crate::oauth::Flow,
        setup: crate::oauth::Connect,
        input_value: &Value,
        consent: Option<&crate::decisions::Proof>,
    ) -> Result<Value> {
        let _guard = self.authoring_lock.lock().await;
        let digest = identity::sha256_hex(&identity::canonical_json_bytes(input_value)?);
        let (pending, _owner_consent) = match self
            .begin_admin_consent("oauth.start", &digest, consent)
            .await?
        {
            crate::decisions::AdminConsentSession::Recovered(out) => return Ok(out),
            crate::decisions::AdminConsentSession::Unprotected(c) => (None, c),
            crate::decisions::AdminConsentSession::Verified(p, c) => (Some(p), c),
        };
        let url = oauth.start(&self.egress, setup).await?;
        if let Some(pending) = pending {
            let (mut tx, _write_lease) = self.pack_store.begin_write().await?;
            crate::decisions::consume_admin_tx(&mut tx, &pending).await?;
            tx.commit().await?;
            return self
                .finalize_admin_receipt(pending, json!({"authorization_url": url}))
                .await;
        }
        Ok(json!({"authorization_url": url}))
    }

    pub(crate) async fn set_operation_listings_consented(
        &self,
        did: &str,
        operations: &[String],
        consent: Option<&crate::decisions::Proof>,
        trace: &TraceContext,
    ) -> Result<Value> {
        let _guard = self.authoring_lock.lock().await;
        let digest = identity::sha256_hex(&identity::canonical_json_bytes(&json!({
            "did": did,
            "operations": operations,
        }))?);
        let (pending, owner_consent) = match self
            .begin_admin_consent("agent.listings", &digest, consent)
            .await?
        {
            crate::decisions::AdminConsentSession::Recovered(out) => return Ok(out),
            crate::decisions::AdminConsentSession::Unprotected(c) => (None, c),
            crate::decisions::AdminConsentSession::Verified(p, c) => (Some(p), c),
        };
        self.pack_store
            .set_operation_listings_consented(
                did,
                operations,
                &self.registry(),
                pending.as_ref(),
                &owner_consent,
            )
            .await?;
        self.telemetry.emit_event(
            trace,
            ConnectionEventDraft {
                category: "agent",
                event_type: "agent.operation_listings_updated",
                surface: Some("owner"),
                outcome: "ok",
                agent_did: Some(did.to_owned()),
                decision: Some("updated".into()),
                ..Default::default()
            },
        );
        let value = json!({"operations": operations});
        if let Some(pending) = pending {
            return self.finalize_admin_receipt(pending, value).await;
        }
        Ok(value)
    }

    pub(crate) async fn enroll_approver_consented(
        &self,
        key: &crate::decisions::Approver,
        consent: Option<&crate::decisions::Proof>,
    ) -> Result<Value> {
        key.validate()?;
        let _guard = self.authoring_lock.lock().await;
        let digest = identity::sha256_hex(&identity::canonical_json_bytes(&serde_json::to_value(
            key,
        )?)?);
        let (pending, owner_consent) = match self
            .begin_admin_consent("approver.enroll", &digest, consent)
            .await?
        {
            crate::decisions::AdminConsentSession::Recovered(out) => return Ok(out),
            crate::decisions::AdminConsentSession::Unprotected(c) => (None, c),
            crate::decisions::AdminConsentSession::Verified(p, c) => (Some(p), c),
        };
        self.pack_store
            .enroll_approver(key, pending.as_ref(), &owner_consent)
            .await?;
        let value = json!({"approver_id": key.approver_id});
        if let Some(pending) = pending {
            return self.finalize_admin_receipt(pending, value).await;
        }
        Ok(value)
    }

    pub(crate) async fn remove_approver_consented(
        &self,
        id: &str,
        consent: Option<&crate::decisions::Proof>,
    ) -> Result<Option<Value>> {
        let _guard = self.authoring_lock.lock().await;
        let digest = identity::sha256_hex(&identity::canonical_json_bytes(
            &json!({"approver_id": id}),
        )?);
        let (pending, owner_consent) = match self
            .begin_admin_consent("approver.remove", &digest, consent)
            .await?
        {
            crate::decisions::AdminConsentSession::Recovered(out) => return Ok(Some(out)),
            crate::decisions::AdminConsentSession::Unprotected(c) => (None, c),
            crate::decisions::AdminConsentSession::Verified(p, c) => (Some(p), c),
        };
        let removed = self
            .pack_store
            .remove_approver(id, pending.as_ref(), &owner_consent)
            .await?;
        if !removed {
            return Ok(None);
        }
        let value = json!({"removed": id});
        if let Some(pending) = pending {
            return Ok(Some(self.finalize_admin_receipt(pending, value).await?));
        }
        Ok(Some(value))
    }

    pub(crate) async fn issue_bridge_consented(
        &self,
        label: &str,
        consent: Option<&crate::decisions::Proof>,
    ) -> Result<Value> {
        let _guard = self.authoring_lock.lock().await;
        let digest =
            identity::sha256_hex(&identity::canonical_json_bytes(&json!({"label": label}))?);
        let (pending, owner_consent) = match self
            .begin_admin_consent("bridge_token.issue", &digest, consent)
            .await?
        {
            crate::decisions::AdminConsentSession::Recovered(out) => return Ok(out),
            crate::decisions::AdminConsentSession::Unprotected(c) => (None, c),
            crate::decisions::AdminConsentSession::Verified(p, c) => (Some(p), c),
        };
        let value = self
            .pack_store
            .issue_bridge(label, pending.as_ref(), &owner_consent)
            .await?;
        if let Some(pending) = pending {
            return self.finalize_admin_receipt(pending, value).await;
        }
        Ok(value)
    }

    pub async fn history(&self, did: &str) -> Result<String> {
        if let Some(dir) = &self.history_dir {
            let name = identity_filename(did);
            let path = dir.join(name);
            if path.try_exists()? {
                ensure!(
                    std::fs::metadata(&path)?.len() <= 1_048_576,
                    "history too large"
                );
                return Ok(tokio::fs::read_to_string(path).await?);
            }
        }
        identity::fetch_history(did).await
    }

    pub async fn list_agents(&self) -> Result<Vec<AgentSummary>> {
        self.store.list_agents().await
    }

    pub async fn disconnect_agent(&self, did: &str) -> Result<()> {
        self.disconnect_agent_traced(did, &TraceContext::from_traceparent(None))
            .await
    }

    pub async fn disconnect_agent_traced(&self, did: &str, trace: &TraceContext) -> Result<()> {
        self.store.disconnect_agent(did).await?;
        self.telemetry.emit_event(
            trace,
            ConnectionEventDraft {
                category: "connect",
                event_type: "agent.disconnected",
                outcome: "ok",
                agent_did: Some(did.to_owned()),
                decision: Some("disconnected".into()),
                ..Default::default()
            },
        );
        Ok(())
    }

    pub(crate) fn owner_failure(
        &self,
        trace: &TraceContext,
        category: &'static str,
        event_type: &'static str,
        reason: &str,
        grant_id: Option<String>,
        task_id: Option<String>,
    ) {
        self.telemetry.emit_event(
            trace,
            ConnectionEventDraft {
                category,
                event_type,
                outcome: "denied",
                reason_code: Some(reason.into()),
                decision: Some("deny".into()),
                surface: Some("owner"),
                grant_id,
                task_id,
                ..Default::default()
            },
        );
    }

    pub async fn create_grant(&self, grant: &NewGrant) -> Result<GrantSummary> {
        self.create_grant_traced(grant, &TraceContext::from_traceparent(None))
            .await
    }

    pub async fn create_grant_traced(
        &self,
        grant: &NewGrant,
        trace: &TraceContext,
    ) -> Result<GrantSummary> {
        let result = self.create_grant_inner(grant, trace).await;
        if result.is_err() {
            self.owner_failure(
                trace,
                "grant",
                "grant.create_rejected",
                "grant_rejected",
                None,
                None,
            );
        }
        result
    }
    async fn create_grant_inner(
        &self,
        grant: &NewGrant,
        trace: &TraceContext,
    ) -> Result<GrantSummary> {
        let registry = self.registry();
        let child = trace.child();
        let start_ns = now_unix_ns();
        let connected = self.custody.accounts().await;
        let cred_provider = connected
            .get(&grant.credential_handle)
            .ok_or_else(|| anyhow!("unknown credential handle"))?;
        validate_provider_operation(&registry, cred_provider, &grant.op)?;
        let summary = self.store.create_grant(grant, &registry).await?;
        let end_ns = now_unix_ns();
        self.telemetry
            .metrics
            .record_grant_decision(&summary.op, "created");
        self.telemetry.record_span(SpanRecord {
            trace_id: child.trace_id.clone(),
            span_id: child.span_id.clone(),
            parent_span_id: child.parent_span_id.clone(),
            name: "signet.owner.grant.create".into(),
            kind: 1,
            start_unix_ns: start_ns,
            end_unix_ns: end_ns,
            ok: true,
            status_message: None,
            attributes: vec![
                Attr::str("signet.agent_did", &summary.agent_did),
                Attr::str("signet.grant_id", &summary.id),
                Attr::str("signet.op", &summary.op),
            ],
        });
        self.telemetry.emit_event(
            &child,
            ConnectionEventDraft {
                category: "grant",
                event_type: "grant.created",
                audit: self.grant_audit(&summary),
                outcome: "ok",
                agent_did: Some(summary.agent_did.clone()),
                grant_id: Some(summary.id.clone()),
                op: Some(summary.op.clone()),
                decision: Some("allow".into()),
                used_calls: Some(summary.used_calls),
                limit_calls: summary.limit_calls,
                step_up: Some(summary.step_up),
                duration_ms: Some((end_ns.saturating_sub(start_ns)) / 1_000_000),
                ..Default::default()
            },
        );
        Ok(summary)
    }

    pub async fn list_grants(&self) -> Result<Vec<GrantSummary>> {
        self.store.list_grants().await
    }

    pub async fn revoke_grant(&self, id: &str) -> Result<()> {
        self.revoke_grant_traced(id, &TraceContext::from_traceparent(None))
            .await
    }

    pub async fn revoke_grant_traced(&self, id: &str, trace: &TraceContext) -> Result<()> {
        self.local_revoke(id, trace).await.map(|_| ())
    }
    pub(crate) async fn revoke_with(&self, cmd: &Command, trace: &TraceContext) -> Result<()> {
        let id = cmd.target.as_str();
        let result = self.revoke_grant_inner(cmd, trace).await;
        if result.is_err() {
            self.owner_failure(
                trace,
                "grant",
                "grant.revoke_failed",
                "revoke_failed",
                Some(id.into()),
                None,
            );
        }
        result
    }
    async fn revoke_grant_inner(&self, cmd: &Command, trace: &TraceContext) -> Result<()> {
        let id = cmd.target.as_str();
        let child = trace.child();
        let start_ns = now_unix_ns();
        if !self.store.record_revocation(cmd).await? {
            return Ok(());
        }
        let revoked = self
            .store
            .list_grants()
            .await
            .ok()
            .and_then(|gs| gs.into_iter().find(|g| g.id == id));
        let end_ns = now_unix_ns();
        self.telemetry
            .metrics
            .record_grant_decision("grant", "revoked");
        self.telemetry.record_span(SpanRecord {
            trace_id: child.trace_id.clone(),
            span_id: child.span_id.clone(),
            parent_span_id: child.parent_span_id.clone(),
            name: "signet.owner.grant.revoke".into(),
            kind: 1,
            start_unix_ns: start_ns,
            end_unix_ns: end_ns,
            ok: true,
            status_message: None,
            attributes: vec![Attr::str("signet.grant_id", id)],
        });
        self.telemetry.emit_event(
            &child,
            ConnectionEventDraft {
                category: "grant",
                event_type: "grant.revoked",
                outcome: "ok",
                agent_did: revoked.as_ref().map(|g| g.agent_did.clone()),
                audit: revoked
                    .as_ref()
                    .map(|g| self.grant_audit(g))
                    .unwrap_or_default(),
                grant_id: Some(id.to_owned()),
                decision: Some("revoked".into()),
                duration_ms: Some((end_ns.saturating_sub(start_ns)) / 1_000_000),
                ..Default::default()
            },
        );
        Ok(())
    }

    pub async fn list_tasks(&self, filter: TaskFilter) -> Result<Vec<TaskRecord>> {
        self.store.list_tasks(filter).await
    }

    /// Build and DID-sign the wallet's A2A 1.0 Agent Card (`/.well-known/agent-card.json`).
    pub async fn build_signed_agent_card(&self) -> Result<Value> {
        let registry = self.registry();
        let settings = self.store.settings().await?;
        let mut skills = vec![json!({
            "id": "signet.grant.request.v1",
            "name": "Request Standing Grant",
            "description": "Request owner approval for a bounded delegated grant.",
            "tags": ["signet", "grant"]
        })];
        if settings.agent_card_visibility == CardVisibility::Full {
            for spec in registry.specs() {
                skills.push(json!({
                    "id": spec.operation,
                    "name": spec.operation,
                    "description": spec.description,
                    "tags": ["signet", spec.provider]
                }));
            }
        }
        self.sign_card(
            &settings,
            skills,
            json!({"uri": crate::discovery::URI, "required": false}),
        )
        .await
    }

    pub async fn discovery_card(
        &self,
        hdr: &Header,
        claims: &RequestProofClaims,
    ) -> Result<(Value, usize)> {
        let registry = self.registry();
        let settings = self.store.settings().await?;
        let rows = self.store.discovery_rows(&claims.iss, &hdr.kid).await?;
        let mut skills = Vec::new();
        let mut operations = Vec::new();
        for (op, pin, usable) in rows {
            let Ok(a) = registry.get(&op) else {
                continue;
            };
            if pin.as_deref() != a.manifest_digest() || !crate::discovery::disclosable(a.as_ref()) {
                continue;
            }
            skills.push(json!({"id":op,"name":op,"description":a.description(),"tags":["signet"]}));
            operations.push(
                json!({"op":op, "description":a.description(), "input_schema":a.input_schema(),
                "access_hint":if usable {"grant_present"} else {"approval_required"}}),
            );
        }
        let count = operations.len();
        let issued_at = identity::now();
        let entry = json!({"uri":crate::discovery::URI, "required":false, "params":{
            "wallet_did":settings.wallet_did, "agent_did":claims.iss,
            "request_sha256":claims.content_sha256, "issued_at":issued_at,
            "expires_at":issued_at + 60, "operations":operations}});
        let card = self.sign_card(&settings, skills, entry).await?;
        ensure!(
            serde_json::to_vec(&card)?.len() <= crate::discovery::MAX_CARD_BYTES,
            "discovery catalog too large"
        );
        Ok((card, count))
    }

    async fn sign_card(
        &self,
        settings: &WalletSettings,
        skills: Vec<Value>,
        discovery: Value,
    ) -> Result<Value> {
        let card = json!({
            "name": "Signet Wallet Agent",
            "description": "Deterministic owner-controlled Signet credential wallet.",
            "version": "1.0.0",
            "supportedInterfaces": [{
                "url": format!("{}/a2a", settings.public_base_url),
                "protocolBinding": "JSONRPC",
                "protocolVersion": "1.0"
            }],
            "capabilities": {
                "streaming": true,
                "pushNotifications": false,
                "extendedAgentCard": true,
                "extensions": [{
                    "uri": "urn:signet:protocol:v1",
                    "required": true,
                    "params": {
                        "wallet_did": settings.wallet_did,
                        "wallet_scid": settings.wallet_scid,
                        "proof_header": "Authorization",
                        "proof_scheme": "Bearer",
                        "proof_profiles": ["rfc9421", identity::REQUEST_PROOF_TYP, identity::AGS_REQUEST_PROOF_TYP],
                        "supported_algs": ["EdDSA", "ES256"],
                        "rfc9421": {
                            "headers": ["content-digest", "a2a-target-did", "signature-input", "signature"],
                            "required_components": identity::RFC9421_REQUIRED_COMPONENTS,
                            "supported_algs": identity::RFC9421_SUPPORTED_ALGS,
                            "tag": identity::REQUEST_INTEGRITY_PURPOSE
                        }
                    }
                },discovery]
            },
            "securitySchemes": {
                "bearer": {
                    "httpAuthSecurityScheme": {
                        "scheme": "Bearer",
                        "bearerFormat": "request-proof+jwt",
                        "description": "Content-bound request-integrity JWS"
                    }
                }
            },
            "securityRequirements": [
                {
                    "schemes": {
                        "bearer": { "list": [] }
                    }
                }
            ],
            "defaultInputModes": ["application/json"],
            "defaultOutputModes": ["application/json"],
            "skills": skills
        });
        self.custody.sign_agent_card(card).await
    }

    async fn verify_connect(
        &self,
        req: &SignedConnectRequest,
    ) -> Result<(
        Header,
        RequestProofClaims,
        ConnectPayload,
        String,
        identity::History,
    )> {
        let wallet = self.store.wallet_did();
        let (hdr, proof) = identity::inspect::<RequestProofClaims>(&req.proof_jws)?;
        proof.check_with_purposes(
            &wallet,
            req.payload_json.as_bytes(),
            identity::now(),
            &[REQUEST_INTEGRITY_PURPOSE, PEER_ONBOARDING_PURPOSE],
        )?;
        let payload: ConnectPayload = serde_json::from_str(&req.payload_json)?;
        payload.check(&wallet)?;
        let raw = self.history(&proof.iss).await?;
        let hist = identity::validate_history(&proof.iss, &raw)?;
        identity::verify_with_keys(
            &req.proof_jws,
            &hdr,
            &REQUEST_PROOF_TYPS,
            &hist.did,
            hist.deactivated,
            &hist.auth_keys,
        )?;
        Ok((hdr, proof, payload, raw, hist))
    }

    pub async fn inspect_connect_request(
        &self,
        req: &SignedConnectRequest,
    ) -> Result<InspectedConnect> {
        self.inspect_connect_request_traced(req, &TraceContext::from_traceparent(None))
            .await
    }

    pub async fn inspect_connect_request_traced(
        &self,
        req: &SignedConnectRequest,
        trace: &TraceContext,
    ) -> Result<InspectedConnect> {
        let child = trace.child();
        let start_ns = now_unix_ns();
        let res = self.verify_connect(req).await;
        let end_ns = now_unix_ns();
        let duration_ms = (end_ns.saturating_sub(start_ns)) / 1_000_000;
        match res {
            Ok((hdr, proof, claims, _, hist)) => {
                self.telemetry.record_span(SpanRecord {
                    trace_id: child.trace_id.clone(),
                    span_id: child.span_id.clone(),
                    parent_span_id: child.parent_span_id.clone(),
                    name: "signet.owner.connect.inspect".into(),
                    kind: 1,
                    start_unix_ns: start_ns,
                    end_unix_ns: end_ns,
                    ok: true,
                    status_message: None,
                    attributes: vec![
                        Attr::str("signet.agent_did", &proof.iss),
                        Attr::str("signet.app_origin", &claims.app_origin),
                    ],
                });
                self.telemetry.emit_event(
                    &child,
                    ConnectionEventDraft {
                        category: "connect",
                        event_type: "connect.inspected",
                        audit: AuditFields::verified_proof(&hdr, &proof),
                        outcome: "ok",
                        agent_did: Some(proof.iss.clone()),
                        app_origin: Some(claims.app_origin.clone()),
                        account_label: Some(claims.account_label.clone()),
                        decision: Some("inspected".into()),
                        duration_ms: Some(duration_ms),
                        ..Default::default()
                    },
                );
                Ok(InspectedConnect {
                    agent_did: proof.iss,
                    app_origin: claims.app_origin,
                    account_label: claims.account_label,
                    account_id_hash: claims.account_id_hash,
                    challenge: claims.challenge,
                    callback_url: claims.callback_url,
                    pre_rotation: hist.pre_rotation,
                    portable: hist.portable,
                })
            }
            Err(err) => {
                self.telemetry
                    .metrics
                    .record_auth_failure("connect", "invalid_connect_request");
                self.telemetry.record_span(SpanRecord {
                    trace_id: child.trace_id.clone(),
                    span_id: child.span_id.clone(),
                    parent_span_id: child.parent_span_id.clone(),
                    name: "signet.owner.connect.inspect".into(),
                    kind: 1,
                    start_unix_ns: start_ns,
                    end_unix_ns: end_ns,
                    ok: false,
                    status_message: Some("invalid_connect_request".into()),
                    attributes: vec![],
                });
                self.telemetry.emit_event(
                    &child,
                    ConnectionEventDraft {
                        category: "connect",
                        event_type: "connect.rejected",
                        outcome: "denied",
                        decision: Some("deny".into()),
                        reason_code: Some("invalid_connect_request".into()),
                        duration_ms: Some(duration_ms),
                        ..Default::default()
                    },
                );
                Err(err)
            }
        }
    }

    /// Browser-mediated Connect step 2: owner confirmed the exact `app_origin` + `account_label`.
    /// Pins Bob's `did:webvh`, marks Bob connected, and signs `signet-connect-proof+jwt`.
    pub async fn confirm_connect(&self, req: &SignedConnectRequest) -> Result<ConfirmedConnect> {
        self.confirm_connect_traced(req, &TraceContext::from_traceparent(None))
            .await
    }

    pub async fn confirm_connect_traced(
        &self,
        req: &SignedConnectRequest,
        trace: &TraceContext,
    ) -> Result<ConfirmedConnect> {
        let _guard = self.authoring_lock.lock().await;
        let digest = identity::sha256_hex(&identity::canonical_json_bytes(&serde_json::to_value(
            req,
        )?)?);
        let (pending, owner_consent) = match self
            .begin_admin_consent("connect.confirm", &digest, None)
            .await?
        {
            crate::decisions::AdminConsentSession::Recovered(_) => {
                anyhow::bail!(crate::decisions::OwnerConsentError::Invalid);
            }
            crate::decisions::AdminConsentSession::Unprotected(c) => (None, c),
            crate::decisions::AdminConsentSession::Verified(p, c) => (Some(p), c),
        };
        self.confirm_connect_inner(req, pending.as_ref(), &owner_consent, trace)
            .await
    }

    pub(crate) async fn confirm_connect_consented(
        &self,
        req: &SignedConnectRequest,
        consent: Option<&crate::decisions::Proof>,
        trace: &TraceContext,
    ) -> Result<Value> {
        let _guard = self.authoring_lock.lock().await;
        let digest = identity::sha256_hex(&identity::canonical_json_bytes(&serde_json::to_value(
            req,
        )?)?);
        let (pending, owner_consent) = match self
            .begin_admin_consent("connect.confirm", &digest, consent)
            .await?
        {
            crate::decisions::AdminConsentSession::Recovered(out) => return Ok(out),
            crate::decisions::AdminConsentSession::Unprotected(c) => (None, c),
            crate::decisions::AdminConsentSession::Verified(p, c) => (Some(p), c),
        };
        let confirmed = self
            .confirm_connect_inner(req, pending.as_ref(), &owner_consent, trace)
            .await?;
        let value = serde_json::to_value(confirmed)?;
        if let Some(pending) = pending {
            return self.finalize_admin_receipt(pending, value).await;
        }
        Ok(value)
    }

    async fn confirm_connect_inner(
        &self,
        req: &SignedConnectRequest,
        pending: Option<&crate::decisions::PendingAdminConsent>,
        owner_consent: &crate::decisions::OwnerConsent,
        trace: &TraceContext,
    ) -> Result<ConfirmedConnect> {
        let child = trace.child();
        let start_ns = now_unix_ns();
        let (hdr, proof, claims, raw_history, _) = match self.verify_connect(req).await {
            Ok(v) => v,
            Err(err) => {
                let end_ns = now_unix_ns();
                self.telemetry
                    .metrics
                    .record_auth_failure("connect", "invalid_connect_request");
                self.telemetry.record_span(SpanRecord {
                    trace_id: child.trace_id.clone(),
                    span_id: child.span_id.clone(),
                    parent_span_id: child.parent_span_id.clone(),
                    name: "signet.owner.connect.confirm".into(),
                    kind: 1,
                    start_unix_ns: start_ns,
                    end_unix_ns: end_ns,
                    ok: false,
                    status_message: Some("invalid_connect_request".into()),
                    attributes: vec![],
                });
                self.telemetry.emit_event(
                    &child,
                    ConnectionEventDraft {
                        category: "connect",
                        event_type: "connect.rejected",
                        outcome: "denied",
                        decision: Some("deny".into()),
                        reason_code: Some("invalid_connect_request".into()),
                        ..Default::default()
                    },
                );
                return Err(err);
            }
        };
        let now = identity::now();
        let signed_card = self.build_signed_agent_card().await?;
        let card_sha256 = identity::sha256_hex(&identity::canonical_json_bytes(&signed_card)?);
        let settings = self.store.settings().await?;
        let proof_claims = ConnectProofClaims {
            iss: settings.wallet_did,
            wallet_scid: settings.wallet_scid,
            aud: proof.iss.clone(),
            app_origin: claims.app_origin.clone(),
            account_id_hash: claims.account_id_hash,
            challenge: claims.challenge.clone(),
            card_sha256,
            iat: now,
            exp: now + 120,
        };
        let connect_proof = self
            .custody
            .sign_jws(CONNECT_PROOF_TYP, &serde_json::to_value(&proof_claims)?)
            .await?;

        let agent = self
            .pack_store
            .upsert_agent_consented(
                &proof.iss,
                &raw_history,
                AgentConnection {
                    app_origin: claims.app_origin.clone(),
                    account_label: claims.account_label.clone(),
                    proof_jti: proof.jti.clone(),
                    challenge: claims.challenge,
                    proof_expires_at: proof.exp,
                },
                pending,
                owner_consent,
            )
            .await?;
        let end_ns = now_unix_ns();
        self.telemetry.record_span(SpanRecord {
            trace_id: child.trace_id.clone(),
            span_id: child.span_id.clone(),
            parent_span_id: child.parent_span_id.clone(),
            name: "signet.owner.connect.confirm".into(),
            kind: 1,
            start_unix_ns: start_ns,
            end_unix_ns: end_ns,
            ok: true,
            status_message: None,
            attributes: vec![
                Attr::str("signet.agent_did", &proof.iss),
                Attr::str("signet.app_origin", &claims.app_origin),
            ],
        });
        self.telemetry.emit_event(
            &child,
            ConnectionEventDraft {
                category: "connect",
                event_type: "connect.confirmed",
                audit: AuditFields::verified_proof(&hdr, &proof),
                outcome: "ok",
                agent_did: Some(proof.iss),
                app_origin: Some(claims.app_origin),
                account_label: Some(claims.account_label),
                decision: Some("allow".into()),
                duration_ms: Some((end_ns.saturating_sub(start_ns)) / 1_000_000),
                ..Default::default()
            },
        );
        Ok(ConfirmedConnect {
            connect_proof,
            callback_url: claims.callback_url,
            agent,
        })
    }

    async fn ensure_fresh_projection(
        &self,
        did: &str,
        kid: Option<&str>,
        trace: &TraceContext,
    ) -> Result<()> {
        let rec = self
            .store
            .get_agent(did)
            .await?
            .ok_or_else(|| PolicyDenied("unconnected agent".into()))?;
        if !rec.summary.connected || rec.summary.deactivated {
            return Err(PolicyDenied("agent disconnected or deactivated".into()).into());
        }
        let proj = rec.projection;
        let age = identity::now() - proj.refreshed;
        let unknown_kid = kid.is_some_and(|k| !proj.auth_keys.contains_key(k));
        if age < 300 && !(unknown_kid && age >= 10) {
            return Ok(());
        }

        let per_did_lock = self.refresh_gate.lock().await.lock_for(did).await;
        let mut last_failed = per_did_lock.lock().await;

        let current = self
            .store
            .get_agent(did)
            .await?
            .ok_or_else(|| PolicyDenied("unconnected agent".into()))?
            .projection;
        let current_age = identity::now() - current.refreshed;
        let still_unknown = kid.is_some_and(|k| !current.auth_keys.contains_key(k));
        if current_age < 300 && !(still_unknown && current_age >= 10) {
            return Ok(());
        }

        if let Some(failed_at) = *last_failed
            && failed_at.elapsed() < REFRESH_BACKOFF
        {
            ensure!(
                current_age < 300,
                "agent identity refresh backed off after recent failure"
            );
            return Ok(());
        }

        match self.history(did).await {
            Ok(raw) => {
                let refreshed = self.store.upsert_agent(did, &raw, None).await?;
                let next = self
                    .store
                    .get_agent(did)
                    .await?
                    .ok_or_else(|| anyhow!("agent missing after refresh"))?;
                let rotated = current.auth_keys != next.projection.auth_keys;
                for event in ["agent.did_refreshed", "agent.deactivated"] {
                    if event == "agent.deactivated"
                        && (current.deactivated || !refreshed.deactivated)
                    {
                        continue;
                    }
                    self.telemetry.emit_event(
                        trace,
                        ConnectionEventDraft {
                            category: "agent",
                            event_type: event,
                            outcome: "ok",
                            actor: Some("system:refresh".into()),
                            agent_did: Some(did.into()),
                            rotated_key: Some(rotated),
                            audit: AuditFields {
                                old_version_id: Some(current.version_id.clone()),
                                new_version_id: Some(refreshed.version_id.clone()),
                                ..Default::default()
                            },
                            ..Default::default()
                        },
                    );
                }
                *last_failed = None;
                Ok(())
            }
            Err(err) => {
                *last_failed = Some(Instant::now());
                Err(err)
            }
        }
    }

    /// Authenticate and verify an incoming A2A 1.0 HTTP request using one of the
    /// accepted transport proof profiles:
    /// - `Authorization: Bearer <request-proof+jwt>` (or legacy `SignetProof`), or
    /// - RFC 9421 HTTP Message Signatures + RFC 9530 `Content-Digest` headers.
    pub async fn verify_a2a_request(
        &self,
        proof_headers: &RequestProofHeaders,
        raw_body: &[u8],
    ) -> Result<(Header, RequestProofClaims)> {
        self.verify_a2a_request_traced(
            proof_headers,
            raw_body,
            &TraceContext::from_traceparent(None),
        )
        .await
    }

    pub async fn verify_a2a_request_traced(
        &self,
        proof_headers: &RequestProofHeaders,
        raw_body: &[u8],
        trace: &TraceContext,
    ) -> Result<(Header, RequestProofClaims)> {
        let child = trace.child();
        let start_ns = now_unix_ns();
        let outcome = self.verify_a2a_inner(proof_headers, raw_body, trace).await;
        let end_ns = now_unix_ns();
        let duration_ms = (end_ns.saturating_sub(start_ns)) / 1_000_000;
        match outcome {
            Ok((hdr, claims)) => {
                self.telemetry.record_span(SpanRecord {
                    trace_id: child.trace_id.clone(),
                    span_id: child.span_id.clone(),
                    parent_span_id: child.parent_span_id.clone(),
                    name: "signet.auth.verify".into(),
                    kind: 1,
                    start_unix_ns: start_ns,
                    end_unix_ns: end_ns,
                    ok: true,
                    status_message: None,
                    attributes: vec![
                        Attr::str("signet.agent_did", &claims.iss),
                        Attr::str("signet.proof_typ", &hdr.typ),
                        Attr::str("signet.caller_kid", &hdr.kid),
                        Attr::str("signet.proof_purpose", &claims.purpose),
                        Attr::str("signet.proof_jti", &claims.jti),
                        Attr::str("signet.content_sha256", &claims.content_sha256),
                        Attr::int("signet.proof_exp", claims.exp),
                    ],
                });
                Ok((hdr, claims))
            }
            Err((err, reason, issuer)) => {
                self.telemetry.metrics.record_auth_failure("a2a", reason);
                self.telemetry.record_span(SpanRecord {
                    trace_id: child.trace_id.clone(),
                    span_id: child.span_id.clone(),
                    parent_span_id: child.parent_span_id.clone(),
                    name: "signet.auth.verify".into(),
                    kind: 1,
                    start_unix_ns: start_ns,
                    end_unix_ns: end_ns,
                    ok: false,
                    status_message: Some(reason.to_owned()),
                    attributes: issuer
                        .as_deref()
                        .filter(|did| {
                            did.starts_with("did:webvh:")
                                && did.len() <= 512
                                && did
                                    .bytes()
                                    .all(|b| b.is_ascii_alphanumeric() || b":._%-".contains(&b))
                        })
                        .map(|iss| vec![Attr::str("signet.claimed_agent_did", iss)])
                        .unwrap_or_default(),
                });
                self.telemetry.emit_event(
                    &child,
                    ConnectionEventDraft {
                        category: "a2a",
                        event_type: "a2a.auth_rejected",
                        outcome: "denied",

                        decision: Some("deny".into()),
                        reason_code: Some(reason.to_owned()),
                        duration_ms: Some(duration_ms),
                        ..Default::default()
                    },
                );
                Err(err)
            }
        }
    }

    async fn verify_a2a_inner(
        &self,
        proof_headers: &RequestProofHeaders,
        raw_body: &[u8],
        trace: &TraceContext,
    ) -> std::result::Result<
        (Header, RequestProofClaims),
        (anyhow::Error, &'static str, Option<String>),
    > {
        let RequestProofHeaders {
            authorization,
            signature,
            signature_input,
            content_digest,
            a2a_target_did,
        } = proof_headers;
        if [
            authorization,
            signature,
            signature_input,
            content_digest,
            a2a_target_did,
        ]
        .iter()
        .any(|values| values.len() > 1)
        {
            return Err((anyhow!("duplicate proof header"), "duplicate_header", None));
        }
        let bearer = authorization.first().map(String::as_str);
        let has_http_signature = !signature.is_empty() || !signature_input.is_empty();
        match (bearer, has_http_signature) {
            (Some(_), true) => Err((
                anyhow!("request carries both Authorization and RFC 9421 signature headers"),
                "dual_authentication",
                None,
            )),
            (Some(auth), false) => self.verify_bearer_proof(auth, raw_body, trace).await,
            (None, true) => {
                self.verify_http_message_proof(
                    signature_input.first().map(String::as_str),
                    signature.first().map(String::as_str),
                    content_digest.first().map(String::as_str),
                    a2a_target_did.first().map(String::as_str),
                    raw_body,
                    trace,
                )
                .await
            }
            (None, false) => Err((
                anyhow!("missing request proof headers"),
                "missing_authorization",
                None,
            )),
        }
    }

    /// RFC 9421 + RFC 9530 transport proof: `Signature-Input`, `Signature`,
    /// `Content-Digest` and `A2A-Target-DID` headers over the exact raw body.
    #[allow(clippy::too_many_arguments)]
    async fn verify_http_message_proof(
        &self,
        signature_input: Option<&str>,
        signature: Option<&str>,
        content_digest: Option<&str>,
        a2a_target_did: Option<&str>,
        raw_body: &[u8],
        trace: &TraceContext,
    ) -> std::result::Result<
        (Header, RequestProofClaims),
        (anyhow::Error, &'static str, Option<String>),
    > {
        let sig_input_raw = signature_input.ok_or_else(|| {
            (
                anyhow!("missing Signature-Input header"),
                "malformed_signature_input",
                None,
            )
        })?;
        let sig_raw = signature.ok_or_else(|| {
            (
                anyhow!("missing Signature header"),
                "malformed_signature",
                None,
            )
        })?;
        let parsed = identity::parse_http_message_signature(sig_input_raw, sig_raw)
            .map_err(|e| (anyhow!("{e}"), e.reason, None))?;
        let iss = parsed.kid.split('#').next().unwrap_or_default().to_owned();
        let issuer = Some(iss.clone());
        let digest_value = content_digest.ok_or_else(|| {
            (
                anyhow!("missing Content-Digest header"),
                "malformed_content_digest",
                issuer.clone(),
            )
        })?;
        let digest = identity::parse_content_digest_value(digest_value)
            .map_err(|e| (anyhow!("{e}"), e.reason, issuer.clone()))?;
        if !bool::from(subtle::ConstantTimeEq::ct_eq(
            digest.as_slice(),
            &identity::sha256_bytes(raw_body)[..],
        )) {
            return Err((
                anyhow!("Content-Digest does not match the exact request body"),
                "digest_mismatch",
                issuer,
            ));
        }
        let target_did = a2a_target_did.ok_or_else(|| {
            (
                anyhow!("missing A2A-Target-DID header"),
                "malformed_target_did",
                issuer.clone(),
            )
        })?;
        let wallet_did = self.store.wallet_did();
        if target_did != wallet_did {
            return Err((
                anyhow!("A2A-Target-DID does not name this wallet"),
                "audience_mismatch",
                issuer,
            ));
        }
        let claims = RequestProofClaims {
            iss: iss.clone(),
            aud: target_did.to_owned(),
            purpose: parsed.tag.clone(),
            content_sha256: identity::sha256_hex(raw_body),
            jti: parsed.nonce.clone(),
            iat: parsed.created,
            exp: parsed.expires,
        };
        let hdr = Header {
            alg: parsed.alg.clone(),
            typ: identity::RFC9421_PROFILE.into(),
            kid: parsed.kid.clone(),
        };
        claims
            .validate_claims(
                &wallet_did,
                raw_body,
                identity::now(),
                &[identity::REQUEST_INTEGRITY_PURPOSE],
            )
            .map_err(|reason| (anyhow!(reason), reason, Some(iss.clone())))?;
        let rec = self
            .authorize_enrolled_agent(&claims.iss, Some(&hdr.kid), trace)
            .await?;
        identity::verify_http_message_signature(
            &parsed,
            digest_value,
            target_did,
            "POST",
            &rec.projection.did,
            rec.projection.deactivated,
            &rec.projection.auth_keys,
        )
        .map_err(|e| (e, "invalid_signature", Some(iss.clone())))?;
        self.record_proof_nonce(&claims).await?;
        Ok((hdr, claims))
    }

    async fn verify_bearer_proof(
        &self,
        raw_auth: &str,
        raw_body: &[u8],
        trace: &TraceContext,
    ) -> std::result::Result<
        (Header, RequestProofClaims),
        (anyhow::Error, &'static str, Option<String>),
    > {
        let token = raw_auth
            .strip_prefix("Bearer ")
            .or_else(|| raw_auth.strip_prefix("SignetProof "))
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                (
                    anyhow!("expected Authorization: Bearer <jws> or SignetProof <jws>"),
                    "malformed_authorization",
                    None,
                )
            })?;

        let (hdr, claims) = identity::inspect::<RequestProofClaims>(token)
            .map_err(|e| (e, "malformed_proof", None))?;
        let iss = claims.iss.clone();
        let now = identity::now();
        claims
            .validate_claims(
                &self.store.wallet_did(),
                raw_body,
                now,
                &[identity::REQUEST_INTEGRITY_PURPOSE],
            )
            .map_err(|reason| (anyhow!(reason), reason, None))?;
        let rec = self
            .authorize_enrolled_agent(&claims.iss, Some(&hdr.kid), trace)
            .await?;
        identity::verify_with_keys(
            token,
            &hdr,
            &REQUEST_PROOF_TYPS,
            &rec.projection.did,
            rec.projection.deactivated,
            &rec.projection.auth_keys,
        )
        .map_err(|e| (e, "invalid_signature", Some(iss.clone())))?;

        self.record_proof_nonce(&claims).await?;
        Ok((hdr, claims))
    }

    async fn record_proof_nonce(
        &self,
        claims: &RequestProofClaims,
    ) -> std::result::Result<(), (anyhow::Error, &'static str, Option<String>)> {
        let fresh_nonce = self
            .store
            .record_nonce(&claims.iss, &claims.jti, claims.exp + 30)
            .await
            .map_err(|e| (e, "store_error", Some(claims.iss.clone())))?;
        if !fresh_nonce {
            return Err((
                anyhow!("replayed request proof jti"),
                "replay_jti",
                Some(claims.iss.clone()),
            ));
        }
        Ok(())
    }

    async fn authorize_enrolled_agent(
        &self,
        iss: &str,
        kid: Option<&str>,
        trace: &TraceContext,
    ) -> std::result::Result<AgentRecord, (anyhow::Error, &'static str, Option<String>)> {
        self.ensure_fresh_projection(iss, kid, trace)
            .await
            .map_err(|e| {
                let reason = if e.downcast_ref::<PolicyDenied>().is_some() {
                    "unconnected_agent"
                } else {
                    "did_resolution_failed"
                };
                (e, reason, Some(iss.to_owned()))
            })?;

        let rec = self
            .store
            .get_agent(iss)
            .await
            .map_err(|e| (e, "store_error", Some(iss.to_owned())))?
            .ok_or_else(|| {
                (
                    anyhow::Error::from(PolicyDenied("unconnected agent".into())),
                    "unconnected_agent",
                    Some(iss.to_owned()),
                )
            })?;
        if !(rec.summary.connected && !rec.summary.deactivated) {
            return Err((
                PolicyDenied("agent disconnected or deactivated".to_owned()).into(),
                "unconnected_agent",
                Some(iss.to_owned()),
            ));
        }
        Ok(rec)
    }

    pub(crate) fn grant_audit(&self, grant: &GrantSummary) -> AuditFields {
        let registry = self.registry();
        let adapter = registry.get(&grant.op).ok();
        AuditFields {
            manifest_sha256: grant.manifest_sha256.clone(),
            grant_version: Some(grant.version),
            pinned_kid: grant.pinned_kid.clone(),
            credential_handle: Some(grant.credential_handle.clone()),
            grant_expires_at: grant.expires_at,
            provider: adapter.as_ref().map(|a| a.provider_kind().into()),
            enforcement_boundary: adapter
                .as_ref()
                .map(|a| boundary_label(a.meta().boundary).into()),
            target_ref: adapter.as_ref().and_then(|a| a.audit_target(&grant.target)),
            budget_spent: grant.budget_max.map(|_| grant.budget_spent),
            budget_max: grant.budget_max,
            budget_unit: adapter
                .as_ref()
                .and_then(|a| a.meta().budget_field)
                .map(|field| {
                    grant.target["currency"]
                        .as_str()
                        .map(|c| format!("minor:{c}"))
                        .unwrap_or(field)
                }),
            ..Default::default()
        }
    }

    fn task_audit(&self, task: &TaskRecord, grant: Option<&GrantSummary>) -> AuditFields {
        let registry = self.registry();
        let mut audit = grant.map(|g| self.grant_audit(g)).unwrap_or_default();
        if task.action == "invoke" {
            audit.target_ref = task
                .op
                .as_deref()
                .and_then(|op| registry.get(op).ok())
                .and_then(|adapter| adapter.audit_execution_target(task.payload.get("args")?));
        }
        audit.canonical_request_digest = Some(task.canonical_request_digest.clone());
        audit
    }

    async fn execute_working_task(
        &self,
        registry: &CapabilityRegistry,
        task: TaskRecord,
        trace: &TraceContext,
    ) -> Result<TaskRecord> {
        let op = task
            .op
            .as_deref()
            .ok_or_else(|| anyhow!("task missing operation"))?;
        let gid = task
            .grant_id
            .as_deref()
            .ok_or_else(|| anyhow!("working task missing grant_id"))?;
        let cred_handle = task
            .credential_handle
            .as_deref()
            .ok_or_else(|| anyhow!("working task missing credential_handle"))?;
        let fallback;
        let grant = if let Some(snapshot) = task.decided_grant.as_deref() {
            snapshot
        } else {
            fallback = self
                .store
                .list_grants()
                .await?
                .into_iter()
                .find(|g| g.id == gid)
                .ok_or_else(|| anyhow!("missing execution grant"))?;
            &fallback
        };
        let args = task
            .normalized_args
            .as_ref()
            .context("missing authorized arguments")?;
        let decision = task
            .decision
            .as_ref()
            .context("missing committed decision")?;
        ensure!(
            decision.verdict == crate::pdp::PdpVerdict::Allow
                && decision.selected_grant_id.as_deref() == Some(gid)
                && decision.grant_revision == Some(grant.version)
                && decision.request_digest == task.canonical_request_digest,
            "invalid dispatch binding"
        );
        let adapter = registry.get(op)?;
        let provider = adapter.provider_kind();
        let idem_key = adapter.meta().supports_idempotency_key.then(|| {
            identity::sha256_hex(
                format!("{}:{}:{}", task.wallet_scid, task.iss, task.request_id).as_bytes(),
            )
        });

        let child = trace.child();
        let start_ns = now_unix_ns();
        let exec_res = async {
            let _lease = self
                .pack_store
                .writer_lease()
                .context(crate::providers::BeforeDispatch("writer_unavailable"))?;
            self.store
                .verify_dispatch_manifest(grant, adapter.manifest_digest())
                .await
                .map_err(|err| {
                    let reason = if err.to_string() == "manifest_drift" {
                        "manifest_drift"
                    } else {
                        "dispatch_check_failed"
                    };
                    err.context(crate::providers::BeforeDispatch(reason))
                })?;
            let connection = self.custody.connection(cred_handle).await;
            let egress = self
                .egress
                .for_account(connection)
                .await
                .context(crate::providers::BeforeDispatch("network_unavailable"))?;
            let permit =
                crate::policy::DispatchPermit::new(self.store.clone(), &task, grant, decision)
                    .context(crate::providers::BeforeDispatch("dispatch_check_failed"))?;
            let egress = egress.guarded(permit);
            egress.check_dispatch().await?;
            let now = identity::now();
            let task_remaining = task
                .expires_at
                .checked_sub(now)
                .and_then(|v| u64::try_from(v).ok())
                .filter(|v| *v > 0)
                .context(crate::providers::BeforeDispatch("task_expired"))?;
            let remaining = grant
                .expires_at
                .map(|e| {
                    e.checked_sub(now)
                        .and_then(|v| u64::try_from(v).ok())
                        .filter(|v| *v > 0)
                        .context(crate::providers::BeforeDispatch("grant_expired"))
                })
                .transpose()?;
            let remaining_seconds = match adapter.meta().boundary {
                crate::providers::EnforcementBoundary::TargetEnforced { max_ttl_secs } => {
                    let bound = decision
                        .effective_bounds
                        .as_ref()
                        .and_then(|b| b.max_artifact_ttl)
                        .filter(|v| *v > 0 && max_ttl_secs > 0)
                        .context(crate::providers::BeforeDispatch(
                            "invalid_artifact_lifetime",
                        ))?
                        .min(max_ttl_secs);
                    remaining.map_or(bound, |r| r.min(bound))
                }
                crate::providers::EnforcementBoundary::WalletExecuted => {
                    remaining.map_or(task_remaining, |r| r.min(task_remaining))
                }
            };
            adapter
                .execute(
                    self.custody.as_ref(),
                    &egress,
                    cred_handle,
                    idem_key.as_deref(),
                    &grant.target,
                    args,
                    crate::providers::DispatchBounds {
                        remaining_seconds,
                        max_response_bytes: decision
                            .mandatory_bounds
                            .max_response_bytes
                            .unwrap_or(crate::providers::RESPONSE_LIMIT),
                    },
                )
                .await
        }
        .await;
        let end_ns = now_unix_ns();
        let duration_ms = (end_ns.saturating_sub(start_ns)) / 1_000_000;

        match exec_res {
            Ok(dispatch) => {
                let audit = AuditFields {
                    artifact_sha256: identity::canonical_json_bytes(&dispatch.payload)
                        .ok()
                        .map(|b| identity::sha256_hex(&b)),
                    artifact_expires_at: dispatch.artifact_expires_at,
                    provider_status: dispatch.provider_status.map(i64::from),
                    ..self.task_audit(&task, Some(grant))
                };
                self.telemetry
                    .metrics
                    .record_provider_execution(provider, op, "ok");
                self.telemetry.record_span(SpanRecord {
                    trace_id: child.trace_id.clone(),
                    span_id: child.span_id.clone(),
                    parent_span_id: child.parent_span_id.clone(),
                    name: "signet.provider.execute".into(),
                    kind: 1,
                    start_unix_ns: start_ns,
                    end_unix_ns: end_ns,
                    ok: true,
                    status_message: None,
                    attributes: vec![
                        Attr::str("signet.provider", provider),
                        Attr::str("signet.op", op),
                        Attr::str("signet.boundary", boundary_label(adapter.meta().boundary)),
                    ],
                });
                let completed = self
                    .store
                    .transition_task(
                        TaskTransition::Complete {
                            task_id: task.id.clone(),
                            artifact: dispatch.payload,
                            artifact_expires_at: dispatch.artifact_expires_at,
                        },
                        registry,
                    )
                    .await?;
                self.telemetry
                    .metrics
                    .record_task_transition(&completed.state, op);
                self.telemetry.emit_event(
                    &child,
                    ConnectionEventDraft {
                        category: "task",
                        event_type: "task.completed",
                        audit,
                        outcome: "ok",
                        agent_did: Some(completed.iss.clone()),
                        grant_id: completed.grant_id.clone(),
                        task_id: Some(completed.id.clone()),
                        context_id: Some(completed.context_id.clone()),
                        request_id: Some(completed.request_id.clone()),
                        op: completed.op.clone(),
                        decision: Some("allow".into()),
                        used_calls: Some(grant.used_calls),
                        limit_calls: grant.limit_calls,
                        duration_ms: Some(duration_ms),
                        ..Default::default()
                    },
                );
                self.emit_task_event("task_updated", &completed, None).await;
                Ok(completed)
            }
            Err(err) => {
                let before = err.downcast_ref::<crate::providers::BeforeDispatch>();
                let reason = before.map_or("outcome_unknown", |e| e.0);
                self.telemetry
                    .metrics
                    .record_provider_execution(provider, op, "error");
                self.telemetry.record_span(SpanRecord {
                    trace_id: child.trace_id.clone(),
                    span_id: child.span_id.clone(),
                    parent_span_id: child.parent_span_id.clone(),
                    name: "signet.provider.execute".into(),
                    kind: 1,
                    start_unix_ns: start_ns,
                    end_unix_ns: end_ns,
                    ok: false,
                    status_message: Some(reason.into()),
                    attributes: vec![
                        Attr::str("signet.provider", provider),
                        Attr::str("signet.op", op),
                    ],
                });
                let failed = self
                    .store
                    .transition_task(
                        TaskTransition::Fail {
                            task_id: task.id.clone(),
                            error: reason.into(),
                            release_quota: before.is_some(),
                        },
                        registry,
                    )
                    .await?;
                self.telemetry
                    .metrics
                    .record_task_transition(&failed.state, op);
                self.telemetry.emit_event(
                    &child,
                    ConnectionEventDraft {
                        category: "task",
                        event_type: "task.failed",
                        audit: AuditFields {
                            provider_status: err
                                .downcast_ref::<ProviderStatus>()
                                .map(|s| i64::from(s.0)),
                            ..self.task_audit(&failed, failed.decided_grant.as_deref())
                        },
                        outcome: "failed",
                        agent_did: Some(failed.iss.clone()),
                        grant_id: failed.grant_id.clone(),
                        task_id: Some(failed.id.clone()),
                        context_id: Some(failed.context_id.clone()),
                        request_id: Some(failed.request_id.clone()),
                        op: failed.op.clone(),
                        used_calls: failed.decided_grant.as_ref().map(|g| g.used_calls),
                        limit_calls: failed.decided_grant.as_ref().and_then(|g| g.limit_calls),
                        reason_code: Some(reason.into()),
                        duration_ms: Some(duration_ms),
                        ..Default::default()
                    },
                );
                self.emit_task_event("task_updated", &failed, None).await;
                Ok(failed)
            }
        }
    }

    async fn emit_task_event(&self, kind: &str, task: &TaskRecord, summary: Option<Value>) {
        self.notifier
            .notify(WalletEvent {
                kind: kind.to_owned(),
                task_id: task.id.clone(),
                context_id: task.context_id.clone(),
                iss: task.iss.clone(),
                op: task.op.clone(),
                grant_id: task.grant_id.clone(),
                state: task.state.clone(),
                expires_at: task.expires_at,
                expires_utc: task.expires_utc.clone(),
                summary,
            })
            .await;
    }

    /// Handle A2A 1.0 `SendMessage` / `SendStreamingMessage` after HTTP proof verification.
    pub async fn handle_send_message_task(
        &self,
        hdr: &Header,
        claims: &RequestProofClaims,
        payload_val: Value,
        fallback_request_id: Option<&str>,
    ) -> Result<TaskRecord> {
        self.handle_send_message_task_traced(
            hdr,
            claims,
            payload_val,
            fallback_request_id,
            &TraceContext::from_traceparent(None),
        )
        .await
    }

    pub async fn handle_send_message_task_traced(
        &self,
        hdr: &Header,
        claims: &RequestProofClaims,
        mut payload_val: Value,
        fallback_request_id: Option<&str>,
        trace: &TraceContext,
    ) -> Result<TaskRecord> {
        let registry = self.registry();
        crate::a2a::normalize_task_integers(&mut payload_val, &registry)?;
        let payload: SendMessagePayload = serde_json::from_value(payload_val.clone())?;
        ensure!(
            payload.wallet_did == self.store.wallet_did(),
            "payload wallet_did mismatch"
        );
        let a2a_message_id = fallback_request_id
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        let request_id = payload
            .request_id
            .or_else(|| a2a_message_id.clone())
            .ok_or_else(|| anyhow!("SendMessage requires data.request_id or message.messageId"))?;
        let a2a_message_id = a2a_message_id.filter(|id| identity::valid_request_id(id));
        let canonical_digest = identity::sha256_hex(&identity::canonical_json_bytes(&payload_val)?);
        let op_label = payload
            .op
            .as_deref()
            .and_then(|op| registry.get(op).ok())
            .map(|a| a.operation())
            .unwrap_or("_OTHER")
            .to_owned();
        let input = CreateTaskInput {
            iss: claims.iss.clone(),
            caller_kid: hdr.kid.clone(),
            request_id: request_id.clone(),
            canonical_request_digest: canonical_digest,
            action: payload.action,
            op: payload.op,
            grant_id: payload.grant_id,
            payload: payload_val,
            jit_grant: payload.jit_grant,
        };

        let child = trace.child();
        let start_ns = now_unix_ns();
        let evaluator = self.policy_evaluation(&child);
        let created =
            retry_authorization(|| self.store.create_or_get_task(&input, &registry, &evaluator))
                .await;
        let end_ns = now_unix_ns();
        let policy_ms = (end_ns.saturating_sub(start_ns)) / 1_000_000;

        let task = match created {
            Ok(IdempotentTaskResult::Existing(existing)) => {
                self.telemetry
                    .metrics
                    .record_grant_decision(&op_label, "replay");
                self.telemetry.record_span(SpanRecord {
                    trace_id: child.trace_id.clone(),
                    span_id: child.span_id.clone(),
                    parent_span_id: child.parent_span_id.clone(),
                    name: "signet.policy.check".into(),
                    kind: 1,
                    start_unix_ns: start_ns,
                    end_unix_ns: end_ns,
                    ok: true,
                    status_message: None,
                    attributes: vec![
                        Attr::str("signet.decision", "replay"),
                        Attr::str("signet.task_id", &existing.id),
                    ],
                });
                self.telemetry.emit_event(
                    &child,
                    ConnectionEventDraft {
                        category: "task",
                        event_type: "task.idempotent_replay",
                        audit: self.task_audit(&existing, existing.decided_grant.as_deref()),
                        outcome: "ok",
                        agent_did: Some(existing.iss.clone()),
                        grant_id: existing.grant_id.clone(),
                        task_id: Some(existing.id.clone()),
                        context_id: Some(existing.context_id.clone()),
                        request_id: Some(existing.request_id.clone()),
                        a2a_message_id,
                        op: existing.op.clone(),
                        decision: Some("replay".into()),
                        duration_ms: Some(policy_ms),
                        ..Default::default()
                    },
                );
                existing
            }
            Ok(IdempotentTaskResult::PendingAuth(pending)) => {
                self.telemetry
                    .metrics
                    .record_grant_decision(&op_label, "require_approval");
                self.telemetry
                    .metrics
                    .record_task_transition(&pending.state, &op_label);
                self.telemetry.record_span(SpanRecord {
                    trace_id: child.trace_id.clone(),
                    span_id: child.span_id.clone(),
                    parent_span_id: child.parent_span_id.clone(),
                    name: "signet.policy.check".into(),
                    kind: 1,
                    start_unix_ns: start_ns,
                    end_unix_ns: end_ns,
                    ok: true,
                    status_message: None,
                    attributes: vec![
                        Attr::str("signet.decision", "require_approval"),
                        Attr::str("signet.task_id", &pending.id),
                    ],
                });
                self.telemetry.emit_event(
                    &child,
                    ConnectionEventDraft {
                        category: "task",
                        event_type: "task.auth_required",
                        audit: self.task_audit(&pending, pending.decided_grant.as_deref()),
                        outcome: "pending",
                        agent_did: Some(pending.iss.clone()),
                        grant_id: pending.grant_id.clone(),
                        task_id: Some(pending.id.clone()),
                        context_id: Some(pending.context_id.clone()),
                        request_id: Some(pending.request_id.clone()),
                        a2a_message_id,
                        op: pending.op.clone(),
                        decision: Some("require_approval".into()),
                        duration_ms: Some(policy_ms),
                        ..Default::default()
                    },
                );
                let summary = pending.summarize_args(&registry);
                self.emit_task_event("auth_required", &pending, summary)
                    .await;
                pending
            }
            Ok(IdempotentTaskResult::ExecuteNow(working)) => {
                self.telemetry
                    .metrics
                    .record_grant_decision(&op_label, "allow");
                self.telemetry.record_span(SpanRecord {
                    trace_id: child.trace_id.clone(),
                    span_id: child.span_id.clone(),
                    parent_span_id: child.parent_span_id.clone(),
                    name: "signet.policy.check".into(),
                    kind: 1,
                    start_unix_ns: start_ns,
                    end_unix_ns: end_ns,
                    ok: true,
                    status_message: None,
                    attributes: vec![
                        Attr::str("signet.decision", "allow"),
                        Attr::str("signet.task_id", &working.id),
                    ],
                });
                self.execute_working_task(&registry, working, &child)
                    .await?
            }
            Err(err) => {
                let reason = classify_policy_error(&err);
                let evaluated = err
                    .downcast_ref::<crate::policy::DeniedGrant>()
                    .map(|v| &v.grant);
                self.telemetry
                    .metrics
                    .record_grant_decision(&op_label, reason);
                self.telemetry.record_span(SpanRecord {
                    trace_id: child.trace_id.clone(),
                    span_id: child.span_id.clone(),
                    parent_span_id: child.parent_span_id.clone(),
                    name: "signet.policy.check".into(),
                    kind: 1,
                    start_unix_ns: start_ns,
                    end_unix_ns: end_ns,
                    ok: false,
                    status_message: Some(reason.to_owned()),
                    attributes: vec![
                        Attr::str("signet.agent_did", &claims.iss),
                        Attr::str("signet.reason_code", reason),
                    ],
                });
                self.telemetry.emit_event(
                    &child,
                    ConnectionEventDraft {
                        category: "a2a",
                        event_type: if reason == "request_conflict" {
                            "a2a.conflict"
                        } else {
                            "a2a.policy_denied"
                        },
                        outcome: "denied",
                        agent_did: Some(claims.iss.clone()),
                        audit: AuditFields {
                            canonical_request_digest: Some(input.canonical_request_digest.clone()),
                            ..evaluated.map(|g| self.grant_audit(g)).unwrap_or_default()
                        },
                        used_calls: evaluated.map(|g| g.used_calls),
                        limit_calls: evaluated.and_then(|g| g.limit_calls),
                        grant_id: input
                            .grant_id
                            .clone()
                            .filter(|id| identity::valid_request_id(id)),
                        request_id: Some(request_id).filter(|id| identity::valid_request_id(id)),
                        a2a_message_id,
                        op: Some(op_label),
                        decision: Some("deny".into()),
                        reason_code: Some(reason.to_owned()),
                        duration_ms: Some(policy_ms),
                        ..Default::default()
                    },
                );
                return Err(err);
            }
        };
        Ok(task)
    }

    /// Handle A2A 1.0 `SendMessage` after HTTP proof verification.
    pub async fn handle_send_message(
        &self,
        hdr: &Header,
        claims: &RequestProofClaims,
        payload_val: Value,
    ) -> Result<Value> {
        let task = self
            .handle_send_message_task(hdr, claims, payload_val, None)
            .await?;
        Ok(json!({ "task": task.to_a2a_task(identity::now()) }))
    }

    /// Handle A2A 1.0 `GetTask` after HTTP proof verification.
    pub async fn handle_get_task(
        &self,
        claims: &RequestProofClaims,
        task_id: &str,
    ) -> Result<Value> {
        self.handle_get_task_traced(claims, task_id, &TraceContext::from_traceparent(None))
            .await
    }

    pub async fn handle_get_task_traced(
        &self,
        claims: &RequestProofClaims,
        task_id: &str,
        trace: &TraceContext,
    ) -> Result<Value> {
        let task = self
            .store
            .get_task(task_id)
            .await?
            .ok_or_else(|| anyhow!("unknown task"))?;
        if task.iss != claims.iss {
            self.telemetry.emit_event(
                trace,
                ConnectionEventDraft {
                    category: "a2a",
                    event_type: "a2a.policy_denied",
                    outcome: "denied",
                    agent_did: Some(claims.iss.clone()),
                    task_id: Some(task_id.to_owned()),
                    decision: Some("deny".into()),
                    reason_code: Some("task_not_owned".into()),
                    ..Default::default()
                },
            );
            anyhow::bail!("caller does not own task");
        }
        let now = identity::now();
        if task.artifact.is_some() && task.artifact_expires_at.is_some_and(|exp| now >= exp) {
            self.telemetry.emit_event(
                trace,
                ConnectionEventDraft {
                    category: "task",
                    event_type: "task.expired_view",
                    outcome: "ok",
                    agent_did: Some(task.iss.clone()),
                    grant_id: task.grant_id.clone(),
                    task_id: Some(task.id.clone()),
                    context_id: Some(task.context_id.clone()),
                    request_id: Some(task.request_id.clone()),
                    op: task.op.clone(),
                    reason_code: Some("artifact_expired".into()),
                    ..Default::default()
                },
            );
        }
        Ok(task.to_a2a_task(now))
    }

    /// Handle A2A 1.0 `CancelTask` after HTTP proof verification.
    pub async fn handle_cancel_task(
        &self,
        claims: &RequestProofClaims,
        task_id: &str,
    ) -> Result<Value> {
        self.handle_cancel_task_traced(claims, task_id, &TraceContext::from_traceparent(None))
            .await
    }

    pub async fn handle_cancel_task_traced(
        &self,
        claims: &RequestProofClaims,
        task_id: &str,
        trace: &TraceContext,
    ) -> Result<Value> {
        let registry = self.registry();
        let canceled = self
            .store
            .transition_task(
                TaskTransition::Cancel {
                    task_id: task_id.to_owned(),
                    iss: claims.iss.clone(),
                },
                &registry,
            )
            .await?;
        let op_label = canceled.op.as_deref().unwrap_or("unknown");
        self.telemetry
            .metrics
            .record_task_transition(&canceled.state, op_label);
        self.telemetry.emit_event(
            trace,
            ConnectionEventDraft {
                category: "task",
                event_type: "task.canceled",
                outcome: "ok",
                agent_did: Some(canceled.iss.clone()),
                grant_id: canceled.grant_id.clone(),
                task_id: Some(canceled.id.clone()),
                context_id: Some(canceled.context_id.clone()),
                request_id: Some(canceled.request_id.clone()),
                op: canceled.op.clone(),
                decision: Some("canceled".into()),
                ..Default::default()
            },
        );
        self.emit_task_event("task_updated", &canceled, None).await;
        Ok(canceled.to_a2a_task(identity::now()))
    }

    /// Owner approves a `TASK_STATE_AUTH_REQUIRED` task (optionally narrowing limits).
    pub async fn approve_task(&self, task_id: &str, approval: TaskApproval) -> Result<TaskRecord> {
        self.approve_task_traced(task_id, approval, &TraceContext::from_traceparent(None))
            .await
    }

    pub async fn approve_task_traced(
        &self,
        task_id: &str,
        approval: TaskApproval,
        trace: &TraceContext,
    ) -> Result<TaskRecord> {
        self.local_task(Action::Approve, task_id, approval, trace)
            .await
            .map(|v| v.0)
    }

    /// Authoritative entry point for local task approval on both protected and
    /// unprotected wallets:
    /// - Unprotected wallet: delegates to `local_task` (bearer session).
    /// - Protected wallet, `grant_id.is_none()` (JIT / `request_grant`): requires
    ///   an Owner Key `signet.owner.admin.v1` signature (`task.approve_jit`).
    /// - Protected wallet, `grant_id.is_some()` (standing-grant step-up): requires
    ///   `approval == default` and a signed `signet.task.decision.v1` proof from
    ///   either the Owner Key or an enrolled Task Approver (`approve`).
    pub(crate) async fn approve_task_consented(
        &self,
        task_id: &str,
        approval: TaskApproval,
        raw_approval: &Value,
        proof: Option<crate::decisions::Proof>,
        trace: &TraceContext,
    ) -> Result<(TaskRecord, Value)> {
        let protected = self
            .pack_store
            .protected()
            .await
            .map_err(|_| anyhow!(crate::decisions::OwnerConsentError::Unavailable))?;
        if !protected {
            ensure!(
                proof.is_none(),
                crate::decisions::OwnerConsentError::Invalid
            );
            return self
                .local_task(Action::Approve, task_id, approval, trace)
                .await;
        }
        let task = self
            .store
            .get_task(task_id)
            .await?
            .ok_or_else(|| anyhow!("unknown task"))?;
        if task.state != STATE_AUTH_REQUIRED {
            let proof = proof.context(crate::decisions::OwnerConsentError::Required)?;
            let receipt = self
                .recover_task_approval(task_id, &approval, raw_approval, proof)
                .await?;
            return Ok((task, receipt));
        }
        if task.grant_id.is_none() {
            let digest = identity::sha256_hex(&identity::canonical_json_bytes(&json!({
                "task_id": task_id,
                "approval": raw_approval,
            }))?);
            let pending = match self
                .begin_admin_consent("task.approve_jit", &digest, proof.as_ref())
                .await?
            {
                crate::decisions::AdminConsentSession::Recovered(out) => {
                    let updated = self
                        .store
                        .get_task(task_id)
                        .await?
                        .context("missing task")?;
                    return Ok((updated, out["receipt"].clone()));
                }
                crate::decisions::AdminConsentSession::Unprotected(_) => {
                    anyhow::bail!(crate::decisions::OwnerConsentError::Unavailable);
                }
                crate::decisions::AdminConsentSession::Verified(p, _c) => p,
            };
            let cmd = Command {
                action: Action::Approve,
                target: task_id.to_owned(),
                actor: crate::decisions::OWNER_ID.to_owned(),
                jti: pending.jti.clone(),
                hash: pending.envelope_sha256.clone(),
                bridge: None,
                envelope: Value::Null,
            };
            let updated = self
                .approve_with_admin(&cmd, approval, Some(&pending), trace)
                .await?;
            let out = self
                .finalize_admin_receipt(pending, json!({"task_id": updated.id}))
                .await?;
            return Ok((updated, out["receipt"].clone()));
        }
        if approval != TaskApproval::default() {
            return Err(crate::policy::StandingGrantOverrides.into());
        }
        let Some(proof) = proof else {
            anyhow::bail!(crate::decisions::OwnerConsentError::Required);
        };
        if self.approval_review(&task).await?.is_some() {
            return self
                .local_signed_decision(Action::Approve, task_id, proof, trace)
                .await;
        }
        // Fallback when an operation provides no remote review projection:
        // allow Owner Key `signet.owner.admin.v1` (`task.approve_step_up`),
        // never delegated Task Approvers or unsigned sessions.
        let digest = identity::sha256_hex(&identity::canonical_json_bytes(&json!({
            "task_id": task_id,
            "approval": raw_approval,
        }))?);
        let pending = match self
            .begin_admin_consent("task.approve_step_up", &digest, Some(&proof))
            .await?
        {
            crate::decisions::AdminConsentSession::Recovered(out) => {
                let updated = self
                    .store
                    .get_task(task_id)
                    .await?
                    .context("missing task")?;
                return Ok((updated, out["receipt"].clone()));
            }
            crate::decisions::AdminConsentSession::Unprotected(_) => {
                anyhow::bail!(crate::decisions::OwnerConsentError::Unavailable);
            }
            crate::decisions::AdminConsentSession::Verified(p, _c) => p,
        };
        let cmd = Command {
            action: Action::Approve,
            target: task_id.to_owned(),
            actor: crate::decisions::OWNER_ID.to_owned(),
            jti: pending.jti.clone(),
            hash: pending.envelope_sha256.clone(),
            bridge: None,
            envelope: Value::Null,
        };
        let updated = self
            .approve_with_admin(&cmd, approval, Some(&pending), trace)
            .await?;
        let out = self
            .finalize_admin_receipt(pending, json!({"task_id": updated.id}))
            .await?;
        Ok((updated, out["receipt"].clone()))
    }

    pub(crate) async fn approve_with(
        &self,
        cmd: &Command,
        approval: TaskApproval,
        trace: &TraceContext,
    ) -> Result<TaskRecord> {
        self.approve_with_admin(cmd, approval, None, trace).await
    }

    async fn approve_with_admin(
        &self,
        cmd: &Command,
        approval: TaskApproval,
        jit_admin: Option<&crate::decisions::PendingAdminConsent>,
        trace: &TraceContext,
    ) -> Result<TaskRecord> {
        let task_id = cmd.target.as_str();
        // Leave stack space for Cedar during concurrent confirmations.
        let result = Box::pin(self.approve_task_inner(cmd, approval, jit_admin, trace)).await;
        if let Err(err) = &result {
            let reason = if let Some(denial) = err.downcast_ref::<crate::policy::PolicyDenied>() {
                denial.0.as_str()
            } else if err.is::<crate::policy::AuthZenUnavailable>() {
                "authzen_evaluation_failed"
            } else {
                "approval_rejected"
            };
            self.owner_failure(
                trace,
                "task",
                "task.approval_rejected",
                reason,
                None,
                Some(task_id.into()),
            );
        }
        result
    }
    async fn approve_task_inner(
        &self,
        cmd: &Command,
        approval: TaskApproval,
        jit_admin: Option<&crate::decisions::PendingAdminConsent>,
        trace: &TraceContext,
    ) -> Result<TaskRecord> {
        let task_id = cmd.target.as_str();
        let registry = self.registry();
        let child = trace.child();
        let start_ns = now_unix_ns();
        let before = self
            .store
            .get_task(task_id)
            .await?
            .ok_or_else(|| anyhow!("unknown task"))?;
        ensure!(
            before.state == STATE_AUTH_REQUIRED,
            "task is not awaiting approval"
        );
        if before.grant_id.is_none() {
            let _guard = self.authoring_lock.lock().await;
            let op = before
                .op
                .as_deref()
                .ok_or_else(|| anyhow!("task missing operation"))?;
            let handle = approval
                .credential_handle
                .as_deref()
                .ok_or_else(|| anyhow!("credential_handle required"))?;
            let accounts = self.custody.accounts().await;
            let provider = accounts
                .get(handle)
                .ok_or_else(|| anyhow!("unknown credential handle"))?;
            validate_provider_operation(&registry, provider, op)?;
        }
        self.ensure_fresh_projection(&before.iss, None, trace)
            .await?;

        let policy_trace = child.child();
        let check_started = now_unix_ns();
        let evaluator = self.policy_evaluation(&policy_trace);
        let approved = retry_authorization(|| {
            self.pack_store
                .approve_task_tx(cmd, &approval, &registry, &evaluator, jit_admin)
        })
        .await;
        self.telemetry.record_span(SpanRecord {
            trace_id: policy_trace.trace_id.clone(),
            span_id: policy_trace.span_id.clone(),
            parent_span_id: policy_trace.parent_span_id.clone(),
            name: "signet.policy.check".into(),
            kind: 1,
            start_unix_ns: check_started,
            end_unix_ns: now_unix_ns(),
            ok: approved.is_ok(),
            status_message: None,
            attributes: vec![Attr::str("signet.task_id", task_id)],
        });
        let approved = approved?;
        let end_ns = now_unix_ns();

        self.telemetry.record_span(SpanRecord {
            trace_id: child.trace_id.clone(),
            span_id: child.span_id.clone(),
            parent_span_id: child.parent_span_id.clone(),
            name: "signet.owner.task.approve".into(),
            kind: 1,
            start_unix_ns: start_ns,
            end_unix_ns: end_ns,
            ok: true,
            status_message: None,
            attributes: vec![
                Attr::str("signet.agent_did", &approved.iss),
                Attr::str("signet.task_id", &approved.id),
            ],
        });
        if before.grant_id.is_none()
            && let Some(gid) = approved.grant_id.as_deref()
        {
            self.telemetry.emit_event(
                &child,
                ConnectionEventDraft {
                    category: "grant",
                    event_type: "grant.created",
                    used_calls: approved.decided_grant.as_ref().map(|g| g.used_calls),
                    limit_calls: approved.decided_grant.as_ref().and_then(|g| g.limit_calls),
                    step_up: approved.decided_grant.as_ref().map(|g| g.step_up),
                    audit: approved
                        .decided_grant
                        .as_deref()
                        .map(|g| self.grant_audit(g))
                        .unwrap_or_default(),
                    outcome: "ok",
                    agent_did: Some(approved.iss.clone()),
                    grant_id: Some(gid.to_owned()),
                    task_id: Some(approved.id.clone()),
                    op: approved.op.clone(),
                    decision: Some("allow".into()),
                    ..Default::default()
                },
            );
        }
        self.telemetry.emit_event(
            &child,
            ConnectionEventDraft {
                category: "task",
                event_type: "task.approved",
                surface: Some("owner"),
                audit: self.task_audit(&approved, approved.decided_grant.as_deref()),
                outcome: "ok",
                agent_did: Some(approved.iss.clone()),
                grant_id: approved.grant_id.clone(),
                task_id: Some(approved.id.clone()),
                context_id: Some(approved.context_id.clone()),
                request_id: Some(approved.request_id.clone()),
                op: approved.op.clone(),
                decision: Some("allow".into()),
                duration_ms: Some((end_ns.saturating_sub(start_ns)) / 1_000_000),
                ..Default::default()
            },
        );

        if approved.state == STATE_WORKING {
            return self.execute_working_task(&registry, approved, &child).await;
        }
        self.emit_task_event("task_updated", &approved, None).await;
        Ok(approved)
    }

    pub async fn deny_task(&self, task_id: &str) -> Result<TaskRecord> {
        self.deny_task_traced(task_id, &TraceContext::from_traceparent(None))
            .await
    }

    pub async fn deny_task_traced(
        &self,
        task_id: &str,
        trace: &TraceContext,
    ) -> Result<TaskRecord> {
        self.local_task(Action::Deny, task_id, TaskApproval::default(), trace)
            .await
            .map(|v| v.0)
    }
    pub(crate) async fn deny_with(
        &self,
        cmd: &Command,
        trace: &TraceContext,
    ) -> Result<TaskRecord> {
        let child = trace.child();
        let start_ns = now_unix_ns();
        let denied = self
            .store
            .transition_task(
                TaskTransition::Deny {
                    command: Box::new(cmd.clone()),
                },
                &self.registry(),
            )
            .await?;
        let end_ns = now_unix_ns();
        let op_label = denied.op.as_deref().unwrap_or("unknown");
        self.telemetry
            .metrics
            .record_task_transition(&denied.state, op_label);
        self.telemetry.record_span(SpanRecord {
            trace_id: child.trace_id.clone(),
            span_id: child.span_id.clone(),
            parent_span_id: child.parent_span_id.clone(),
            name: "signet.owner.task.deny".into(),
            kind: 1,
            start_unix_ns: start_ns,
            end_unix_ns: end_ns,
            ok: true,
            status_message: None,
            attributes: vec![
                Attr::str("signet.agent_did", &denied.iss),
                Attr::str("signet.task_id", &denied.id),
            ],
        });
        self.telemetry.emit_event(
            &child,
            ConnectionEventDraft {
                category: "task",
                event_type: "task.denied",
                surface: Some("owner"),
                audit: self.task_audit(&denied, denied.decided_grant.as_deref()),
                outcome: "denied",
                agent_did: Some(denied.iss.clone()),
                grant_id: denied.grant_id.clone(),
                task_id: Some(denied.id.clone()),
                context_id: Some(denied.context_id.clone()),
                request_id: Some(denied.request_id.clone()),
                op: denied.op.clone(),
                decision: Some("deny".into()),
                reason_code: Some("owner_denied".into()),
                duration_ms: Some((end_ns.saturating_sub(start_ns)) / 1_000_000),
                ..Default::default()
            },
        );
        if denied.grant_id.is_none() {
            self.telemetry.emit_event(
                &child,
                ConnectionEventDraft {
                    category: "agent",
                    event_type: "agent.cooldown_triggered",
                    surface: Some("owner"),
                    outcome: "ok",
                    agent_did: Some(denied.iss.clone()),
                    task_id: Some(denied.id.clone()),
                    reason_code: Some("owner_denied".into()),
                    ..Default::default()
                },
            );
        }
        self.emit_task_event("task_updated", &denied, None).await;
        Ok(denied)
    }
}

fn classify_policy_error(err: &anyhow::Error) -> &'static str {
    if err
        .downcast_ref::<crate::policy::RequestConflict>()
        .is_some()
    {
        return "request_conflict";
    }
    if let Some(limited) = err.downcast_ref::<crate::policy::RateLimited>() {
        return match limited.0 {
            "agent in denial cooldown" => "denial_cooldown",
            _ => "pending_tasks_limit",
        };
    }
    let msg = err.to_string();
    if msg == "manifest_drift" {
        return "manifest_drift";
    }
    if msg == "pinned_kid_mismatch" {
        return "pinned_kid_mismatch";
    }
    if msg.contains("grant_revoked") || msg.contains("revoked") {
        "grant_revoked"
    } else if msg.contains("grant_expired") || msg.contains("expired") {
        "grant_expired"
    } else if msg.contains("grant_quota_exhausted") || msg.contains("call limit") {
        "grant_quota_exhausted"
    } else if msg.contains("budget") {
        "grant_budget_exceeded"
    } else if err.downcast_ref::<PolicyDenied>().is_some() {
        "policy_denied"
    } else {
        "invalid_request"
    }
}

pub fn identity_filename(did: &str) -> String {
    use sha2::{Digest, Sha256};
    format!("{:x}.jsonl", Sha256::digest(did.as_bytes()))
}

async fn retry_authorization<T, F, Fut>(mut prepare: F) -> Result<T>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<T>>,
{
    for _ in 0..4 {
        match prepare().await {
            Err(error) if error.is::<crate::policy::AuthorizationChanged>() => continue,
            result => return result,
        }
    }
    Err(PolicyDenied("authorization_changed".into()).into())
}

pub async fn open_with_config(
    dir: &Path,
    pass: SecretString,
    config: RuntimeConfig,
) -> Result<Arc<WalletService>> {
    ensure_owner_only_dir(dir)?;
    let instance_lock = transfer::lock(dir)?;
    transfer::active(dir)?;

    let vault = Vault::open(&dir.join("wallet.age"), &pass)?;
    let identity = vault
        .identity
        .as_ref()
        .ok_or_else(|| anyhow!("wallet identity missing"))?;
    let public_history = identity.history.clone();
    let scid = identity.scid()?;
    let sqlite = SqlitePolicyStore::open(
        &dir.join("policy.sqlite"),
        identity.did.clone(),
        scid.clone(),
        config.public_base_url.as_deref(),
    )
    .await?;
    *sqlite
        .instance_lock
        .lock()
        .map_err(|_| anyhow!("writer lock unavailable"))? = Some(Arc::new(instance_lock));
    verify_ownership_binding(dir, &sqlite, &vault).await?;
    sqlite
        .sealed_owner
        .set(vault.ownership.clone())
        .map_err(|_| anyhow!("owner already initialized"))?;
    sqlite.activate_bridge(&public_history).await?;
    if let Some(vis) = config.visibility {
        sqlite.update_startup_visibility(vis).await?;
    }

    let now = identity::now();
    sqlx::query(
        "UPDATE tasks SET state='TASK_STATE_FAILED', error='outcome_unknown', updated_at=?1
         WHERE state='TASK_STATE_WORKING'",
    )
    .bind(now)
    .execute(&sqlite.pool)
    .await?;

    let otel_cfg = match config.otel {
        Some(c) => c,
        None => OtelConfig::from_env(None, None)?,
    };
    let did = identity.did.clone();
    let custody: Arc<dyn CustodyBackend> =
        Arc::new(LocalCustody::new(dir.join("wallet.age"), pass, vault));
    let telemetry = TelemetrySink::start_with_custody(otel_cfg, did, scid, Some(custody.clone()))?;

    let (notifier, events) = BroadcastWebhookNotifier::new(config.approval_webhook)?;
    let registry = sqlite.capability_registry().await?;
    let sqlite = Arc::new(sqlite);
    let service = Arc::new(WalletService {
        store: sqlite.clone(),
        pack_store: sqlite,
        authoring_lock: Mutex::new(()),
        custody,
        registry: std::sync::RwLock::new(registry),
        egress: config.egress,
        public_history: std::sync::RwLock::new(public_history),
        history_dir: config.history_dir,
        owner_token: identity::nonce(),
        events,
        notifier: Arc::new(notifier),
        refresh_gate: Mutex::new(DidRefreshGate::default()),
        telemetry,
    });
    service.finish_interrupted_receipts().await?;
    Ok(service)
}

pub async fn open(
    dir: &Path,
    pass: SecretString,
    history_dir: Option<PathBuf>,
) -> Result<Arc<WalletService>> {
    open_with_config(
        dir,
        pass,
        RuntimeConfig {
            history_dir,
            ..RuntimeConfig::default()
        },
    )
    .await
}

/// Fail closed when the unencrypted ownership rows and the sealed vault
/// binding disagree (single-file tampering, flag stripping, or an interrupted
/// owner replacement / staged vault write). Whole-snapshot directory rollback
/// where both files agree is disclosed as outside this MVP boundary.
pub(crate) async fn verify_ownership_binding(
    dir: &Path,
    sqlite: &SqlitePolicyStore,
    vault: &Vault,
) -> Result<()> {
    ensure!(
        !Vault::staged_path(&dir.join("wallet.age")).try_exists()?,
        "incomplete ownership update detected (wallet.age.staged); run offline recovery (`signet wallet reset-owner --owner-key ...`)"
    );
    crate::vault::check_account_change(dir)?;
    let sealed = sqlite.ownership_binding().await?;
    match (&sealed, &vault.ownership) {
        (None, None) if vault.unprotected => Ok(()),
        (Some(record), Some(binding)) if !vault.unprotected => {
            ensure!(
                record == binding,
                "ownership state mismatch; run offline recovery (`signet wallet reset-owner --owner-key ...`)"
            );
            Ok(())
        }
        _ => anyhow::bail!(
            "ownership state mismatch; run offline recovery (`signet wallet reset-owner --owner-key ...`)"
        ),
    }
}

/// Parse and validate an Owner Key description file (Proposal 34). Accepted
/// shapes: `{"profile":"ed25519","public_key_jwk":{...}}` and
/// `{"profile":"webauthn","public_key_cose":"...","rp_id":"...","origins":[...],"require_uv":true}`.
/// Both profiles require a possession proof over the public document.
pub fn parse_owner_key(raw: &str) -> Result<String> {
    crate::decisions::parse_owner_key(raw)?;
    Ok(raw.to_owned())
}

async fn run_offline_ownership(
    dir: &Path,
    pass: SecretString,
    owner_key_json: &str,
    mode: crate::policy::owner::RecoveryMode,
) -> Result<serde_json::Value> {
    let key = crate::decisions::parse_owner_key(owner_key_json)?;
    let instance_lock = transfer::lock(dir)?;
    transfer::active(dir)?;
    let vault_path = dir.join("wallet.age");
    let vault = Vault::open(&vault_path, &pass)?;
    let identity = vault
        .identity
        .as_ref()
        .ok_or_else(|| anyhow!("wallet identity missing"))?;
    let store = SqlitePolicyStore::open(
        &dir.join("policy.sqlite"),
        identity.did.clone(),
        identity.scid()?,
        None,
    )
    .await?;
    *store
        .instance_lock
        .lock()
        .map_err(|_| anyhow!("writer lock unavailable"))? = Some(Arc::new(instance_lock));
    let interrupted = dir.join(crate::vault::ACCOUNT_PENDING).try_exists()?;
    if interrupted {
        ensure!(
            mode == crate::policy::owner::RecoveryMode::ResetOwner,
            "offline owner reset required"
        );
    }
    let sealed_generation = vault.ownership.as_ref().map_or(0, |owner| owner.generation);
    ensure!(
        mode != crate::policy::owner::RecoveryMode::Initial || vault.ownership.is_none(),
        "existing wallets require offline recovery"
    );
    let next_gen = store
        .generation()
        .await?
        .max(sealed_generation)
        .checked_add(1)
        .context("ownership generation exhausted")?;
    let expected_binding =
        crate::policy::SqlitePolicyStore::binding(&serde_json::to_string(&key)?, next_gen);
    vault.stage_ownership(&vault_path, &pass, expected_binding)?;
    let (_gen, binding, mut report) = match store.apply_owner_offline(&key, mode, next_gen).await {
        Ok(res) => res,
        Err(err) => {
            Vault::abort_staged_ownership(&vault_path);
            return Err(err);
        }
    };
    Vault::commit_staged_ownership(&vault_path)?;
    if interrupted {
        crate::vault::finish_account_change(dir)?;
        report["interrupted_account_change"] = json!(true);
    }
    report["owner_key_sha256"] = serde_json::json!(binding.owner_key_sha256);
    report["wallet_did"] = serde_json::json!(identity.did);
    Ok(report)
}

/// Enroll the initial Owner Key on a freshly created wallet (Proposal 34).
pub async fn enroll_initial_owner(
    dir: &Path,
    pass: SecretString,
    owner_key_json: &str,
) -> Result<serde_json::Value> {
    run_offline_ownership(
        dir,
        pass,
        owner_key_json,
        crate::policy::owner::RecoveryMode::Initial,
    )
    .await
}

/// Break-glass offline recovery (`signet wallet reset-owner`) via the vault
/// passphrase: increments generation, invalidates all derived authority
/// (grants, approvers, bridge tokens, pending tasks, listings, reviews) and
/// returns a structured recovery report including residual exposure.
pub async fn reset_owner(
    dir: &Path,
    pass: SecretString,
    owner_key_json: &str,
) -> Result<serde_json::Value> {
    run_offline_ownership(
        dir,
        pass,
        owner_key_json,
        crate::policy::owner::RecoveryMode::ResetOwner,
    )
    .await
}

/// Helper for computing the canonical `Boundary` display metadata for a spec.
pub fn boundary_label(boundary: EnforcementBoundary) -> &'static str {
    match boundary {
        EnforcementBoundary::WalletExecuted => "wallet_executed",
        EnforcementBoundary::TargetEnforced { .. } => "target_enforced",
    }
}

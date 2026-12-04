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
        PEER_ONBOARDING_PURPOSE, REQUEST_INTEGRITY_PURPOSE, REQUEST_PROOF_TYPS,
        RequestProofClaims, SignedConnectRequest,
    },
    policy::{
        AgentConnection, AgentSummary, CardVisibility, CreateTaskInput, GrantSummary,
        IdempotentTaskResult, JitGrantRequest, NewGrant, PolicyDenied, PolicyStore,
        STATE_AUTH_REQUIRED, STATE_WORKING, SqlitePolicyStore, TaskApproval, TaskFilter,
        TaskRecord, TaskTransition, WalletSettings,
    },
    providers::{
        CapabilityRegistry, EgressClient, EnforcementBoundary, OperationSpec, ProviderStatus,
        validate_provider_operation,
    },
    transfer,
    vault::{AccountSummary, Credential, Vault, ensure_owner_only_dir},
};
use age::secrecy::SecretString;
use anyhow::{Result, anyhow, ensure};
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::HashMap,
    fs,
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::sync::{Mutex, broadcast};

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
    pub wallet_did: String,
    pub wallet_scid: String,
    pub public_base_url: String,
    pub agent_card_visibility: CardVisibility,
    pub operations: Vec<OperationSpec>,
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
}

impl Default for RuntimeConfig {
    fn default() -> Self {
        Self {
            public_base_url: None,
            visibility: None,
            history_dir: None,
            approval_webhook: None,
            egress: EgressClient::hardened().expect("build hardened egress client"),
        }
    }
}

pub struct WalletService {
    pub store: Arc<dyn PolicyStore>,
    pub custody: Arc<dyn CustodyBackend>,
    pub registry: CapabilityRegistry,
    pub egress: EgressClient,
    pub public_history: std::sync::RwLock<String>,
    pub history_dir: Option<PathBuf>,
    pub owner_token: String,
    instance_lock: std::sync::Mutex<Option<fs::File>>,
    events: broadcast::Sender<WalletEvent>,
    notifier: Arc<dyn ApprovalNotifier>,
    refresh_gate: Mutex<DidRefreshGate>,
}

impl WalletService {
    pub fn subscribe_events(&self) -> broadcast::Receiver<WalletEvent> {
        self.events.subscribe()
    }

    pub fn release_instance_lock(&self) {
        if let Ok(mut guard) = self.instance_lock.lock() {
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
        let s = self.store.settings().await?;
        Ok(WalletInfo {
            wallet_did: s.wallet_did,
            wallet_scid: s.wallet_scid,
            public_base_url: s.public_base_url,
            agent_card_visibility: s.agent_card_visibility,
            operations: self.registry.specs(),
        })
    }

    pub async fn update_settings(
        &self,
        public_base_url: Option<&str>,
        visibility: Option<CardVisibility>,
    ) -> Result<WalletSettings> {
        self.store
            .update_settings(public_base_url, visibility)
            .await
    }

    pub async fn list_accounts(&self) -> Vec<AccountSummary> {
        self.custody
            .accounts()
            .await
            .into_iter()
            .map(|(handle, provider)| AccountSummary {
                operations: self.registry.operations_for_provider(&provider),
                handle,
                provider,
            })
            .collect()
    }

    pub async fn connect_account(
        &self,
        handle: String,
        credential: Credential,
    ) -> Result<AccountSummary> {
        let provider = credential.provider_kind().to_owned();
        let operations = self.registry.operations_for_provider(&provider);
        ensure!(!operations.is_empty(), "unsupported credential provider");
        self.custody.connect(handle.clone(), credential).await?;
        Ok(AccountSummary {
            handle,
            provider,
            operations,
        })
    }

    pub async fn disconnect_account(&self, handle: &str) -> Result<()> {
        self.store.revoke_grants_for_credential(handle).await?;
        self.custody.disconnect(handle).await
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
        self.store.disconnect_agent(did).await
    }

    pub async fn create_grant(&self, grant: &NewGrant) -> Result<GrantSummary> {
        let connected = self.custody.accounts().await;
        let cred_provider = connected
            .get(&grant.credential_handle)
            .ok_or_else(|| anyhow!("unknown credential handle"))?;
        validate_provider_operation(&self.registry, cred_provider, &grant.op)?;
        self.store.create_grant(grant, &self.registry).await
    }

    pub async fn list_grants(&self) -> Result<Vec<GrantSummary>> {
        self.store.list_grants().await
    }

    pub async fn revoke_grant(&self, id: &str) -> Result<()> {
        self.store.revoke_grant(id).await
    }

    pub async fn list_tasks(&self, filter: TaskFilter) -> Result<Vec<TaskRecord>> {
        self.store.list_tasks(filter).await
    }

    /// Build and DID-sign the wallet's A2A 1.0 Agent Card (`/.well-known/agent-card.json`).
    pub async fn build_signed_agent_card(&self) -> Result<Value> {
        let settings = self.store.settings().await?;
        let mut skills = vec![json!({
            "id": "signet.grant.request.v1",
            "name": "Request Standing Grant",
            "description": "Request owner approval for a bounded delegated grant.",
            "tags": ["signet", "grant"]
        })];
        if settings.agent_card_visibility == CardVisibility::Full {
            for spec in self.registry.specs() {
                skills.push(json!({
                    "id": spec.operation,
                    "name": spec.operation,
                    "description": spec.description,
                    "tags": ["signet", spec.provider]
                }));
            }
        }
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
                "extendedAgentCard": false,
                "extensions": [{
                    "uri": "urn:signet:protocol:v1",
                    "required": true,
                    "params": {
                        "wallet_did": settings.wallet_did,
                        "wallet_scid": settings.wallet_scid,
                        "proof_header": "Authorization",
                        "proof_scheme": "SignetProof",
                        "proof_profiles": REQUEST_PROOF_TYPS,
                        "supported_algs": ["EdDSA", "ES256"]
                    }
                }]
            },
            "securitySchemes": {
                "bearer": {
                    "httpAuthSecurityScheme": {
                        "scheme": "Bearer",
                        "bearerFormat": "request-proof+jwt",
                        "description": "Content-bound request-integrity JWS"
                    }
                },
                "signetProof": {
                    "httpAuthSecurityScheme": {
                        "scheme": "SignetProof",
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
                },
                {
                    "schemes": {
                        "signetProof": { "list": [] }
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
        Ok((proof, payload, raw, hist))
    }

    pub async fn inspect_connect_request(
        &self,
        req: &SignedConnectRequest,
    ) -> Result<InspectedConnect> {
        let (proof, claims, _, hist) = self.verify_connect(req).await?;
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

    /// Browser-mediated Connect step 2: owner confirmed the exact `app_origin` + `account_label`.
    /// Pins Bob's `did:webvh`, marks Bob connected, and signs `signet-connect-proof+jwt`.
    pub async fn confirm_connect(&self, req: &SignedConnectRequest) -> Result<ConfirmedConnect> {
        let (proof, claims, raw_history, _) = self.verify_connect(req).await?;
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
            .store
            .upsert_agent(
                &proof.iss,
                &raw_history,
                Some(AgentConnection {
                    app_origin: claims.app_origin,
                    account_label: claims.account_label,
                    proof_jti: proof.jti,
                    challenge: claims.challenge,
                    proof_expires_at: proof.exp,
                }),
            )
            .await?;
        Ok(ConfirmedConnect {
            connect_proof,
            callback_url: claims.callback_url,
            agent,
        })
    }

    async fn ensure_fresh_projection(&self, did: &str, kid: Option<&str>) -> Result<()> {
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
                self.store.upsert_agent(did, &raw, None).await?;
                *last_failed = None;
                Ok(())
            }
            Err(err) => {
                *last_failed = Some(Instant::now());
                Err(err)
            }
        }
    }

    /// Authenticate and verify an incoming A2A 1.0 HTTP request (`Authorization: Bearer <jws>` or `SignetProof <jws>`).
    pub async fn verify_a2a_request(
        &self,
        auth_header: Option<&str>,
        raw_body: &[u8],
    ) -> Result<(Header, RequestProofClaims)> {
        let raw_auth = auth_header.ok_or_else(|| anyhow!("missing Authorization header"))?;
        let token = raw_auth
            .strip_prefix("Bearer ")
            .or_else(|| raw_auth.strip_prefix("SignetProof "))
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| anyhow!("expected Authorization: Bearer <jws> or SignetProof <jws>"))?;

        let (hdr, claims) = identity::inspect::<RequestProofClaims>(token)?;
        let now = identity::now();
        claims.check(&self.store.wallet_did(), raw_body, now)?;
        self.ensure_fresh_projection(&claims.iss, Some(&hdr.kid))
            .await?;

        let rec = self
            .store
            .get_agent(&claims.iss)
            .await?
            .ok_or_else(|| PolicyDenied("unconnected agent".into()))?;
        ensure!(
            rec.summary.connected && !rec.summary.deactivated,
            PolicyDenied("agent disconnected or deactivated".to_owned())
        );
        identity::verify_with_keys(
            token,
            &hdr,
            &REQUEST_PROOF_TYPS,
            &rec.projection.did,
            rec.projection.deactivated,
            &rec.projection.auth_keys,
        )?;

        let fresh_nonce = self
            .store
            .record_nonce(&claims.iss, &claims.jti, claims.exp + 30)
            .await?;
        ensure!(fresh_nonce, "replayed request proof jti");
        Ok((hdr, claims))
    }

    async fn execute_working_task(&self, task: TaskRecord) -> Result<TaskRecord> {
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
        let grants = self.store.list_grants().await?;
        let grant = grants
            .into_iter()
            .find(|g| g.id == gid)
            .ok_or_else(|| anyhow!("grant missing during execution"))?;
        let args = task
            .payload
            .get("args")
            .ok_or_else(|| anyhow!("task missing args"))?;
        let adapter = self.registry.get(op)?;
        let remaining_seconds = grant.expires_at.saturating_sub(identity::now()).max(0) as u64;
        let idem_key = adapter.meta().supports_idempotency_key.then(|| {
            identity::sha256_hex(
                format!("{}:{}:{}", task.wallet_scid, task.iss, task.request_id).as_bytes(),
            )
        });

        match adapter
            .execute(
                self.custody.as_ref(),
                &self.egress,
                cred_handle,
                idem_key.as_deref(),
                &grant.target,
                args,
                remaining_seconds,
            )
            .await
        {
            Ok(dispatch) => {
                let completed = self
                    .store
                    .transition_task(
                        TaskTransition::Complete {
                            task_id: task.id.clone(),
                            artifact: dispatch.payload,
                            artifact_expires_at: dispatch.artifact_expires_at,
                        },
                        &self.registry,
                    )
                    .await?;
                self.emit_task_event("task_updated", &completed, None).await;
                Ok(completed)
            }
            Err(err) => {
                let release_quota = err
                    .downcast_ref::<ProviderStatus>()
                    .is_some_and(|s| (400..500).contains(&s.0));
                let failed = self
                    .store
                    .transition_task(
                        TaskTransition::Fail {
                            task_id: task.id.clone(),
                            error: err.to_string(),
                            release_quota,
                        },
                        &self.registry,
                    )
                    .await?;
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
        let payload: SendMessagePayload = serde_json::from_value(payload_val.clone())?;
        ensure!(
            payload.wallet_did == self.store.wallet_did(),
            "payload wallet_did mismatch"
        );
        let request_id = payload
            .request_id
            .or_else(|| {
                fallback_request_id
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned)
            })
            .ok_or_else(|| anyhow!("SendMessage requires data.request_id or message.messageId"))?;
        let canonical_digest =
            identity::sha256_hex(&identity::canonical_json_bytes(&payload_val)?);
        let input = CreateTaskInput {
            iss: claims.iss.clone(),
            caller_kid: hdr.kid.clone(),
            request_id,
            canonical_request_digest: canonical_digest,
            action: payload.action,
            op: payload.op,
            grant_id: payload.grant_id,
            payload: payload_val,
            jit_grant: payload.jit_grant,
        };

        let task = match self.store.create_or_get_task(&input, &self.registry).await? {
            IdempotentTaskResult::Existing(existing) => existing,
            IdempotentTaskResult::PendingAuth(pending) => {
                let summary = pending.op.as_deref().and_then(|op| {
                    let args = pending.payload.get("args")?;
                    self.registry.get(op).ok()?.summarize_args(args).ok()
                });
                self.emit_task_event("auth_required", &pending, summary)
                    .await;
                pending
            }
            IdempotentTaskResult::ExecuteNow(working) => {
                self.execute_working_task(working).await?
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
        let task = self
            .store
            .get_task(task_id)
            .await?
            .ok_or_else(|| anyhow!("unknown task"))?;
        ensure!(task.iss == claims.iss, "caller does not own task");
        Ok(task.to_a2a_task(identity::now()))
    }

    /// Handle A2A 1.0 `CancelTask` after HTTP proof verification.
    pub async fn handle_cancel_task(
        &self,
        claims: &RequestProofClaims,
        task_id: &str,
    ) -> Result<Value> {
        let canceled = self
            .store
            .transition_task(
                TaskTransition::Cancel {
                    task_id: task_id.to_owned(),
                    iss: claims.iss.clone(),
                },
                &self.registry,
            )
            .await?;
        self.emit_task_event("task_updated", &canceled, None).await;
        Ok(canceled.to_a2a_task(identity::now()))
    }

    /// Owner approves a `TASK_STATE_AUTH_REQUIRED` task (optionally narrowing limits).
    pub async fn approve_task(&self, task_id: &str, approval: TaskApproval) -> Result<TaskRecord> {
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
            validate_provider_operation(&self.registry, provider, op)?;
        }
        self.ensure_fresh_projection(&before.iss, None).await?;

        let approved = self
            .store
            .transition_task(
                TaskTransition::Approve {
                    task_id: task_id.to_owned(),
                    approval,
                },
                &self.registry,
            )
            .await?;

        if approved.state == STATE_WORKING {
            return self.execute_working_task(approved).await;
        }
        self.emit_task_event("task_updated", &approved, None).await;
        Ok(approved)
    }

    pub async fn deny_task(&self, task_id: &str) -> Result<TaskRecord> {
        let denied = self
            .store
            .transition_task(
                TaskTransition::Deny {
                    task_id: task_id.to_owned(),
                },
                &self.registry,
            )
            .await?;
        self.emit_task_event("task_updated", &denied, None).await;
        Ok(denied)
    }
}

pub fn identity_filename(did: &str) -> String {
    use sha2::{Digest, Sha256};
    format!("{:x}.jsonl", Sha256::digest(did.as_bytes()))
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
        scid,
        config.public_base_url.as_deref(),
    )
    .await?;
    if let Some(vis) = config.visibility {
        sqlite.update_settings(None, Some(vis)).await?;
    }

    let now = identity::now();
    sqlx::query(
        "UPDATE tasks SET state='TASK_STATE_FAILED', error='interrupted', updated_at=?1
         WHERE state='TASK_STATE_WORKING'",
    )
    .bind(now)
    .execute(&sqlite.pool)
    .await?;

    let (notifier, events) = BroadcastWebhookNotifier::new(config.approval_webhook)?;
    Ok(Arc::new(WalletService {
        store: Arc::new(sqlite),
        custody: Arc::new(LocalCustody::new(dir.join("wallet.age"), pass, vault)),
        registry: CapabilityRegistry::default_registry(),
        egress: config.egress,
        public_history: std::sync::RwLock::new(public_history),
        history_dir: config.history_dir,
        owner_token: identity::nonce(),
        instance_lock: std::sync::Mutex::new(Some(instance_lock)),
        events,
        notifier: Arc::new(notifier),
        refresh_gate: Mutex::new(DidRefreshGate::default()),
    }))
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

/// Helper for computing the canonical `Boundary` display metadata for a spec.
pub fn boundary_label(boundary: EnforcementBoundary) -> &'static str {
    match boundary {
        EnforcementBoundary::WalletExecuted => "wallet_executed",
        EnforcementBoundary::TargetEnforced { .. } => "target_enforced",
    }
}

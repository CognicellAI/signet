//! Layer-2 transport-agnostic `WalletService` (ADR-0005).
//!
//! Coordinates `PolicyStore`, `CustodyBackend`, `ProviderRegistry`, `EgressClient`,
//! service-owned instance locking + handoff fencing, per-DID singleflight refresh with
//! failure backoff, and real-time step-up notifications (`ApprovalNotifier`).

use crate::{
    custody::{CustodyBackend, LocalCustody},
    identity::{self, AccessRequestClaims, AttemptQuery, Enrollment, Intent},
    policy::{
        AccessRequestApproval, AccessRequestSummary, AgentSummary, AttemptStateView,
        AttemptSummary, AuthorizeDecision, ClaimedAttempt, CreatedHost,
        DEFAULT_DENIAL_COOLDOWN_SECS, DEFAULT_MAX_PENDING_REQUESTS_PER_HOST, Grant, GrantSummary,
        HostPollView, HostSummary, PolicyStore, SqlitePolicyStore,
    },
    providers::{EgressClient, ExecutionKind, OperationSpec, ProviderRegistry, ProviderStatus},
    transfer,
    vault::{AccountSummary, Credential, Vault, ensure_owner_only_dir},
};
use age::secrecy::SecretString;
use anyhow::{Result, anyhow, bail, ensure};
use async_trait::async_trait;
use chrono::{TimeZone, Utc};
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

pub const DEFAULT_STEP_UP_WAIT_MS: u64 = 25_000;
const REFRESH_BACKOFF: Duration = Duration::from_secs(15);

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WalletEvent {
    pub kind: String,
    pub attempt_id: String,
    pub agent: String,
    pub grant_id: String,
    pub operation: String,
    pub state: String,
    pub expires: i64,
    pub expires_utc: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parsed_args: Option<Value>,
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

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum InvokeOutcome {
    Completed {
        attempt_id: String,
        state: String,
        result: Value,
    },
    Pending {
        attempt_id: String,
        expires_at: i64,
        expires_utc: String,
    },
}

#[derive(Debug, Clone, Serialize)]
pub struct WalletInfo {
    pub wallet_did: String,
    pub operations: Vec<OperationSpec>,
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
    pub history_dir: Option<PathBuf>,
    pub approval_webhook: Option<url::Url>,
    pub step_up_wait: Duration,
    pub egress: EgressClient,
}

impl Default for RuntimeConfig {
    fn default() -> Self {
        Self {
            history_dir: None,
            approval_webhook: None,
            step_up_wait: Duration::from_millis(DEFAULT_STEP_UP_WAIT_MS),
            egress: EgressClient::hardened().expect("build hardened egress client"),
        }
    }
}

pub struct WalletService {
    pub store: Arc<dyn PolicyStore>,
    pub custody: Arc<dyn CustodyBackend>,
    pub registry: ProviderRegistry,
    pub egress: EgressClient,
    pub public_history: String,
    pub history_dir: Option<PathBuf>,
    pub owner_token: String,
    pub step_up_wait: Duration,
    /// Held for the lifetime of `WalletService` so both embedded Rust hosts and CLI `serve`
    /// enforce the exact same single-instance lock and `handed-off` source fencing!
    instance_lock: std::sync::Mutex<Option<fs::File>>,
    events: broadcast::Sender<WalletEvent>,
    notifier: Arc<dyn ApprovalNotifier>,
    refresh_gate: Mutex<DidRefreshGate>,
}

pub type Runtime = WalletService;

fn format_utc(ts: i64) -> String {
    Utc.timestamp_opt(ts, 0)
        .single()
        .map(|dt| dt.format("%Y-%m-%dT%H:%M:%SZ").to_string())
        .unwrap_or_else(|| ts.to_string())
}

impl WalletService {
    pub fn subscribe_events(&self) -> broadcast::Receiver<WalletEvent> {
        self.events.subscribe()
    }

    /// Explicitly release the single-instance directory lock when an embedded caller is shutting
    /// down cleanly prior to running `transfer::export`.
    pub fn release_instance_lock(&self) {
        if let Ok(mut guard) = self.instance_lock.lock() {
            let _ = guard.take();
        }
    }

    pub fn wallet_info(&self) -> WalletInfo {
        WalletInfo {
            wallet_did: self.store.wallet_did().to_owned(),
            operations: self.registry.specs(),
        }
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

    /// Standards finding #1 fix: revoke all active grants and cancel pending/ready attempts
    /// tied to `handle` BEFORE deleting the credential, so reconnecting a different account
    /// under the same handle name never inherits old authorizations!
    pub async fn disconnect_account(&self, handle: &str) -> Result<()> {
        self.store.revoke_grants_for_credential(handle).await?;
        self.custody.disconnect(handle).await
    }

    pub async fn create_challenge(&self, did: &str) -> Result<String> {
        self.store.create_challenge(did.trim()).await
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

    pub async fn enroll_agent(&self, proof: &str) -> Result<AgentSummary> {
        let (_, claims) = identity::inspect::<Enrollment>(proof)?;
        ensure!(
            self.store.has_challenge(&claims.nonce, &claims.iss).await?,
            "unknown or expired enrollment"
        );
        let history = self.history(&claims.iss).await?;
        self.store.enroll_agent(proof, &history).await
    }

    pub async fn list_agents(&self) -> Result<Vec<AgentSummary>> {
        self.store.list_agents().await
    }

    pub async fn create_grant(&self, g: &Grant) -> Result<String> {
        let adapter = self.registry.get(&g.op)?;
        let connected = self.custody.accounts().await;
        let cred_provider = connected
            .get(&g.credential)
            .ok_or_else(|| anyhow!("unknown credential handle"))?;
        ensure!(
            cred_provider == adapter.provider_kind(),
            "credential provider mismatch for operation"
        );
        self.store.create_grant(g, &self.registry).await
    }

    pub async fn list_grants(&self) -> Result<Vec<GrantSummary>> {
        self.store.list_grants().await
    }

    pub async fn revoke_grant(&self, id: &str) -> Result<()> {
        self.store.revoke_grant(id).await
    }

    pub async fn list_attempts(&self) -> Result<Vec<AttemptSummary>> {
        self.store.list_attempts(&self.registry).await
    }

    // ADR-0006: Host connection management + JIT access request lifecycle.
    pub async fn create_host(&self, label: &str) -> Result<CreatedHost> {
        self.store.create_host(label).await
    }

    pub async fn list_hosts(&self) -> Result<Vec<HostSummary>> {
        self.store.list_hosts().await
    }

    pub async fn revoke_host(&self, id: &str) -> Result<()> {
        self.store.revoke_host(id).await
    }

    pub async fn authenticate_host(&self, raw_token: &str) -> Result<HostSummary> {
        self.store.authenticate_host(raw_token).await
    }

    pub async fn host_create_challenge(&self, raw_token: &str, did: &str) -> Result<String> {
        let _host = self.authenticate_host(raw_token).await?;
        self.create_challenge(did).await
    }

    pub async fn host_enroll_agent(&self, raw_token: &str, proof: &str) -> Result<AgentSummary> {
        let _host = self.authenticate_host(raw_token).await?;
        self.enroll_agent(proof).await
    }

    pub async fn host_submit_access_request(
        &self,
        raw_token: &str,
        proof_jws: &str,
    ) -> Result<(bool, HostPollView)> {
        let host = self.authenticate_host(raw_token).await?;
        let (hdr, claims) = identity::inspect::<AccessRequestClaims>(proof_jws)?;
        self.ensure_fresh_projection(&claims.iss, Some(&hdr.kid))
            .await?;

        let submitted = self
            .store
            .submit_access_request(
                &host.id,
                proof_jws,
                &self.registry,
                DEFAULT_MAX_PENDING_REQUESTS_PER_HOST,
                DEFAULT_DENIAL_COOLDOWN_SECS,
            )
            .await?;

        if submitted.created {
            self.notifier
                .notify(WalletEvent {
                    kind: "access_request_created".into(),
                    attempt_id: submitted.summary.id.clone(),
                    agent: submitted.summary.agent.clone(),
                    grant_id: String::new(),
                    operation: submitted.summary.op.clone(),
                    state: "pending".into(),
                    expires: submitted.summary.expires_at,
                    expires_utc: submitted.summary.expires_at_utc.clone(),
                    parsed_args: Some(json!({
                        "host_id": submitted.summary.host_id,
                        "host_label": submitted.summary.host_label,
                        "client_request_id": submitted.summary.client_request_id,
                        "action_prompt": submitted.summary.action_prompt,
                        "target": submitted.summary.requested_target,
                        "limit": submitted.summary.requested_limit,
                        "daily_limit": submitted.summary.requested_daily_limit,
                        "expires_in": submitted.summary.requested_expires_in,
                    })),
                })
                .await;
        }
        Ok((submitted.created, submitted.view))
    }

    pub async fn host_poll_access_request(
        &self,
        raw_token: &str,
        request_id: &str,
    ) -> Result<HostPollView> {
        let host = self.authenticate_host(raw_token).await?;
        self.store
            .get_host_access_request(&host.id, request_id)
            .await
    }

    pub async fn list_access_requests(&self) -> Result<Vec<AccessRequestSummary>> {
        self.store.list_access_requests().await
    }

    pub async fn approve_access_request(
        &self,
        id: &str,
        approval: &AccessRequestApproval,
    ) -> Result<AccessRequestSummary> {
        let req = self.store.get_access_request(id).await?;
        let adapter = self.registry.get(&req.op)?;
        let connected = self.custody.accounts().await;
        let cred_provider = connected
            .get(&approval.credential)
            .ok_or_else(|| anyhow!("unknown credential handle"))?;
        ensure!(
            cred_provider == adapter.provider_kind(),
            "credential provider mismatch for operation"
        );
        self.ensure_fresh_projection(&req.agent, None).await?;

        let summary = self
            .store
            .approve_access_request(id, approval, &self.registry)
            .await?;
        self.notifier
            .notify(WalletEvent {
                kind: "access_request_decided".into(),
                attempt_id: summary.id.clone(),
                agent: summary.agent.clone(),
                grant_id: summary.grant_id.clone().unwrap_or_default(),
                operation: summary.op.clone(),
                state: summary.status.clone(),
                expires: summary.expires_at,
                expires_utc: summary.expires_at_utc.clone(),
                parsed_args: None,
            })
            .await;
        Ok(summary)
    }

    pub async fn deny_access_request(&self, id: &str) -> Result<AccessRequestSummary> {
        let summary = self.store.deny_access_request(id).await?;
        self.notifier
            .notify(WalletEvent {
                kind: "access_request_decided".into(),
                attempt_id: summary.id.clone(),
                agent: summary.agent.clone(),
                grant_id: String::new(),
                operation: summary.op.clone(),
                state: summary.status.clone(),
                expires: summary.expires_at,
                expires_utc: summary.expires_at_utc.clone(),
                parsed_args: None,
            })
            .await;
        Ok(summary)
    }

    async fn ensure_fresh_projection(&self, did: &str, kid: Option<&str>) -> Result<()> {
        let proj = self.store.pinned_projection(did).await?;
        let age = identity::now() - proj.refreshed;
        let unknown_kid = kid.is_some_and(|k| !proj.auth_keys.contains_key(k));
        if age < 300 && !(unknown_kid && age >= 10) {
            return Ok(());
        }

        let per_did_lock = self.refresh_gate.lock().await.lock_for(did).await;
        let mut last_failed = per_did_lock.lock().await;

        let current = self.store.pinned_projection(did).await?;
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
                self.store.refresh_agent(did, &raw).await?;
                *last_failed = None;
                Ok(())
            }
            Err(err) => {
                *last_failed = Some(Instant::now());
                Err(err)
            }
        }
    }

    /// Execute a claimed attempt.
    /// `persist_mode_b_result` controls whether a Mode B bearer URL (like S3 SigV4) is persisted:
    /// - `false` on synchronous delivery and signed `resume_attempt` so no bearer URL ever stays in SQLite!
    async fn execute_claimed(
        &self,
        claimed: ClaimedAttempt,
        persist_mode_b_result: bool,
    ) -> Result<(String, Value)> {
        let adapter = self.registry.get(&claimed.op)?;
        let res = adapter
            .execute(
                self.custody.as_ref(),
                &self.egress,
                &claimed.credential,
                &claimed.id,
                &claimed.grant_target,
                &claimed.args,
                claimed.remaining_seconds,
            )
            .await;

        match res {
            Ok(dispatch) => {
                let (outcome, stored) = match adapter.mode() {
                    ExecutionKind::ModeAEgress => ("executed", Some(&dispatch.payload)),
                    ExecutionKind::ModeBCapability => (
                        "capability_issued",
                        persist_mode_b_result.then_some(&dispatch.payload),
                    ),
                };
                self.store
                    .finish_attempt(&claimed.id, outcome, dispatch.provider_status, stored)
                    .await?;
                Ok((outcome.to_owned(), dispatch.payload))
            }
            Err(err) => {
                let status = err.downcast_ref::<ProviderStatus>().map(|s| s.0);
                let outcome = if status.is_some() {
                    "provider_rejected"
                } else {
                    "uncertain"
                };
                self.store
                    .finish_attempt(&claimed.id, outcome, status, None)
                    .await?;
                Err(err)
            }
        }
    }

    /// Spec finding #4 fix: refresh the agent's `did:webvh` projection BEFORE approving!
    /// That way, if Alice approves a pending action 8 minutes later (after the 5-minute DID cache
    /// TTL expired, while within her 10-minute `approval_ttl`), the DID projection is refreshed
    /// cleanly BEFORE transitioning `pending -> ready` and dispatching!
    pub async fn approve_attempt(&self, id: &str) -> Result<AttemptSummary> {
        let before = self.store.get_attempt(id, &self.registry).await?;
        self.ensure_fresh_projection(&before.agent, None).await?;

        let approved = self.store.approve_attempt(id).await?;
        let adapter = self.registry.get(&approved.op)?;

        if adapter.mode() == ExecutionKind::ModeAEgress {
            let claimed = self.store.claim_attempt(id, None).await?;
            let _ = self.execute_claimed(claimed, false).await;
        }

        let updated = self.store.get_attempt(id, &self.registry).await?;
        self.notifier
            .notify(WalletEvent {
                kind: "attempt_updated".into(),
                attempt_id: updated.id.clone(),
                agent: updated.agent.clone(),
                grant_id: updated.grant_id.clone(),
                operation: updated.op.clone(),
                state: updated.state.clone(),
                expires: updated.expires,
                expires_utc: updated.expires_utc.clone(),
                parsed_args: None,
            })
            .await;
        Ok(updated)
    }

    pub async fn deny_attempt(&self, id: &str) -> Result<AttemptSummary> {
        self.store.deny_attempt(id).await?;
        let updated = self.store.get_attempt(id, &self.registry).await?;
        self.notifier
            .notify(WalletEvent {
                kind: "attempt_updated".into(),
                attempt_id: updated.id.clone(),
                agent: updated.agent.clone(),
                grant_id: updated.grant_id.clone(),
                operation: updated.op.clone(),
                state: updated.state.clone(),
                expires: updated.expires,
                expires_utc: updated.expires_utc.clone(),
                parsed_args: None,
            })
            .await;
        Ok(updated)
    }

    pub async fn invoke_structured(
        &self,
        token: &str,
        name: &str,
        args: Value,
    ) -> Result<InvokeOutcome> {
        let (header, intent) = identity::inspect::<Intent>(token)?;
        intent.check(self.store.wallet_did(), name, &args, identity::now())?;
        self.ensure_fresh_projection(&intent.iss, Some(&header.kid))
            .await?;

        let authorized = match self
            .store
            .authorize_intent(token, name, &args, &self.registry)
            .await?
        {
            AuthorizeDecision::Fresh(a) => a,
            AuthorizeDecision::ExistingCompleted {
                attempt_id,
                state,
                result,
            } => {
                return Ok(InvokeOutcome::Completed {
                    attempt_id,
                    state,
                    result,
                });
            }
            AuthorizeDecision::ExistingPending {
                attempt_id,
                expires_at,
            } => {
                return Ok(InvokeOutcome::Pending {
                    attempt_id,
                    expires_at,
                    expires_utc: format_utc(expires_at),
                });
            }
            AuthorizeDecision::ExistingReady(claimed) => {
                let id = claimed.id.clone();
                let (state, payload) = self.execute_claimed(claimed, false).await?;
                return Ok(InvokeOutcome::Completed {
                    attempt_id: id,
                    state,
                    result: payload,
                });
            }
        };

        let adapter = self.registry.get(name)?;

        if !authorized.pending {
            let claimed = self
                .store
                .claim_attempt(&authorized.id, Some(&authorized.args))
                .await?;
            // Standards finding #3 fix: pass `false` so synchronous S3 Mode B URLs are NEVER written to `result_json`!
            let (state, payload) = self.execute_claimed(claimed, false).await?;
            return Ok(InvokeOutcome::Completed {
                attempt_id: authorized.id,
                state,
                result: payload,
            });
        }

        let mut rx = self.events.subscribe();
        let parsed_args = adapter.summarize_args(&args).ok();
        self.notifier
            .notify(WalletEvent {
                kind: "approval_requested".into(),
                attempt_id: authorized.id.clone(),
                agent: authorized.agent.clone(),
                grant_id: authorized.grant_id.clone(),
                operation: authorized.op.clone(),
                state: "pending".into(),
                expires: authorized.expires,
                expires_utc: format_utc(authorized.expires),
                parsed_args,
            })
            .await;

        let deadline = Instant::now() + self.step_up_wait;
        loop {
            let now = identity::now();
            if now >= authorized.expires {
                self.store.expire_attempt(&authorized.id).await?;
                bail!("approval expired");
            }
            let current = self
                .store
                .get_attempt(&authorized.id, &self.registry)
                .await?;
            match current.state.as_str() {
                "executed" | "capability_issued" => {
                    let result = current
                        .result
                        .ok_or_else(|| anyhow!("missing completed result"))?;
                    return Ok(InvokeOutcome::Completed {
                        attempt_id: authorized.id,
                        state: current.state,
                        result,
                    });
                }
                "ready" => {
                    if adapter.mode() == ExecutionKind::ModeBCapability {
                        let claimed = self
                            .store
                            .claim_attempt(&authorized.id, Some(&authorized.args))
                            .await?;
                        let (state, payload) = self.execute_claimed(claimed, false).await?;
                        return Ok(InvokeOutcome::Completed {
                            attempt_id: authorized.id,
                            state,
                            result: payload,
                        });
                    }
                }
                "pending" | "dispatching" => {}
                terminal => bail!("request {terminal}"),
            }

            let now_inst = Instant::now();
            if now_inst >= deadline {
                return Ok(InvokeOutcome::Pending {
                    attempt_id: authorized.id,
                    expires_at: authorized.expires,
                    expires_utc: format_utc(authorized.expires),
                });
            }
            let wait_slice = (deadline - now_inst).min(Duration::from_millis(250));
            let _ = tokio::time::timeout(wait_slice, rx.recv()).await;
        }
    }

    pub async fn invoke(&self, token: &str, name: &str, args: Value) -> Result<Value> {
        match self.invoke_structured(token, name, args).await? {
            InvokeOutcome::Completed { result, .. } => Ok(result),
            InvokeOutcome::Pending {
                attempt_id,
                expires_at,
                expires_utc,
            } => Ok(json!({
                "status": "pending",
                "attempt_id": attempt_id,
                "expires_at": expires_at,
                "expires_utc": expires_utc,
            })),
        }
    }

    pub async fn resume_attempt(&self, attempt_id: &str, query_jws: &str) -> Result<InvokeOutcome> {
        let (hdr, q) = identity::inspect::<AttemptQuery>(query_jws)?;
        self.ensure_fresh_projection(&q.iss, Some(&hdr.kid)).await?;

        match self
            .store
            .verify_and_inspect_attempt(attempt_id, query_jws, &self.registry)
            .await?
        {
            AttemptStateView::Pending { expires_at } => Ok(InvokeOutcome::Pending {
                attempt_id: attempt_id.to_owned(),
                expires_at,
                expires_utc: format_utc(expires_at),
            }),
            AttemptStateView::ReadyToExecute(claimed) => {
                let (state, payload) = self.execute_claimed(claimed, false).await?;
                Ok(InvokeOutcome::Completed {
                    attempt_id: attempt_id.to_owned(),
                    state,
                    result: payload,
                })
            }
            AttemptStateView::Completed { state, result } => Ok(InvokeOutcome::Completed {
                attempt_id: attempt_id.to_owned(),
                state,
                result,
            }),
        }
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
    // Standards finding #2 fix: enforce single-instance locking and `handed-off` source fencing
    // directly inside `open_with_config` so embedded Rust callers cannot reopen a handed-off wallet!
    let instance_lock = transfer::lock(dir)?;
    transfer::active(dir)?;

    let vault = Vault::open(&dir.join("wallet.age"), &pass)?;
    let identity = vault
        .identity
        .as_ref()
        .ok_or_else(|| anyhow!("wallet identity missing"))?;
    let public_history = identity.history.clone();
    let sqlite = SqlitePolicyStore::open(&dir.join("policy.sqlite"), identity.did.clone()).await?;
    sqlx::query(
        "UPDATE attempts SET state=CASE WHEN state='dispatching' THEN 'uncertain' ELSE 'interrupted' END, pending_args=NULL
         WHERE state IN ('pending','ready','dispatching')",
    )
    .execute(&sqlite.pool)
    .await?;

    let (notifier, events) = BroadcastWebhookNotifier::new(config.approval_webhook)?;
    Ok(Arc::new(WalletService {
        store: Arc::new(sqlite),
        custody: Arc::new(LocalCustody::new(dir.join("wallet.age"), pass, vault)),
        registry: ProviderRegistry::default_registry(),
        egress: config.egress,
        public_history,
        history_dir: config.history_dir,
        owner_token: identity::nonce(),
        step_up_wait: config.step_up_wait,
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

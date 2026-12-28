//! Self-contained capability adapters (`CapabilityAdapter` + `CapabilityRegistry`) and the
//! shared hardened `EgressClient` (ADR-0007).
//!
//! Adding a capability requires only implementing `CapabilityAdapter` and registering it in
//! `CapabilityRegistry::default_registry()`—without modifying `CustodyBackend`, `PolicyStore`,
//! A2A transport, or Owner Control API handlers.

pub mod declarative;
pub mod github;
#[cfg(test)]
mod owner_fixture;
pub mod s3;
pub mod stripe;

pub use github::{COMMENT, Comment};
pub use s3::{PRESIGN_GET, S3Object};
pub use stripe::{STRIPE_REFUND, StripeRefund};

use crate::custody::CustodyBackend;
use anyhow::{Result, anyhow, bail, ensure};
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    collections::BTreeMap,
    sync::{Arc, OnceLock},
    time::Duration,
};
use url::Url;

#[derive(Debug)]
pub struct ProviderStatus(pub u16);

impl std::fmt::Display for ProviderStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "provider returned HTTP {}", self.0)
    }
}
impl std::error::Error for ProviderStatus {}

/// Apply only to failures known to precede the authorized operation. Untagged
/// adapter errors retain their reservation, including errors from third-party adapters.
#[derive(Debug)]
pub struct BeforeDispatch(pub &'static str);
impl std::fmt::Display for BeforeDispatch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}

/// Universal enforcement boundary declaring where approved grant limits are enforced.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum EnforcementBoundary {
    /// Signet executes the bounded upstream call itself; secrets never leave the wallet.
    WalletExecuted,
    /// Signet issues a short-lived cryptographic artifact (signed URL, scoped token,
    /// verifiable presentation, or payment mandate) enforced by the downstream target/verifier.
    /// Issued artifacts remain active until `max_ttl_secs` expires and cannot be revoked mid-TTL.
    TargetEnforced { max_ttl_secs: u64 },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AdapterMeta {
    pub boundary: EnforcementBoundary,
    pub supports_idempotency_key: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub budget_field: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct OperationSpec {
    pub operation: String,
    pub provider: String,
    pub discovery_eligible: bool,
    pub meta: AdapterMeta,
    pub description: String,
    pub input_schema: Value,
    pub grant_target_schema: Value,
    pub output_schema: Value,
}

/// Only validated operation facts cross the decision boundary.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OperationFacts {
    pub normalized_arguments: Value,
    /// Closed policy projection for inputs containing collections. Never dispatched.
    pub policy_arguments: Option<Value>,
    pub target_ref: Option<String>,
    pub budget_amount: i64,
    pub budget_unit: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DispatchBounds {
    pub remaining_seconds: u64,
    pub max_response_bytes: usize,
}

pub const RESPONSE_LIMIT: usize = 256 * 1024;

#[derive(Debug, Clone)]
pub struct DispatchResult {
    pub payload: Value,
    pub provider_status: Option<u16>,
    pub artifact_expires_at: Option<i64>,
}

/// Constructed only after the test server's loopback host has been checked.
#[derive(Clone)]
pub(crate) struct LoopbackOrigin(Url);

impl LoopbackOrigin {
    pub(crate) fn route(&self, mut request: reqwest::Request) -> reqwest::Request {
        let mut url = self.0.clone();
        url.set_path(request.url().path());
        url.set_query(request.url().query());
        *request.url_mut() = url;
        request
    }
}

/// Shared, hardened HTTP egress client for `WalletExecuted` adapters:
/// - `.no_proxy()` prevents credential exfiltration via `HTTPS_PROXY` / `ALL_PROXY`
/// - `.https_only(true)` by default (loopback HTTP override available strictly for isolated unit tests)
/// - `.redirect(Policy::none())` prevents cross-origin auth-header forwarding
/// - `guarded_dns_resolver()` blocks loopback/private/link-local/metadata IP resolution on public runs
#[derive(Clone)]
pub struct EgressClient {
    client: reqwest::Client,
    override_origin: Option<LoopbackOrigin>,
    #[cfg(feature = "import")]
    private_fixture: Option<LoopbackOrigin>,
    bound: Option<Arc<crate::network::BoundTransport>>,
    dispatch: Option<Arc<GuardedDispatch>>,
}

struct GuardedDispatch {
    permit: crate::policy::DispatchPermit,
    sent: std::sync::atomic::AtomicBool,
}

impl EgressClient {
    pub fn hardened() -> Result<Self> {
        static SHARED: OnceLock<reqwest::Client> = OnceLock::new();
        let client = if let Some(c) = SHARED.get() {
            c.clone()
        } else {
            let built = reqwest::Client::builder()
                .no_proxy()
                .https_only(true)
                .retry(reqwest::retry::never())
                .dns_resolver(didwebvh_rs::host_policy::guarded_dns_resolver())
                .redirect(reqwest::redirect::Policy::none())
                .timeout(Duration::from_secs(10))
                .build()?;
            let _ = SHARED.set(built.clone());
            built
        };
        Ok(Self {
            client,
            override_origin: None,
            #[cfg(feature = "import")]
            private_fixture: None,
            bound: None,
            dispatch: None,
        })
    }

    /// Test-only constructor binding egress to a local loopback mock server while keeping
    /// `.no_proxy()`, `redirect(Policy::none())`, and path/query confinement active.
    pub fn loopback_for_test(origin: &str) -> Result<Self> {
        let parsed = Url::parse(origin)?;
        let host = parsed
            .host_str()
            .ok_or_else(|| anyhow!("missing mock host"))?;
        ensure!(
            matches!(host, "127.0.0.1" | "localhost" | "::1" | "[::1]"),
            "test egress override must bind loopback"
        );
        let client = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(5))
            .build()?;
        Ok(Self {
            client,
            override_origin: Some(LoopbackOrigin(parsed)),
            #[cfg(feature = "import")]
            private_fixture: None,
            bound: None,
            dispatch: None,
        })
    }

    /// Only the disposable pack wallet can select this path. Ordinary loopback
    /// overrides remain incompatible with account-bound transports.
    #[cfg(feature = "import")]
    pub(crate) fn private_pack_fixture(port: u16) -> Result<Self> {
        let mut mock = Self::loopback_for_test(&format!("http://127.0.0.1:{port}"))?;
        mock.private_fixture = Some(
            mock.override_origin
                .take()
                .ok_or_else(|| anyhow!("missing loopback origin"))?,
        );
        Ok(mock)
    }

    pub(crate) async fn for_account(
        &self,
        connection: Option<crate::network::Connection>,
    ) -> Result<Self> {
        let Some(connection) = connection else {
            #[cfg(feature = "import")]
            ensure!(self.private_fixture.is_none(), "missing fixture connection");
            return Ok(self.clone());
        };
        ensure!(
            self.override_origin.is_none() && self.bound.is_none(),
            "incompatible transport"
        );
        let mut account = self.clone();
        #[cfg(feature = "import")]
        if let Some(origin) = account.private_fixture.take() {
            account.bound = Some(Arc::new(
                connection.bind_fixture(account.client.clone(), origin)?,
            ));
            return Ok(account);
        }
        account.bound = Some(Arc::new(connection.bind().await?));
        Ok(account)
    }

    pub(crate) fn validate_http_auth(
        &self,
        request: &reqwest::Request,
        network: Option<&crate::network::Network>,
    ) -> Result<()> {
        match (&self.bound, network) {
            (Some(bound), Some(network)) => bound.validate(request, network),
            (None, None) => crate::http_auth::https_url(request.url().as_str()).map(|_| ()),
            _ => bail!("credential transport mismatch"),
        }
    }

    pub(crate) fn guarded(mut self, permit: crate::policy::DispatchPermit) -> Self {
        self.dispatch = Some(Arc::new(GuardedDispatch {
            permit,
            sent: false.into(),
        }));
        self
    }

    pub fn permit(&self) -> Result<&crate::policy::DispatchPermit> {
        self.dispatch
            .as_ref()
            .map(|guard| &guard.permit)
            .ok_or_else(|| anyhow!("missing dispatch authorization"))
    }

    pub(crate) async fn check_dispatch(&self) -> Result<()> {
        if let Some(guard) = &self.dispatch
            && let Err(error) = guard.permit.check().await
        {
            // A later denial cannot undo an earlier operation in this task.
            if guard.sent.load(std::sync::atomic::Ordering::Acquire) {
                return Err(error);
            }
            return Err(error.context(BeforeDispatch("dispatch_check_failed")));
        }
        Ok(())
    }

    pub(crate) async fn begin_dispatch(&self) -> Result<()> {
        self.check_dispatch().await?;
        if let Some(guard) = &self.dispatch {
            guard.sent.store(true, std::sync::atomic::Ordering::Release);
        }
        Ok(())
    }

    pub async fn send(&self, request: reqwest::Request) -> Result<reqwest::Response> {
        self.begin_dispatch().await?;
        self.transmit(request).await
    }

    /// Read-only preparation does not consume the operation's reservation.
    async fn send_preflight(&self, request: reqwest::Request) -> Result<reqwest::Response> {
        self.check_dispatch().await?;
        self.transmit(request).await
    }

    /// Only the explicit loopback fixture transport may substitute its local server.
    async fn transmit(&self, mut request: reqwest::Request) -> Result<reqwest::Response> {
        if let Some(bound) = &self.bound {
            return bound.send(request).await;
        }
        #[cfg(feature = "import")]
        ensure!(self.private_fixture.is_none(), "unbound fixture transport");
        crate::http_auth::https_url(request.url().as_str())?;
        if let Some(base) = &self.override_origin {
            request = base.route(request);
        }
        self.client
            .execute(request)
            .await
            .map_err(|_| anyhow!("upstream transport failure"))
    }
    pub fn client(&self) -> &reqwest::Client {
        &self.client
    }

    pub fn resolve_origin(&self, canonical_https_origin: &str) -> Result<Url> {
        match &self.override_origin {
            Some(custom) => Ok(custom.0.clone()),
            None => {
                let parsed = Url::parse(canonical_https_origin)?;
                ensure!(parsed.scheme() == "https", "egress origin must be HTTPS");
                Ok(parsed)
            }
        }
    }
}

pub async fn bounded_json(response: reqwest::Response) -> Result<Value> {
    bounded_json_with_limit(response, RESPONSE_LIMIT).await
}

pub async fn bounded_json_with_limit(response: reqwest::Response, limit: usize) -> Result<Value> {
    decode_bounded_json(response, limit).await
}

pub(crate) async fn decode_bounded_json<T: serde::de::DeserializeOwned>(
    mut response: reqwest::Response,
    limit: usize,
) -> Result<T> {
    let limit = limit.min(RESPONSE_LIMIT);
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        ensure!(
            chunk.len() <= limit - bytes.len(),
            "upstream response exceeds limit"
        );
        bytes.extend_from_slice(&chunk);
    }
    serde_json::from_slice(&bytes).map_err(|_| anyhow!("invalid upstream JSON"))
}

/// Owner-specified threshold in the operation's budget unit. The field
/// encodes an approval condition and is excluded from argument equality.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ApprovalThreshold {
    pub field: &'static str,
    pub amount: i64,
}

#[async_trait]
pub trait CapabilityAdapter: Send + Sync {
    fn operation(&self) -> &str;
    fn provider_kind(&self) -> &str;
    fn meta(&self) -> AdapterMeta;
    fn description(&self) -> &str;
    fn discovery_eligible(&self) -> bool {
        self.manifest_digest().is_none()
    }
    fn manifest_digest(&self) -> Option<&str> {
        None
    }
    /// Deterministic authority summary for owner inspection, rendered from the
    /// pinned manifest. Declarative adapters always provide one.
    fn inspection(&self) -> Option<crate::providers::declarative::Inspection> {
        None
    }
    fn input_schema(&self) -> Value;
    fn grant_target_schema(&self) -> Value;
    fn output_schema(&self) -> Value;

    fn invocation_target(&self, args: &Value) -> Result<Value> {
        Ok(args.clone())
    }
    /// Adapters supporting narrower targets must prove containment explicitly.
    fn validate_approval_target(&self, requested: &Value, approved: &Value) -> Result<()> {
        ensure!(
            requested == approved,
            "approval cannot replace the requested target"
        );
        self.validate_grant_target(approved)
    }
    fn validate_args(&self, args: &Value) -> Result<()>;
    fn validate_grant_target(&self, target: &Value) -> Result<()>;
    fn approval_threshold(&self, _target: &Value) -> Result<Option<ApprovalThreshold>> {
        Ok(None)
    }
    fn sample_arguments(&self) -> Option<Value> {
        None
    }

    /// Optional exclusive deadline verified by the adapter for these exact arguments.
    fn request_deadline(&self, _args: &Value) -> Option<i64> {
        None
    }

    fn money_metadata(&self) -> Value {
        Value::Null
    }
    /// The amount is always expressed in the adapter's integer unit. Only
    /// adapter-declared currencies can be presented as decimal money.
    fn money_display(&self, unit: &str) -> Option<crate::pdp::MoneyDisplay> {
        let data = self.money_metadata();
        let meta = if let Some(units) = data["units"].as_object() {
            units.values().find(|v| v["unit"] == unit)?
        } else {
            &data
        };
        if meta["unit"] != unit {
            return None;
        }
        let currency = meta["currency"].as_str()?;
        let digits = meta["digits"].as_u64()?;
        if digits > 9 || currency.len() != 3 || !currency.bytes().all(|b| b.is_ascii_uppercase()) {
            return None;
        }
        Some(crate::pdp::MoneyDisplay {
            currency: currency.to_owned(),
            digits: digits as u8,
        })
    }

    fn budget_unit(&self, _args: &Value) -> Result<String> {
        Ok("calls".into())
    }

    fn policy_arguments(&self, _args: &Value) -> Result<Option<Value>> {
        Ok(None)
    }

    fn extract_facts(&self, args: &Value) -> Result<OperationFacts> {
        self.validate_args(args)?;
        let amount = match self.meta().budget_field {
            Some(field) => args[&field]
                .as_i64()
                .filter(|n| *n >= 0)
                .ok_or_else(|| anyhow!("invalid operation cost"))?,
            None => 0,
        };
        Ok(OperationFacts {
            normalized_arguments: args.clone(),
            policy_arguments: self.policy_arguments(args)?,
            target_ref: self.audit_execution_target(args),
            budget_amount: amount,
            budget_unit: self.budget_unit(args)?,
        })
    }

    fn supported_obligations(&self) -> &'static [&'static str] {
        match self.meta().boundary {
            EnforcementBoundary::TargetEnforced { .. } => &["max_artifact_ttl"],
            EnforcementBoundary::WalletExecuted => &["max_response_bytes"],
        }
    }

    /// Allowlisted resource reference for security events, independent of free-form call arguments.
    fn audit_target(&self, _target: &Value) -> Option<String> {
        None
    }

    /// Resource actually addressed by a validated invocation.
    fn audit_execution_target(&self, args: &Value) -> Option<String> {
        self.validate_args(args).ok()?;
        self.audit_target(&self.invocation_target(args).ok()?)
    }

    fn summarize_args(&self, args: &Value) -> Result<Value>;

    #[allow(clippy::too_many_arguments)]
    async fn execute(
        &self,
        custody: &dyn CustodyBackend,
        egress: &EgressClient,
        handle: &str,
        idempotency_key: Option<&str>,
        grant_target: &Value,
        args: &Value,
        bounds: DispatchBounds,
    ) -> Result<DispatchResult>;
}

#[derive(Clone)]
pub struct CapabilityRegistry {
    adapters: Arc<BTreeMap<String, Arc<dyn CapabilityAdapter>>>,
}

impl Default for CapabilityRegistry {
    fn default() -> Self {
        Self::default_registry()
    }
}

impl CapabilityRegistry {
    pub fn default_registry() -> Self {
        let mut map: BTreeMap<String, Arc<dyn CapabilityAdapter>> = BTreeMap::new();
        for adapter in [
            Arc::new(stripe::StripeRefundAdapter) as Arc<dyn CapabilityAdapter>,
            Arc::new(github::GithubCommentAdapter) as Arc<dyn CapabilityAdapter>,
            Arc::new(s3::S3PresignGetAdapter) as Arc<dyn CapabilityAdapter>,
        ] {
            map.insert(adapter.operation().to_owned(), adapter);
        }
        #[cfg(test)]
        if let Ok(adapter) = owner_fixture::ADAPTER.try_with(Arc::clone) {
            map.insert(adapter.operation().into(), adapter);
        }
        Self {
            adapters: Arc::new(map),
        }
    }

    pub fn register_manifest(&mut self, adapter: declarative::DeclarativeAdapter) {
        Arc::make_mut(&mut self.adapters).insert(adapter.operation().into(), Arc::new(adapter));
    }

    pub fn get(&self, operation: &str) -> Result<&Arc<dyn CapabilityAdapter>> {
        self.adapters
            .get(operation)
            .ok_or_else(|| anyhow!("unsupported operation: {operation}"))
    }

    pub fn specs(&self) -> Vec<OperationSpec> {
        self.adapters
            .values()
            .map(|a| OperationSpec {
                operation: a.operation().to_owned(),
                provider: a.provider_kind().to_owned(),
                discovery_eligible: crate::discovery::disclosable(a.as_ref()),
                meta: a.meta(),
                description: a.description().to_owned(),
                input_schema: a.input_schema(),
                grant_target_schema: a.grant_target_schema(),
                output_schema: a.output_schema(),
            })
            .collect()
    }

    pub fn operations_for_provider(&self, provider: &str) -> Vec<String> {
        self.adapters
            .values()
            .filter(|a| a.provider_kind() == provider)
            .map(|a| a.operation().to_owned())
            .collect()
    }

    pub fn is_valid_operation(&self, op: &str) -> bool {
        self.adapters.contains_key(op)
    }

    pub fn validate_args(&self, op: &str, args: &Value) -> Result<()> {
        self.get(op)?.validate_args(args)
    }

    pub fn validate_grant_target(&self, op: &str, target: &Value) -> Result<()> {
        self.get(op)?.validate_grant_target(target)
    }
}

/// Helper verifying that `provider` matches an adapter when creating grants.
pub fn validate_provider_operation(
    registry: &CapabilityRegistry,
    provider: &str,
    op: &str,
) -> Result<()> {
    let adapter = registry.get(op)?;
    if adapter.provider_kind() != provider {
        bail!("credential provider mismatch for operation");
    }
    Ok(())
}

pub(crate) fn verification_destination(provider: &str) -> Option<&'static str> {
    match provider {
        "stripe" => Some(stripe::VERIFY_URL),
        _ => None,
    }
}
pub(crate) async fn verify_mode(
    provider: &str,
    handle: &str,
    custody: &dyn crate::custody::CustodyBackend,
    egress: &EgressClient,
) -> Result<&'static str> {
    match provider {
        "stripe" => stripe::verify_mode(handle, custody, egress).await,
        _ => bail!("unsupported mode check"),
    }
}

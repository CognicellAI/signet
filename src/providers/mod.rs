//! Self-contained provider adapters (`ProviderAdapter` + `ProviderRegistry`) and the shared
//! hardened Mode A `EgressClient`.
//!
//! Adding a provider requires only implementing `ProviderAdapter` and registering it in
//! `ProviderRegistry::default_registry()`—without modifying `CustodyBackend`, `PolicyStore`,
//! MCP transport, or Owner Control API handlers.

pub mod github;
pub mod s3;
pub mod stripe;

pub use github::{COMMENT, Comment};
pub use s3::{GET, Object};
pub use stripe::{STRIPE_REFUND, StripeRefund};

use crate::custody::CustodyBackend;
use anyhow::{Result, anyhow, bail, ensure};
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecutionKind {
    ModeAEgress,
    ModeBCapability,
}

#[derive(Debug, Clone, Serialize)]
pub struct OperationSpec {
    pub operation: String,
    pub provider: String,
    pub mode: ExecutionKind,
    pub description: String,
    pub args_schema: Value,
    pub grant_target_schema: Value,
}

#[derive(Debug, Clone, Default)]
pub struct PolicyDecision {
    pub dynamic_step_up: bool,
    pub idempotency_key: Option<String>,
    pub resource_key: Option<String>,
    pub amount_minor: Option<i64>,
    pub max_resource_minor: Option<i64>,
}

#[derive(Debug, Clone)]
pub struct DispatchResult {
    pub payload: Value,
    pub provider_status: Option<u16>,
}

/// Shared, hardened Mode A HTTP egress client:
/// - `.no_proxy()` prevents credential exfiltration via `HTTPS_PROXY` / `ALL_PROXY` (M1)
/// - `.https_only(true)` by default (loopback HTTP override available strictly for isolated unit tests)
/// - `.redirect(Policy::none())` prevents cross-origin auth-header forwarding
/// - `guarded_dns_resolver()` blocks loopback/private/link-local/metadata IP resolution on public runs
#[derive(Clone)]
pub struct EgressClient {
    client: reqwest::Client,
    override_origin: Option<Url>,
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
        })
    }

    /// Test-only constructor binding Mode A egress to a local loopback mock server while keeping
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
            override_origin: Some(parsed),
        })
    }

    pub fn client(&self) -> &reqwest::Client {
        &self.client
    }

    pub fn resolve_origin(&self, canonical_https_origin: &str) -> Result<Url> {
        match &self.override_origin {
            Some(custom) => Ok(custom.clone()),
            None => {
                let parsed = Url::parse(canonical_https_origin)?;
                ensure!(parsed.scheme() == "https", "egress origin must be HTTPS");
                Ok(parsed)
            }
        }
    }
}

/// Kept as a public helper for compatibility with existing request-binding unit tests.
pub fn github_client() -> Result<reqwest::Client> {
    Ok(EgressClient::hardened()?.client)
}

#[async_trait]
pub trait ProviderAdapter: Send + Sync {
    fn operation(&self) -> &'static str;
    fn provider_kind(&self) -> &'static str;
    fn mode(&self) -> ExecutionKind;
    fn description(&self) -> &'static str;
    fn args_schema(&self) -> Value;
    fn grant_target_schema(&self) -> Value;

    fn validate_args(&self, args: &Value) -> Result<()>;
    fn validate_grant_target(&self, target: &Value) -> Result<()>;

    /// Check whether validated call `args` satisfy `grant_target`, returning dynamic step-up,
    /// optional caller idempotency key, and optional cumulative resource/amount accounting bounds.
    fn evaluate_grant(&self, grant_target: &Value, args: &Value) -> Result<PolicyDecision>;

    fn summarize_args(&self, args: &Value) -> Result<Value>;

    #[allow(clippy::too_many_arguments)]
    async fn execute(
        &self,
        custody: &dyn CustodyBackend,
        egress: &EgressClient,
        handle: &str,
        attempt_id: &str,
        grant_target: &Value,
        args: &Value,
        remaining_seconds: u64,
    ) -> Result<DispatchResult>;
}

#[derive(Clone)]
pub struct ProviderRegistry {
    adapters: Arc<BTreeMap<String, Arc<dyn ProviderAdapter>>>,
}

impl Default for ProviderRegistry {
    fn default() -> Self {
        Self::default_registry()
    }
}

impl ProviderRegistry {
    pub fn default_registry() -> Self {
        let mut map: BTreeMap<String, Arc<dyn ProviderAdapter>> = BTreeMap::new();
        for adapter in [
            Arc::new(stripe::StripeRefundAdapter) as Arc<dyn ProviderAdapter>,
            Arc::new(github::GithubCommentAdapter) as Arc<dyn ProviderAdapter>,
            Arc::new(s3::S3GetObjectAdapter) as Arc<dyn ProviderAdapter>,
        ] {
            map.insert(adapter.operation().to_owned(), adapter);
        }
        Self {
            adapters: Arc::new(map),
        }
    }

    pub fn get(&self, op: &str) -> Result<Arc<dyn ProviderAdapter>> {
        self.adapters
            .get(op)
            .cloned()
            .ok_or_else(|| anyhow!("unknown operation"))
    }

    pub fn operations_for_provider(&self, provider: &str) -> Vec<String> {
        self.adapters
            .values()
            .filter(|a| a.provider_kind() == provider)
            .map(|a| a.operation().to_owned())
            .collect()
    }

    pub fn specs(&self) -> Vec<OperationSpec> {
        self.adapters
            .values()
            .map(|a| OperationSpec {
                operation: a.operation().to_owned(),
                provider: a.provider_kind().to_owned(),
                mode: a.mode(),
                description: a.description().to_owned(),
                args_schema: a.args_schema(),
                grant_target_schema: a.grant_target_schema(),
            })
            .collect()
    }
}

/// Typed convenience enum retained for CLI argument validation and existing unit tests.
pub enum Operation {
    StripeRefund(StripeRefund),
    Comment(Comment),
    Get(Object),
}

impl Operation {
    pub fn parse(op: &str, args: Value) -> Result<Self> {
        match op {
            STRIPE_REFUND => Ok(Self::StripeRefund(StripeRefund::parse(args)?)),
            COMMENT => Ok(Self::Comment(Comment::parse(args)?)),
            GET => Ok(Self::Get(Object::parse(args)?)),
            _ => bail!("unknown operation"),
        }
    }

    pub fn target(&self) -> Value {
        match self {
            Self::StripeRefund(r) => json!({
                "currency": r.currency,
                "max_amount_cents": r.amount_cents,
            }),
            Self::Comment(c) => json!({"owner": c.owner, "repo": c.repo, "issue": c.issue}),
            Self::Get(o) => json!({"bucket": o.bucket, "key": o.key}),
        }
    }
}

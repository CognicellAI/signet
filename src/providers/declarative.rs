//! Deliberately narrow manifest profile: one path-bound GET and one enumerated response field.
use super::{
    AdapterMeta, CapabilityAdapter, DispatchResult, EgressClient, EnforcementBoundary,
    PolicyDecision, ProviderStatus,
};
use crate::{custody::CustodyBackend, identity, vault::validate_bearer_origin};
use anyhow::{Context, Result, ensure};
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReadManifest {
    version: u8,
    operation: String,
    description: String,
    method: String,
    origin: String,
    path: String,
    parameters: BTreeMap<String, PathType>,
    output: Output,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
enum PathType {
    String,
    Integer,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Output {
    field: String,
    allowed: Vec<String>,
}

fn segment(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 100
        && s != "."
        && s != ".."
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"_.-".contains(&c))
}

impl ReadManifest {
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        ensure!(bytes.len() <= 16_384, "manifest exceeds 16 KiB");
        let m: Self = serde_json::from_slice(bytes)?;
        ensure!(
            m.version == 1 && m.method == "GET",
            "unsupported manifest profile"
        );
        validate_bearer_origin(&m.origin)?;
        ensure!(
            segment(&m.operation) && !m.operation.starts_with("signet."),
            "invalid operation name"
        );
        ensure!(
            !m.description.is_empty()
                && m.description.len() <= 200
                && !m.description.chars().any(char::is_control),
            "invalid description"
        );
        ensure!(
            segment(&m.output.field)
                && (1..=32).contains(&m.output.allowed.len())
                && m.output.allowed.iter().all(|v| segment(v)),
            "invalid output allowlist"
        );
        let mut bound = BTreeSet::new();
        for part in m
            .path
            .strip_prefix('/')
            .context("absolute API path required")?
            .split('/')
        {
            if let Some(key) = part.strip_prefix('{').and_then(|s| s.strip_suffix('}')) {
                ensure!(
                    segment(key) && m.parameters.contains_key(key) && bound.insert(key),
                    "invalid path binding"
                );
            } else {
                ensure!(segment(part), "invalid literal path segment");
            }
        }
        ensure!(
            !bound.is_empty() && bound.len() == m.parameters.len(),
            "unbound parameters"
        );
        Ok(m)
    }

    pub fn digest(&self) -> Result<String> {
        Ok(identity::sha256_hex(&identity::canonical_json_bytes(
            &serde_json::to_value(self)?,
        )?))
    }

    fn path_for(&self, args: &Value) -> Result<String> {
        let object = args.as_object().context("expected argument object")?;
        ensure!(
            object.len() == self.parameters.len(),
            "unexpected or missing arguments"
        );
        let mut path = self.path.clone();
        for (name, ty) in &self.parameters {
            let arg = object.get(name).context("missing path parameter")?;
            let value = match ty {
                PathType::Integer => arg
                    .as_u64()
                    .filter(|n| *n > 0)
                    .context("positive integer required")?
                    .to_string(),
                PathType::String => arg
                    .as_str()
                    .filter(|s| segment(s))
                    .context("invalid path segment")?
                    .to_owned(),
            };
            path = path.replace(&format!("{{{name}}}"), &value);
        }
        Ok(path)
    }
}

#[async_trait]
impl CapabilityAdapter for ReadManifest {
    fn operation(&self) -> &str {
        &self.operation
    }
    fn provider_kind(&self) -> &str {
        &self.origin
    }
    fn description(&self) -> &str {
        &self.description
    }
    fn meta(&self) -> AdapterMeta {
        AdapterMeta {
            boundary: EnforcementBoundary::WalletExecuted,
            supports_idempotency_key: false,
            budget_field: None,
        }
    }
    fn input_schema(&self) -> Value {
        let props: BTreeMap<_, _> = self.parameters.iter().map(|(name, ty)| {
            let schema = match ty {
                PathType::Integer => json!({"type":"integer","minimum":1}),
                PathType::String => json!({"type":"string","minLength":1,"maxLength":100,"pattern":"^[A-Za-z0-9_.-]+$","not":{"enum":[".",".."]}}),
            };
            (name, schema)
        }).collect();
        json!({"type":"object","properties":props,"required":props.keys().collect::<Vec<_>>(),"additionalProperties":false})
    }
    fn grant_target_schema(&self) -> Value {
        self.input_schema()
    }
    fn output_schema(&self) -> Value {
        json!({"type":"object","additionalProperties":false,"required":[self.output.field],"properties":{(&self.output.field):{"type":"string","enum":self.output.allowed}}})
    }
    fn validate_args(&self, args: &Value) -> Result<()> {
        self.path_for(args).map(drop)
    }
    fn validate_grant_target(&self, target: &Value) -> Result<()> {
        self.validate_args(target)
    }
    fn evaluate_grant(&self, target: &Value, args: &Value) -> Result<PolicyDecision> {
        self.validate_args(args)?;
        ensure!(target == args, "target outside grant");
        Ok(PolicyDecision::default())
    }
    fn audit_target(&self, target: &Value) -> Option<String> {
        self.path_for(target).ok()
    }
    fn summarize_args(&self, args: &Value) -> Result<Value> {
        self.validate_args(args)?;
        Ok(json!({"operation":self.operation,"target":args,"returns":self.output.field}))
    }
    async fn execute(
        &self,
        custody: &dyn CustodyBackend,
        egress: &EgressClient,
        handle: &str,
        _key: Option<&str>,
        target: &Value,
        args: &Value,
        _remaining: u64,
    ) -> Result<DispatchResult> {
        self.evaluate_grant(target, args)?;
        let path = self.path_for(args)?;
        let url = url::Url::parse(&self.origin)?.join(&path)?;
        let mut request = egress
            .client()
            .get(url)
            .header("User-Agent", "signet-core")
            .header("Accept", "application/json")
            .build()?;
        custody
            .inject_bearer(handle, &self.origin, &mut request)
            .await?;
        // Only the loopback integration-test client substitutes a transport address.
        if let Some(mock) = &egress.override_origin {
            *request.url_mut() = mock.join(&path)?;
        }
        let mut response = egress
            .client()
            .execute(request)
            .await
            .context("provider read failed")?;
        let status = response.status().as_u16();
        if status != 200 {
            return Err(ProviderStatus(status).into());
        }
        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await? {
            ensure!(
                body.len() + chunk.len() <= 256 * 1024,
                "provider response too large"
            );
            body.extend_from_slice(&chunk);
        }
        let raw: Value = serde_json::from_slice(&body).context("invalid provider JSON")?;
        let value = raw
            .get(&self.output.field)
            .and_then(Value::as_str)
            .filter(|v| self.output.allowed.iter().any(|allowed| allowed == v))
            .context("invalid projected provider field")?;
        Ok(DispatchResult {
            payload: json!({(&self.output.field): value}),
            provider_status: Some(status),
            artifact_expires_at: None,
        })
    }
}

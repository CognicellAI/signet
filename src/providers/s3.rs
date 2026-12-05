use super::{
    AdapterMeta, CapabilityAdapter, DispatchResult, EgressClient, EnforcementBoundary,
    PolicyDecision,
};
use crate::custody::CustodyBackend;
use anyhow::{Context, Result, ensure};
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

pub const PRESIGN_GET: &str = "s3.presign.get.v1";
pub const MAX_PRESIGN_TTL_SECS: u64 = 60;

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct S3Object {
    pub bucket: String,
    pub key: String,
}

impl S3Object {
    pub fn parse(args: Value) -> Result<Self> {
        let o: Self = serde_json::from_value(args)?;
        ensure!(
            !o.bucket.is_empty()
                && (3..=63).contains(&o.bucket.len())
                && !o.bucket.starts_with('.')
                && !o.bucket.ends_with('.')
                && o.bucket
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"-.".contains(&b)),
            "invalid bucket"
        );
        // Reject leading '/', NUL bytes, ASCII control chars, and '.' / '..' segments.
        ensure!(
            !o.key.is_empty()
                && o.key.len() <= 1024
                && !o.key.starts_with('/')
                && !o.key.bytes().any(|b| b < 0x20 || b == 0x7f)
                && !o
                    .key
                    .split('/')
                    .any(|s| s.is_empty() || s == "." || s == ".."),
            "invalid key"
        );
        Ok(o)
    }
}

pub struct S3PresignGetAdapter;

#[async_trait]
impl CapabilityAdapter for S3PresignGetAdapter {
    fn operation(&self) -> &'static str {
        PRESIGN_GET
    }

    fn provider_kind(&self) -> &'static str {
        "s3"
    }

    fn meta(&self) -> AdapterMeta {
        AdapterMeta {
            boundary: EnforcementBoundary::TargetEnforced {
                max_ttl_secs: MAX_PRESIGN_TTL_SECS,
            },
            supports_idempotency_key: false,
            budget_field: None,
        }
    }

    fn description(&self) -> &'static str {
        "Issue a short-lived SigV4 presigned GET URL for one approved S3 object (active until expiry)"
    }

    fn input_schema(&self) -> Value {
        json!({
            "type": "object",
            "additionalProperties": false,
            "properties": {
                "bucket": { "type": "string" },
                "key": { "type": "string" }
            },
            "required": ["bucket", "key"]
        })
    }

    fn grant_target_schema(&self) -> Value {
        self.input_schema()
    }

    fn output_schema(&self) -> Value {
        json!({
            "type": "object",
            "additionalProperties": false,
            "properties": {
                "method": { "type": "string" },
                "presigned_url": { "type": "string" },
                "ttl_seconds": { "type": "integer" },
                "expires_at": { "type": "integer" }
            },
            "required": ["method", "presigned_url", "ttl_seconds", "expires_at"]
        })
    }

    fn validate_args(&self, args: &Value) -> Result<()> {
        S3Object::parse(args.clone()).map(|_| ())
    }

    fn validate_grant_target(&self, target: &Value) -> Result<()> {
        S3Object::parse(target.clone()).map(|_| ())
    }

    fn evaluate_grant(&self, grant_target: &Value, args: &Value) -> Result<PolicyDecision> {
        let granted = S3Object::parse(grant_target.clone())?;
        let requested = S3Object::parse(args.clone())?;
        ensure!(granted == requested, "target outside grant");
        Ok(PolicyDecision::default())
    }

    fn audit_target(&self, target: &Value) -> Option<String> {
        let object = S3Object::parse(target.clone()).ok()?;
        // Keys may themselves contain URLs or private path segments.
        let key = if object
            .key
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"-_./".contains(&c))
        {
            object.key
        } else {
            format!(
                "sha256-{}",
                crate::identity::sha256_hex(object.key.as_bytes())
            )
        };
        Some(format!("s3://{}/{key}", object.bucket))
    }

    fn summarize_args(&self, args: &Value) -> Result<Value> {
        let o = S3Object::parse(args.clone())?;
        Ok(json!({
            "operation": PRESIGN_GET,
            "bucket": o.bucket,
            "key": o.key,
        }))
    }

    async fn execute(
        &self,
        custody: &dyn CustodyBackend,
        _egress: &EgressClient,
        handle: &str,
        _idempotency_key: Option<&str>,
        _grant_target: &Value,
        args: &Value,
        remaining_seconds: u64,
    ) -> Result<DispatchResult> {
        let o = S3Object::parse(args.clone()).context(super::BeforeDispatch("invalid_target"))?;
        let ttl = remaining_seconds.min(MAX_PRESIGN_TTL_SECS);
        if ttl == 0 {
            return Err(
                anyhow::anyhow!("expired grant").context(super::BeforeDispatch("grant_expired"))
            );
        }
        let cap = custody
            .presign_s3_get(handle, &o.bucket, &o.key, ttl)
            .await
            .context(super::BeforeDispatch("artifact_not_issued"))?;
        Ok(DispatchResult {
            payload: json!({
                "method": cap.method,
                "presigned_url": cap.url,
                "ttl_seconds": cap.ttl_seconds,
                "expires_at": cap.expires_at,
            }),
            provider_status: None,
            artifact_expires_at: Some(cap.expires_at),
        })
    }
}

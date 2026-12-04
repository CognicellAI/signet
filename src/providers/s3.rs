use super::{DispatchResult, EgressClient, ExecutionKind, ProviderAdapter};
use crate::custody::CustodyBackend;
use anyhow::{Result, ensure};
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

pub const GET: &str = "s3.object.get.v1";

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Object {
    pub bucket: String,
    pub key: String,
}

impl Object {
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
        // M6 hardening: reject leading '/', NUL bytes, ASCII control chars, and '.' / '..' segments.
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

pub struct S3GetObjectAdapter;

#[async_trait]
impl ProviderAdapter for S3GetObjectAdapter {
    fn operation(&self) -> &'static str {
        GET
    }

    fn provider_kind(&self) -> &'static str {
        "s3"
    }

    fn mode(&self) -> ExecutionKind {
        ExecutionKind::ModeBCapability
    }

    fn description(&self) -> &'static str {
        "Issue a short-lived URL for an approved object"
    }

    fn args_schema(&self) -> Value {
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
        self.args_schema()
    }

    fn validate_args(&self, args: &Value) -> Result<()> {
        Object::parse(args.clone()).map(|_| ())
    }

    fn validate_grant_target(&self, target: &Value) -> Result<()> {
        Object::parse(target.clone()).map(|_| ())
    }

    fn evaluate_grant(&self, grant_target: &Value, args: &Value) -> Result<super::PolicyDecision> {
        let granted = Object::parse(grant_target.clone())?;
        let requested = Object::parse(args.clone())?;
        ensure!(granted == requested, "target outside grant");
        Ok(super::PolicyDecision::default())
    }

    fn summarize_args(&self, args: &Value) -> Result<Value> {
        let o = Object::parse(args.clone())?;
        Ok(json!({
            "operation": GET,
            "bucket": o.bucket,
            "key": o.key,
        }))
    }

    async fn execute(
        &self,
        custody: &dyn CustodyBackend,
        _egress: &EgressClient,
        handle: &str,
        _attempt_id: &str,
        _grant_target: &Value,
        args: &Value,
        remaining_seconds: u64,
    ) -> Result<DispatchResult> {
        let o = Object::parse(args.clone())?;
        let ttl = remaining_seconds.min(60);
        ensure!(ttl > 0, "expired grant");
        let cap = custody
            .presign_s3_get(handle, &o.bucket, &o.key, ttl)
            .await?;
        Ok(DispatchResult {
            payload: json!({
                "method": cap.method,
                "url": cap.url,
                "ttl_seconds": cap.ttl_seconds,
            }),
            provider_status: None,
        })
    }
}

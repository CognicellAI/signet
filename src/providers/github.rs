use super::{
    AdapterMeta, CapabilityAdapter, DispatchResult, EgressClient, EnforcementBoundary,
    PolicyDecision, ProviderStatus,
};
use crate::custody::CustodyBackend;
use anyhow::{Context, Result, anyhow, ensure};
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

pub const COMMENT: &str = "github.issue.comment.v1";
pub const GITHUB_ORIGIN: &str = "https://api.github.com";

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Comment {
    pub owner: String,
    pub repo: String,
    pub issue: u64,
    pub body: String,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct CommentGrantTarget {
    owner: String,
    repo: String,
    issue: u64,
}

fn validate_repo_component(name: &str) -> Result<()> {
    ensure!(
        !name.is_empty()
            && name.len() <= 100
            && name != "."
            && name != ".."
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b)),
        "invalid repository"
    );
    Ok(())
}

impl Comment {
    pub fn parse(args: Value) -> Result<Self> {
        let c: Self = serde_json::from_value(args)?;
        validate_repo_component(&c.owner)?;
        validate_repo_component(&c.repo)?;
        ensure!(
            c.issue > 0 && !c.body.is_empty() && c.body.len() <= 3000,
            "invalid comment"
        );
        Ok(c)
    }

    fn relative_path(&self) -> String {
        format!(
            "/repos/{}/{}/issues/{}/comments",
            self.owner, self.repo, self.issue
        )
    }

    pub fn unauthenticated_request(
        &self,
        client: &reqwest::Client,
        origin: &url::Url,
    ) -> Result<reqwest::Request> {
        let path = self.relative_path();
        let destination = origin.join(&path)?;
        ensure!(
            destination.origin() == origin.origin()
                && destination.path() == path
                && destination.query().is_none()
                && destination.fragment().is_none(),
            "disallowed egress target"
        );
        Ok(client
            .post(destination)
            .header("User-Agent", "signet-core")
            .json(&json!({"body": self.body}))
            .build()?)
    }
}

pub struct GithubCommentAdapter;

#[async_trait]
impl CapabilityAdapter for GithubCommentAdapter {
    fn operation(&self) -> &'static str {
        COMMENT
    }

    fn provider_kind(&self) -> &'static str {
        "github"
    }

    fn meta(&self) -> AdapterMeta {
        AdapterMeta {
            boundary: EnforcementBoundary::WalletExecuted,
            supports_idempotency_key: false,
            budget_field: None,
        }
    }

    fn description(&self) -> &'static str {
        "Post an owner-authorized issue comment"
    }

    fn input_schema(&self) -> Value {
        json!({
            "type": "object",
            "additionalProperties": false,
            "properties": {
                "owner": { "type": "string" },
                "repo": { "type": "string" },
                "issue": { "type": "integer", "minimum": 1 },
                "body": { "type": "string", "minLength": 1, "maxLength": 3000 }
            },
            "required": ["owner", "repo", "issue", "body"]
        })
    }

    fn grant_target_schema(&self) -> Value {
        json!({
            "type": "object",
            "additionalProperties": false,
            "properties": {
                "owner": { "type": "string" },
                "repo": { "type": "string" },
                "issue": { "type": "integer", "minimum": 1 }
            },
            "required": ["owner", "repo", "issue"]
        })
    }

    fn output_schema(&self) -> Value {
        json!({
            "type": "object",
            "additionalProperties": false,
            "properties": {
                "comment_id": { "type": "integer" }
            },
            "required": ["comment_id"]
        })
    }

    fn validate_args(&self, args: &Value) -> Result<()> {
        Comment::parse(args.clone()).map(|_| ())
    }

    fn validate_grant_target(&self, target: &Value) -> Result<()> {
        let t: CommentGrantTarget = serde_json::from_value(target.clone())?;
        validate_repo_component(&t.owner)?;
        validate_repo_component(&t.repo)?;
        ensure!(t.issue > 0, "invalid issue number");
        Ok(())
    }

    fn evaluate_grant(&self, grant_target: &Value, args: &Value) -> Result<PolicyDecision> {
        let t: CommentGrantTarget = serde_json::from_value(grant_target.clone())?;
        let c = Comment::parse(args.clone())?;
        ensure!(
            c.owner == t.owner && c.repo == t.repo && c.issue == t.issue,
            "target outside grant"
        );
        Ok(PolicyDecision::default())
    }

    fn audit_target(&self, target: &Value) -> Option<String> {
        let t: CommentGrantTarget = serde_json::from_value(target.clone()).ok()?;
        Some(format!("github:issue:{}/{}#{}", t.owner, t.repo, t.issue))
    }

    fn audit_execution_target(&self, args: &Value) -> Option<String> {
        let c = Comment::parse(args.clone()).ok()?;
        Some(format!("github:issue:{}/{}#{}", c.owner, c.repo, c.issue))
    }

    fn summarize_args(&self, args: &Value) -> Result<Value> {
        let c = Comment::parse(args.clone())?;
        Ok(json!({
            "operation": COMMENT,
            "repository": format!("{}/{}", c.owner, c.repo),
            "issue": c.issue,
            "body": c.body,
        }))
    }

    async fn execute(
        &self,
        custody: &dyn CustodyBackend,
        egress: &EgressClient,
        handle: &str,
        _idempotency_key: Option<&str>,
        _grant_target: &Value,
        args: &Value,
        _remaining_seconds: u64,
    ) -> Result<DispatchResult> {
        let req = async {
            let c = Comment::parse(args.clone())?;
            let origin = egress.resolve_origin(GITHUB_ORIGIN)?;
            let mut req = c.unauthenticated_request(egress.client(), &origin)?;
            custody.inject_bearer(handle, "github", &mut req).await?;

            anyhow::Ok(req)
        }
        .await
        .context(super::BeforeDispatch("pre_dispatch_failure"))?;

        let reply = egress
            .client()
            .execute(req)
            .await
            .map_err(|_| anyhow!("provider outcome uncertain"))?;
        let status = reply.status().as_u16();
        if reply.status() != reqwest::StatusCode::CREATED {
            return Err(ProviderStatus(status).into());
        }
        let body: Value = reply.json().await?;
        let comment_id = body["id"]
            .as_u64()
            .ok_or_else(|| anyhow!("missing provider receipt"))?;
        Ok(DispatchResult {
            payload: json!({"comment_id": comment_id}),
            provider_status: Some(status),
            artifact_expires_at: None,
        })
    }
}

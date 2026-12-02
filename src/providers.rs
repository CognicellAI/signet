use crate::vault::Credential;
use anyhow::{Result, ensure};
use aws_sdk_s3::{
    Client,
    config::{BehaviorVersion, Credentials, Region},
    presigning::PresigningConfig,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::time::Duration;

#[derive(Debug)]
pub struct ProviderStatus(pub u16);
impl std::fmt::Display for ProviderStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "provider returned HTTP {}", self.0)
    }
}
impl std::error::Error for ProviderStatus {}

pub const COMMENT: &str = "github.issue.comment.v1";
pub const GET: &str = "s3.object.get.v1";

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Comment {
    pub owner: String,
    pub repo: String,
    pub issue: u64,
    pub body: String,
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Object {
    pub bucket: String,
    pub key: String,
}

pub enum Operation {
    Comment(Comment),
    Get(Object),
}
impl Operation {
    pub fn parse(op: &str, args: Value) -> Result<Self> {
        match op {
            COMMENT => {
                let c: Comment = serde_json::from_value(args)?;
                for name in [&c.owner, &c.repo] {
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
                }
                ensure!(
                    c.issue > 0 && !c.body.is_empty() && c.body.len() <= 3000,
                    "invalid comment"
                );
                Ok(Self::Comment(c))
            }
            GET => {
                let o: Object = serde_json::from_value(args)?;
                ensure!(
                    !o.bucket.is_empty()
                        && o.bucket.len() <= 63
                        && o.bucket.bytes().all(|b| b.is_ascii_lowercase()
                            || b.is_ascii_digit()
                            || b"-.".contains(&b)),
                    "invalid bucket"
                );
                ensure!(
                    !o.key.is_empty()
                        && o.key.len() <= 1024
                        && !o.key.split('/').any(|s| s == "." || s == ".."),
                    "invalid key"
                );
                Ok(Self::Get(o))
            }
            _ => anyhow::bail!("unknown operation"),
        }
    }
    pub fn target(&self) -> Value {
        match self {
            Self::Comment(c) => json!({"owner":c.owner,"repo":c.repo,"issue":c.issue}),
            Self::Get(o) => json!({"bucket":o.bucket,"key":o.key}),
        }
    }
    pub async fn execute(&self, credential: &Credential, remaining: u64) -> Result<Value> {
        match (self, credential) {
            (Self::Comment(c), Credential::Github { token }) => {
                let client = github_client()?;
                let request = c.authorized_request(&client, token)?;
                let reply = client
                    .execute(request)
                    .await
                    .map_err(|_| anyhow::anyhow!("provider outcome uncertain"))?;
                if reply.status() != reqwest::StatusCode::CREATED {
                    return Err(ProviderStatus(reply.status().as_u16()).into());
                }
                let body: Value = reply.json().await?;
                Ok(
                    json!({"comment_id":body["id"].as_u64().ok_or_else(||anyhow::anyhow!("missing provider receipt"))?}),
                )
            }
            (
                Self::Get(o),
                Credential::S3 {
                    region,
                    endpoint,
                    access_key,
                    secret_key,
                },
            ) => {
                let config = aws_sdk_s3::Config::builder()
                    .behavior_version(BehaviorVersion::latest())
                    .region(Region::new(region.clone()))
                    .credentials_provider(Credentials::new(
                        access_key,
                        secret_key,
                        None,
                        None,
                        "signet-local-vault",
                    ))
                    .endpoint_url(endpoint)
                    .force_path_style(true)
                    .build();
                let ttl = remaining.min(60);
                ensure!(ttl > 0, "expired grant");
                let signed = Client::from_conf(config)
                    .get_object()
                    .bucket(&o.bucket)
                    .key(&o.key)
                    .presigned(PresigningConfig::expires_in(Duration::from_secs(ttl))?)
                    .await?;
                Ok(json!({"method":"GET","url":signed.uri(),"ttl_seconds":ttl}))
            }
            _ => anyhow::bail!("credential class mismatch"),
        }
    }
}
/// The transport controls the origin, redirects and credentials for this compiled profile.
pub fn github_client() -> Result<reqwest::Client> {
    Ok(reqwest::Client::builder()
        .https_only(true)
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(10))
        .build()?)
}

impl Comment {
    /// Provider mapping uses only the arguments approved by the wallet.
    fn relative_path(&self) -> String {
        format!(
            "/repos/{}/{}/issues/{}/comments",
            self.owner, self.repo, self.issue
        )
    }
    pub fn authorized_request(
        &self,
        client: &reqwest::Client,
        token: &str,
    ) -> Result<reqwest::Request> {
        let origin = url::Url::parse("https://api.github.com")?;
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
            .bearer_auth(token)
            .json(&json!({"body":self.body}))
            .build()?)
    }
}

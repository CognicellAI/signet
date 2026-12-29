use crate::config::Config;
use crate::sign::{Proof, cli, digest, nonce, now, proof};
use anyhow::{Context, Result, bail, ensure};
use reqwest::{Client, Response};
use serde_json::{Value, json};
use std::{
    collections::BTreeSet,
    io::Write,
    net::IpAddr,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use tokio::sync::Mutex;

const LIMIT: usize = 1024 * 1024;
const DISCOVERY: &str = "urn:signet:operation-discovery:v1";
pub struct Operation {
    pub name: String,
    pub description: String,
    pub schema: Value,
    pub validator: jsonschema::Validator,
}
struct Catalog {
    expires: i64,
    entries: Arc<Vec<Operation>>,
}
pub struct Wallet {
    pub cfg: Config,
    http: Client,
    verified: tokio::sync::OnceCell<()>,
    signing: Mutex<()>,
    catalog: Mutex<Option<Catalog>>,
}
fn public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v) => {
            let [a, b, c, _] = v.octets();
            !v.is_private()
                && !v.is_loopback()
                && !v.is_link_local()
                && !v.is_documentation()
                && !v.is_broadcast()
                && a != 0
                && a < 224
                && !(a == 100 && (64..128).contains(&b))
                && !(a == 198 && (b == 18 || b == 19))
                && !(a == 192 && b == 0 && c <= 2)
        }
        IpAddr::V6(v) => {
            let seg = v.segments();
            (seg[0] & 0xe000) == 0x2000
                && !matches!((seg[0], seg[1]), (0x2001, 0 | 0xdb8) | (0x2002, _))
        }
    }
}
struct GuardedResolve {
    host: String,
}
impl reqwest::dns::Resolve for GuardedResolve {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let host = self.host.clone();
        let name = name.as_str().trim_matches(['[', ']']).to_owned();
        Box::pin(async move {
            // This bridge talks to exactly one wallet endpoint; anything else
            // is a configuration error and fails closed.
            let resolve = async {
                if name != host {
                    return Err(std::io::Error::other(format!(
                        "Unexpected host resolution: {name}"
                    )));
                }
                let addrs: Vec<_> = tokio::net::lookup_host((name.as_str(), 0))
                    .await?
                    .filter(|a| public_ip(a.ip()))
                    .collect();
                if addrs.is_empty() {
                    return Err(std::io::Error::other(
                        "Wallet must resolve to public addresses",
                    ));
                }
                Ok(addrs)
            };
            let addrs = resolve.await.map_err(anyhow::Error::from)?;
            Ok(Box::new(addrs.into_iter())
                as Box<dyn Iterator<Item = std::net::SocketAddr> + Send>)
        })
    }
}
fn safe_reason(value: &str) -> bool {
    matches!(
        value,
        "grant_revoked"
            | "grant_expired"
            | "grant_quota_exhausted"
            | "grant_budget_exceeded"
            | "target outside grant"
            | "manifest_drift"
            | "authorization_changed"
            | "request_conflict"
            | "denial_cooldown"
            | "pending_tasks_limit"
            | "pinned_kid_mismatch"
            | "policy_denied"
            | "invalid_request"
    )
}

async fn bounded(mut response: Response, limit: usize) -> Result<Vec<u8>> {
    ensure!(
        response.content_length().is_none_or(|n| n <= limit as u64),
        "Wallet response too large"
    );
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        ensure!(
            bytes.len() + chunk.len() <= limit,
            "Wallet response too large"
        );
        bytes.extend_from_slice(&chunk);
    }
    Ok(bytes)
}
fn external_schema(schema: &Value) -> bool {
    match schema {
        Value::Object(obj) => obj.iter().any(|(k, v)| {
            matches!(k.as_str(), "$ref" | "$dynamicRef" | "$recursiveRef" | "$id")
                || external_schema(v)
        }),
        Value::Array(arr) => arr.iter().any(external_schema),
        _ => false,
    }
}
fn operations(entries: Value, limit: usize) -> Result<Vec<Operation>> {
    let list = entries.as_array().context("Invalid operation catalog")?;
    ensure!(list.len() <= limit, "Too many operations");
    let mut names = BTreeSet::new();
    list.iter()
        .map(|e| {
            let name = e["op"].as_str().context("Missing operation")?;
            ensure!(
                !name.is_empty()
                    && name.len() <= 128
                    && name
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
                    && names.insert(name),
                "Invalid or duplicate operation name"
            );
            let description = e["description"].as_str().context("Missing description")?;
            ensure!(
                description.chars().count() <= 256 && !description.chars().any(char::is_control),
                "Unsafe operation description"
            );
            ensure!(
                matches!(
                    e["access_hint"].as_str(),
                    Some("grant_present" | "approval_required")
                ),
                "Invalid access hint"
            );
            let schema = &e["input_schema"];
            ensure!(
                schema["type"] == "object"
                    && schema["additionalProperties"] == false
                    && !external_schema(schema),
                "Expected closed local schema"
            );
            let validator = jsonschema::validator_for(schema)
                .map_err(|_| anyhow::anyhow!("Invalid operation schema"))?;
            Ok(Operation {
                name: name.into(),
                description: description.into(),
                schema: schema.clone(),
                validator,
            })
        })
        .collect()
}
impl Wallet {
    pub async fn new(cfg: Config) -> Result<Self> {
        let mut builder = Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(5));
        if !cfg.local {
            let host = cfg
                .endpoint
                .host_str()
                .context("Expected hostname")?
                .trim_matches(['[', ']'])
                .to_owned();
            // Fresh resolution per connection, with the public-address guard
            // applied every time, so long-lived IDE sessions survive DNS
            // rotations without keeping boot-time IPs frozen.
            builder = builder.dns_resolver(GuardedResolve { host });
        }
        Ok(Self {
            cfg,
            http: builder.build()?,
            verified: tokio::sync::OnceCell::new(),
            signing: Mutex::new(()),
            catalog: Mutex::new(None),
        })
    }
    async fn history(&self) -> Result<String> {
        let cfg = &self.cfg;
        let history = if cfg.local {
            let fetch = |route: &str| {
                self.http
                    .get(cfg.endpoint.join(route).expect("constant URL path"))
                    .timeout(Duration::from_secs(10))
                    .send()
            };
            let raw = bounded(
                fetch("/.well-known/did.jsonl").await?.error_for_status()?,
                LIMIT,
            )
            .await?;
            let history = String::from_utf8(raw)?;
            let card: Value = serde_json::from_slice(
                &bounded(
                    fetch("/.well-known/agent-card.json")
                        .await?
                        .error_for_status()?,
                    65536,
                )
                .await?,
            )?;
            ensure!(
                card["capabilities"]["extendedAgentCard"] == true
                    && card["capabilities"]["extensions"]
                        .as_array()
                        .is_some_and(|ext| ext
                            .iter()
                            .filter(|item| item["uri"] == DISCOVERY)
                            .count()
                            == 1),
                "Wallet does not advertise authenticated discovery"
            );
            let evidence = serde_json::to_vec(&json!({"history":history,"card":card}))?;
            let result: Value = serde_json::from_slice(
                &cli(
                    cfg,
                    Path::new("."),
                    &["verify-wallet", "--wallet", &cfg.wallet],
                    &evidence,
                )
                .await?,
            )?;
            ensure!(
                result["endpoint"] == cfg.endpoint.as_str(),
                "Public card endpoint mismatch"
            );
            history
        } else {
            serde_json::from_slice(
                &cli(
                    cfg,
                    Path::new("."),
                    &[
                        "inspect-discovery-peer",
                        "--wallet",
                        &cfg.wallet,
                        "--endpoint",
                        cfg.endpoint.as_str(),
                    ],
                    &[],
                )
                .await?,
            )?
        };
        if let Some(dir) = &cfg.cache_dir {
            pin_history(dir, &cfg.wallet, &history)?;
        }
        Ok(history)
    }
    async fn send(
        &self,
        method: &str,
        params: Value,
        stream: bool,
    ) -> Result<(Response, String, String)> {
        self.verify_peer().await?;
        let id = nonce();
        let body =
            serde_json::to_vec(&json!({"jsonrpc":"2.0","id":id,"method":method,"params":params}))?;
        ensure!(body.len() <= 65536, "A2A request too large");
        let hash = digest(&body);
        let proof = {
            let _guard = self.signing.lock().await;
            proof(&self.cfg, &body).await?
        };
        let mut request = self
            .http
            .post(self.cfg.endpoint.clone())
            .header("Content-Type", "application/json")
            .header("A2A-Version", "1.0");
        request = match proof {
            Proof::HttpMessage(headers) => headers.apply(request),
            Proof::Bearer(jwt) => request.bearer_auth(jwt),
        };
        if stream {
            request = request.header("Accept", "text/event-stream");
        } else {
            request = request.timeout(Duration::from_secs(20));
        }
        let response =
            tokio::time::timeout(Duration::from_secs(20), request.body(body).send()).await??;
        Ok((response, id, hash))
    }
    pub async fn rpc(&self, method: &str, params: Value) -> Result<(Value, String)> {
        let (response, id, hash) = self.send(method, params, false).await?;
        let status = response.status();
        let frame: Value = serde_json::from_slice(&bounded(response, LIMIT).await?)?;
        if !status.is_success() || frame.get("error").is_some() {
            let code = frame["error"]["code"].as_i64().unwrap_or(-1);
            let reason = frame["error"]["message"]
                .as_str()
                .filter(|value| safe_reason(value));
            if let Some(reason) = reason {
                bail!(
                    "Wallet refused request (HTTP {}, JSON-RPC {}, reason {})",
                    status.as_u16(),
                    code,
                    reason
                );
            }
            bail!(
                "Wallet refused request (HTTP {}, JSON-RPC {})",
                status.as_u16(),
                code
            );
        }
        ensure!(
            frame["jsonrpc"] == "2.0" && frame["id"] == id,
            "Invalid wallet response"
        );
        Ok((
            frame
                .get("result")
                .context("Missing wallet result")?
                .clone(),
            hash,
        ))
    }
    pub async fn stream(&self, task: &str) -> Result<Response> {
        let (response, _, _) = self
            .send("SubscribeToTask", json!({"id":task}), true)
            .await?;
        ensure!(
            response.status().is_success()
                && response
                    .headers()
                    .get("content-type")
                    .and_then(|s| s.to_str().ok())
                    .is_some_and(|s| s.starts_with("text/event-stream")),
            "Wallet task stream unavailable"
        );
        Ok(response)
    }
    pub async fn catalog(&self) -> Result<Arc<Vec<Operation>>> {
        let mut slot = self.catalog.lock().await;
        if let Some(c) = slot.as_ref().filter(|c| c.expires > now()) {
            return Ok(c.entries.clone());
        }
        *slot = None;
        let history = self.history().await?;
        self.verified.get_or_init(|| async {}).await;
        let (card, hash) = self.rpc("GetExtendedAgentCard", json!({})).await?;
        ensure!(
            card["supportedInterfaces"][0]["url"] == self.cfg.endpoint.as_str(),
            "Discovery endpoint mismatch"
        );
        let evidence = serde_json::to_vec(&json!({"card":card,"history":history}))?;
        let verified = cli(
            &self.cfg,
            Path::new("."),
            &[
                "verify-discovery",
                "--wallet",
                &self.cfg.wallet,
                "--caller",
                &self.cfg.agent,
                "--request-sha256",
                &hash,
            ],
            &evidence,
        )
        .await?;
        let entries = Arc::new(operations(
            serde_json::from_slice(&verified)?,
            self.cfg.max_ops,
        )?);
        let expires = card["capabilities"]["extensions"]
            .as_array()
            .and_then(|list| list.iter().find(|x| x["uri"] == DISCOVERY))
            .and_then(|x| x["params"]["expires_at"].as_i64())
            .context("Missing catalog expiry")?;
        ensure!(expires > now(), "Catalog expired");
        *slot = Some(Catalog {
            entries: entries.clone(),
            expires,
        });
        Ok(entries)
    }
    pub async fn verify_peer(&self) -> Result<()> {
        self.verified
            .get_or_try_init(|| async { self.history().await.map(drop) })
            .await
            .map(|_| ())
    }
}
fn pin_history(dir: &PathBuf, did: &str, history: &str) -> Result<()> {
    use std::fs::{self, OpenOptions};
    fs::create_dir_all(dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        ensure!(
            dir.metadata()?.permissions().mode() & 0o022 == 0,
            "Cache directory must not be writable by other users"
        );
    }
    let key = digest(did.split(':').nth(2).context("Missing SCID")?.as_bytes());
    let lock = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(dir.join(format!("{key}.lock")))?;
    lock.lock()?;
    let dest = dir.join(format!("{key}.jsonl"));
    match fs::read_to_string(&dest) {
        Ok(old) => {
            let mut new_lines = history.lines();
            ensure!(
                old.lines().all(|l| Some(l) == new_lines.next()),
                "Wallet history rollback or fork"
            );
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e.into()),
    }
    let mut out = tempfile::NamedTempFile::new_in(dir)?;
    out.write_all(history.as_bytes())?;
    out.as_file().sync_all()?;
    out.persist(dest)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn invalid_catalog_never_exposes_an_operation() {
        let op = json!({"op":"repo.read","description":"Read","access_hint":"grant_present","input_schema":{"type":"object","additionalProperties":false}});
        assert!(operations(json!([op]), 32).is_ok());
        assert!(operations(json!([op, op]), 32).is_err());
        let mut unsafe_op = op.clone();
        unsafe_op["description"] = json!("x".repeat(257));
        assert!(operations(json!([unsafe_op]), 32).is_err());
        unsafe_op = op;
        unsafe_op["input_schema"]["properties"] =
            json!({"x":{"$ref":"https://other.example/schema"}});
        assert!(operations(json!([unsafe_op]), 32).is_err());
    }
    #[test]
    fn denial_reason_is_bounded_and_never_accepts_payload_text() {
        assert!(safe_reason("grant_revoked"));
        assert!(!safe_reason("secret value"));
        assert!(!safe_reason("private_provider_token"));
        assert!(!safe_reason("bad\nline"));
        assert!(!safe_reason(&"x".repeat(129)));
    }
    #[test]
    fn cache_rejects_forks_and_rollback() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().to_owned();
        let did = "did:webvh:root:wallet.example";
        pin_history(&dir, did, "genesis\n").unwrap();
        pin_history(&dir, did, "genesis\nsecond\n").unwrap();
        assert!(pin_history(&dir, did, "genesis\n").is_err());
        assert!(pin_history(&dir, did, "genesis\nother\n").is_err());
    }
}

//! Local stdio MCP client adapter for one owner-configured wallet, operation and grant.
use anyhow::{Context, Result, ensure};
use clap::Parser;
use serde_json::{Value, json};
use signet_core::{
    identity::{LocalIdentity, REQUEST_PROOF_TYP, nonce},
    providers::{CapabilityAdapter, EgressClient, bounded_json, declarative::DeclarativeAdapter},
    vault::{Vault, read_pass},
};
use std::{
    fs,
    io::{self, BufRead, Read, Write},
    path::PathBuf,
};
use url::Url;
#[derive(Parser)]
struct Config {
    #[arg(long)]
    dir: PathBuf,
    #[arg(long)]
    passphrase_file: PathBuf,
    #[arg(long)]
    wallet: String,
    #[arg(long)]
    endpoint: Url,
    #[arg(long)]
    grant: String,
    #[arg(long)]
    manifest: PathBuf,
}
struct Bridge {
    cfg: Config,
    key: LocalIdentity,
    adapter: DeclarativeAdapter,
    client: reqwest::Client,
}
impl Bridge {
    async fn rpc(&self, method: &str, params: Value) -> Result<Value> {
        let id = nonce();
        let bytes =
            serde_json::to_vec(&json!({"jsonrpc":"2.0","id":id,"method":method,"params":params}))?;
        let proof = self
            .key
            .sign_request(self.cfg.wallet.clone(), &bytes, REQUEST_PROOF_TYP)
            .await?;
        let response = self
            .client
            .post(self.cfg.endpoint.clone())
            .header("Content-Type", "application/json")
            .header("A2A-Version", "1.0")
            .header("Authorization", format!("SignetProof {proof}"))
            .body(bytes)
            .send()
            .await?;
        ensure!(response.status().is_success(), "wallet rejected call");
        let value = bounded_json(response).await?;
        ensure!(
            value["jsonrpc"] == "2.0" && value["id"] == id && value.get("error").is_none(),
            "wallet returned RPC error"
        );
        Ok(value["result"].clone())
    }
    async fn handle(&self, v: &Value) -> Result<Value> {
        ensure!(v["jsonrpc"] == "2.0", "invalid RPC");
        match v["method"].as_str() {
            Some("initialize") => Ok(
                json!({"protocolVersion":"2025-11-25","capabilities":{"tools":{}},"serverInfo":{"name":"signet-mcp-bridge","version":env!("CARGO_PKG_VERSION")}}),
            ),
            Some("ping") => Ok(json!({})),
            Some("tools/list") => Ok(
                json!({"tools":[{"name":self.adapter.operation(),"inputSchema":{"type":"object","additionalProperties":false,"required":["request_id","args"],"properties":{"request_id":{"type":"string"},"args":self.adapter.input_schema()}}},{"name":"signet.get_task","inputSchema":{"type":"object","additionalProperties":false,"required":["id"],"properties":{"id":{"type":"string"}}}}]}),
            ),
            Some("tools/call") => {
                let args = &v["params"]["arguments"];
                let name = v["params"]["name"].as_str().context("missing tool")?;
                let task = if name == "signet.get_task" {
                    self.rpc(
                        "GetTask",
                        json!({"id":args["id"].as_str().context("missing task id")?}),
                    )
                    .await?
                } else {
                    ensure!(name == self.adapter.operation(), "unknown operation");
                    let request_id = args["request_id"].as_str().context("missing request_id")?;
                    ensure!(
                        signet_core::identity::valid_request_id(request_id),
                        "invalid request_id"
                    );
                    self.adapter.validate_args(&args["args"])?;
                    let data = json!({"wallet_did":self.cfg.wallet,"request_id":request_id,"op":name,"action":"invoke","grant_id":self.cfg.grant,"args":args["args"]});
                    self.rpc("SendMessage",json!({"message":{"messageId":nonce(),"role":"ROLE_USER","parts":[{"mediaType":"application/json","data":data}]}})).await?["task"].clone()
                };
                ensure!(
                    task["metadata"]["grant_id"] == self.cfg.grant
                        && task["id"].is_string()
                        && task["status"]["state"].is_string(),
                    "invalid task"
                );
                let output = json!({"task_id":task["id"],"state":task["status"]["state"],"artifacts":task["artifacts"]});
                Ok(
                    json!({"structuredContent":output,"content":[{"type":"text","text":output.to_string()}]}),
                )
            }
            _ => anyhow::bail!("unknown method"),
        }
    }
}
#[tokio::main]
async fn main() -> Result<()> {
    let cfg = Config::parse();
    let e = EgressClient::hardened()?;
    let client = if cfg.endpoint.scheme() == "http"
        && matches!(cfg.endpoint.host(),Some(url::Host::Ipv4(ip)) if ip.is_loopback())
    {
        reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(std::time::Duration::from_secs(15))
            .build()?
    } else {
        signet_core::http_auth::https_url(cfg.endpoint.as_str())?;
        e.client().clone()
    };
    ensure!(
        cfg.endpoint.path() == "/a2a"
            && cfg.endpoint.query().is_none()
            && cfg.endpoint.fragment().is_none()
            && cfg.endpoint.username().is_empty()
            && cfg.endpoint.password().is_none(),
        "expected pinned A2A endpoint"
    );
    signet_core::transfer::active(&cfg.dir)?;
    let key = Vault::open(
        &cfg.dir.join("wallet.age"),
        &read_pass(Some(&cfg.passphrase_file))?,
    )?
    .identity
    .context("missing agent identity")?;
    let adapter = DeclarativeAdapter::parse(&fs::read(&cfg.manifest)?)?;
    let bridge = Bridge {
        cfg,
        client,
        key,
        adapter,
    };
    let mut input = io::stdin().lock();
    loop {
        let mut line = Vec::new();
        if (&mut input).take(65537).read_until(b'\n', &mut line)? == 0 {
            break;
        }
        ensure!(line.len() <= 65536, "frame too large");
        let value: Value = match serde_json::from_slice(&line) {
            Ok(v) => v,
            Err(_) => {
                println!(
                    "{}",
                    json!({"jsonrpc":"2.0","id":null,"error":{"code":-32700,"message":"Parse error"}})
                );
                continue;
            }
        };
        let Some(id) = value.get("id") else { continue };
        let reply = match bridge.handle(&value).await {
            Ok(r) => json!({"jsonrpc":"2.0","id":id,"result":r}),
            Err(_) if value["method"] == "tools/call" => {
                json!({"jsonrpc":"2.0","id":id,"result":{"isError":true,"content":[{"type":"text","text":"Wallet call failed"}]}})
            }
            Err(_) => {
                json!({"jsonrpc":"2.0","id":id,"error":{"code":-32601,"message":"Unknown method"}})
            }
        };
        println!("{reply}");
        io::stdout().flush()?;
    }
    Ok(())
}

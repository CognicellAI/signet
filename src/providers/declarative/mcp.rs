//! One negotiated Streamable HTTP session per authorized tool invocation.
use super::*;
use reqwest::{Request, Response, header::HeaderValue};

const ACCEPT: &str = "application/json, text/event-stream";
const SESSION: &str = "mcp-session-id";
const VERSION: &str = "mcp-protocol-version";

pub async fn rpc_result(response: Response, id: &str) -> Result<Value> {
    limited_result(response, id, RESPONSE_LIMIT).await
}

async fn limited_result(response: Response, id: &str, limit: usize) -> Result<Value> {
    let status = response.status();
    if !status.is_success() {
        return Err(ProviderStatus(status.as_u16()).into());
    }
    let media = response
        .headers()
        .get("content-type")
        .and_then(|h| h.to_str().ok())
        .unwrap_or("")
        .split(';')
        .next()
        .unwrap_or("")
        .trim();
    let message = if media.eq_ignore_ascii_case("application/json") {
        bounded_json_with_limit(response, limit).await?
    } else {
        ensure!(
            media.eq_ignore_ascii_case("text/event-stream"),
            "unsupported MCP response type"
        );
        stream_reply(response, id, limit).await?
    };
    ensure!(
        message["jsonrpc"] == "2.0"
            && message["id"] == id
            && message.get("method").is_none()
            && message.get("error").is_none()
            && message.get("result").is_some(),
        "invalid upstream RPC result"
    );
    Ok(message)
}

async fn stream_reply(mut response: Response, id: &str, limit: usize) -> Result<Value> {
    let mut total = 0;
    let mut line = Vec::new();
    let mut data = String::new();
    let mut after_cr = false;
    while let Some(chunk) = response.chunk().await? {
        total += chunk.len();
        ensure!(
            total <= limit.min(RESPONSE_LIMIT),
            "upstream response exceeds limit"
        );
        for &byte in &chunk {
            if after_cr && byte == b'\n' {
                after_cr = false;
                continue;
            }
            after_cr = byte == b'\r';
            if !matches!(byte, b'\n' | b'\r') {
                line.push(byte);
                continue;
            }
            if line.is_empty() {
                if !data.trim().is_empty() {
                    let msg: Value = serde_json::from_str(&data).context("invalid MCP event")?;
                    if msg["id"] == id && msg.get("method").is_none() {
                        return Ok(msg);
                    }
                }
                data.clear();
            } else if let Some(field) = line.strip_prefix(b"data:") {
                data.push_str(std::str::from_utf8(
                    field.strip_prefix(b" ").unwrap_or(field),
                )?);
                data.push('\n');
            }
            line.clear();
        }
    }
    bail!("incomplete MCP response")
}

impl DeclarativeAdapter {
    pub(super) async fn call_with_session(
        &self,
        c: &dyn CustodyBackend,
        e: &EgressClient,
        h: &str,
        mut call: Request,
        call_id: &str,
        limit: usize,
    ) -> Result<(u16, Value)> {
        let endpoint = call.url().clone();
        let version = self
            .m
            .protocol_version
            .as_deref()
            .context("missing MCP version")?;
        let session = open_session(e, &endpoint, version, |builder| {
            self.authenticated_request(builder, c, e, h)
        })
        .await
        .context(BeforeDispatch("pre_dispatch_failure"))?;
        if let Some(value) = &session {
            call.headers_mut().insert(SESSION, value.clone());
        }
        let result = async {
            let reply = e.send(call).await?;
            Ok((
                reply.status().as_u16(),
                limited_result(reply, call_id, limit).await?,
            ))
        }
        .await;
        if let Some(value) = session {
            let close = e
                .client()
                .delete(endpoint)
                .header(VERSION, version)
                .header(SESSION, value);
            if let Ok(request) = self.authenticated_request(close, c, e, h).await {
                // Cleanup cannot change the outcome of an already dispatched tool.
                let _ = e.send(request).await;
            }
        }
        result
    }
}
pub async fn open_session<F: std::future::Future<Output = Result<Request>> + Send>(
    e: &EgressClient,
    endpoint: &Url,
    version: &str,
    authenticate: impl Fn(reqwest::RequestBuilder) -> F + Send + Sync,
) -> Result<Option<HeaderValue>> {
    let post = || e.client().post(endpoint.clone()).header("Accept", ACCEPT);
    let id = identity::nonce();
    let init = post().json(&json!({"jsonrpc":"2.0","id":id,"method":"initialize",
            "params":{"protocolVersion":version,"capabilities":{},"clientInfo":{
                "name":"signet","version":env!("CARGO_PKG_VERSION")}}}));
    let response = e.send_preflight(authenticate(init).await?).await?;
    let mut session = response.headers().get(SESSION).cloned();
    let reply = rpc_result(response, &id).await?;
    ensure!(
        reply["result"]["protocolVersion"] == version
            && reply["result"]["capabilities"]["tools"].is_object(),
        "MCP tool negotiation failed"
    );
    let mut note = post()
        .header(VERSION, version)
        .json(&json!({"jsonrpc":"2.0","method":"notifications/initialized"}));
    if let Some(value) = &mut session {
        ensure!(
            !value.as_bytes().is_empty() && value.as_bytes().iter().all(u8::is_ascii_graphic),
            "invalid MCP session header"
        );
        value.set_sensitive(true);
        note = note.header(SESSION, value.clone());
    }
    let ack = e.send_preflight(authenticate(note).await?).await?;
    ensure!(
        ack.status() == reqwest::StatusCode::ACCEPTED,
        "MCP initialization failed"
    );
    Ok(session)
}

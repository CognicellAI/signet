use axum::{Router, http::request::Parts};
use rmcp::{
    ErrorData, RoleServer, ServerHandler,
    model::*,
    service::RequestContext,
    transport::streamable_http_server::{
        StreamableHttpServerConfig, StreamableHttpService, session::local::LocalSessionManager,
    },
};
use serde_json::{Value, json};
use signet_core::{
    providers::{COMMENT, GET},
    runtime::Runtime,
};
use std::sync::Arc;

#[derive(Clone)]
struct Server(Arc<Runtime>);

impl ServerHandler for Server {
    fn get_info(&self) -> ServerInfo {
        ServerInfo::new(ServerCapabilities::builder().enable_tools().build())
    }
    async fn list_tools(
        &self,
        _: Option<PaginatedRequestParams>,
        _: RequestContext<RoleServer>,
    ) -> Result<ListToolsResult, ErrorData> {
        let comment = json!({"type":"object","additionalProperties":false,"properties":{"owner":{"type":"string"},"repo":{"type":"string"},"issue":{"type":"integer","minimum":1},"body":{"type":"string"}},"required":["owner","repo","issue","body"]});
        let get = json!({"type":"object","additionalProperties":false,"properties":{"bucket":{"type":"string"},"key":{"type":"string"}},"required":["bucket","key"]});
        Ok(ListToolsResult::with_all_items(vec![
            Tool::new(
                COMMENT,
                "Post an owner-authorized issue comment",
                comment.as_object().unwrap().clone(),
            ),
            Tool::new(
                GET,
                "Issue a short-lived URL for an approved object",
                get.as_object().unwrap().clone(),
            ),
        ]))
    }
    async fn call_tool(
        &self,
        req: CallToolRequestParams,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, ErrorData> {
        let token = ctx.extensions.get::<Parts>().and_then(|p| {
            let mut headers = p.headers.get_all("signet-intent").iter();
            let value = headers.next()?.to_str().ok()?;
            if headers.next().is_some() {
                return None;
            }
            Some(value)
        });
        let rejected = || {
            CallToolResult::error(vec![Content::text(
                "Wallet declined the request or could not confirm its outcome.",
            )])
        };
        let Some(token) = token else {
            return Ok(rejected());
        };
        let args = Value::Object(req.arguments.unwrap_or_default());
        Ok(match self.0.invoke(token, &req.name, args).await {
            Ok(value) => CallToolResult::success(vec![Content::text(value.to_string())]),
            Err(_) => rejected(),
        })
    }
}
pub fn router(runtime: Arc<Runtime>, hosts: Vec<String>) -> Router {
    let config = StreamableHttpServerConfig::default().with_allowed_hosts(hosts);
    let service = StreamableHttpService::new(
        move || Ok(Server(runtime.clone())),
        Arc::new(LocalSessionManager::default()),
        config,
    );
    Router::new().nest_service("/mcp", service)
}

use crate::{sign::now, wallet::Wallet};
use anyhow::{Context, Result, bail, ensure};
use chrono::Utc;
use serde_json::{Value, json};
use std::{
    collections::HashMap,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
use tokio::sync::{Mutex, mpsc, watch};

pub type Output = mpsc::Sender<Value>;
type TaskStore = Mutex<HashMap<String, watch::Sender<Value>>>;
pub struct Server {
    pub wallet: Wallet,
    watching: AtomicBool,
    modern: AtomicBool,
    tasks: TaskStore,
    monitors: Mutex<Vec<tokio::task::AbortHandle>>,
    out: Output,
}
fn status(task: &Value) -> &'static str {
    match task["status"]["state"].as_str() {
        Some("TASK_STATE_AUTH_REQUIRED" | "TASK_STATE_INPUT_REQUIRED") => "input_required",
        Some("TASK_STATE_COMPLETED") => "completed",
        Some("TASK_STATE_CANCELED") => "cancelled",
        Some("TASK_STATE_FAILED" | "TASK_STATE_REJECTED") => "failed",
        _ => "working",
    }
}
fn terminal(task: &Value) -> bool {
    matches!(
        task["status"].as_str(),
        Some("completed" | "failed" | "cancelled")
    )
}
fn timestamp() -> String {
    Utc::now().to_rfc3339()
}
fn outcome(task: &Value) -> Value {
    json!({
        "task_id":task["id"],"context_id":task["contextId"],"state":task["status"]["state"],
        "grant_id":task["metadata"]["grant_id"],"message":task["status"]["message"]["parts"][0]["text"],
        "artifact":task["artifacts"][0]["parts"][0]["data"]
    })
}
fn result(task: &Value) -> Value {
    let data = outcome(task);
    json!({"content":[{"type":"text","text":data.to_string()}],"structuredContent":data})
}
fn public_task(record: &Value) -> Value {
    let mut value = record.clone();
    if let Some(obj) = value.as_object_mut() {
        obj.remove("wallet");
        obj.remove("deadline");
    }
    value
}
fn jit_schema() -> Value {
    json!({"type":"object","additionalProperties":false,"required":["reason","requested_limit","requested_budget_max","requested_ttl_secs"],"properties":{
        "reason":{"type":"string","minLength":1},"requested_limit":{"type":["integer","null"],"minimum":1,"maximum":100000},
        "requested_budget_max":{"type":["integer","null"],"minimum":1},"requested_ttl_secs":{"type":["integer","null"],"minimum":1}
    }})
}
pub fn diagnostic(e: &anyhow::Error) -> &'static str {
    if e.to_string().contains("HTTP 401") {
        "Discovery unavailable. Wallet rejected agent authentication. Check the signer, time and agent DID history mirror."
    } else if e.to_string().contains("HTTP 403") {
        "Discovery unavailable. Check agent pairing and wallet access."
    } else {
        "Discovery unavailable. Check wallet listener, endpoint, signer and verified DID history."
    }
}

fn fingerprint(catalog: Option<&[crate::wallet::Operation]>) -> Value {
    json!(
        catalog
            .unwrap_or_default()
            .iter()
            .map(|op| (&op.name, &op.description, &op.schema))
            .collect::<Vec<_>>()
    )
}

impl Server {
    async fn watch_catalog(self: &Arc<Self>, mut last: Value) {
        if self.watching.swap(true, Ordering::Relaxed) {
            return;
        }
        let weak = Arc::downgrade(self);
        let monitor = tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(15)).await;
                let Some(server) = weak.upgrade() else { return };
                let catalog = server.wallet.catalog().await.ok();
                let current = fingerprint(catalog.as_ref().map(|ops| ops.as_slice()));
                if current != last {
                    last = current;
                    if server
                        .out
                        .send(json!({"jsonrpc":"2.0","method":"notifications/tools/list_changed"}))
                        .await
                        .is_err()
                    {
                        return;
                    }
                }
            }
        });
        self.monitors.lock().await.push(monitor.abort_handle());
    }
    pub fn new(wallet: Wallet, out: Output) -> Self {
        Self {
            wallet,
            out,
            watching: AtomicBool::new(false),
            modern: AtomicBool::new(false),
            tasks: Mutex::new(HashMap::new()),
            monitors: Mutex::new(Vec::new()),
        }
    }
    pub async fn shutdown(&self) {
        for handle in self.monitors.lock().await.drain(..) {
            handle.abort();
        }
    }
    pub async fn handle(self: &Arc<Self>, method: &str, p: Value) -> Result<Value> {
        match method {
            "initialize" => {
                let requested = p["protocolVersion"].as_str().unwrap_or("");
                let modern = requested == "2025-11-25";
                self.modern.store(modern, Ordering::Relaxed);
                let mut caps = json!({"tools":{"listChanged":true},"logging":{}});
                if modern {
                    caps["tasks"] = json!({"cancel":{},"requests":{"tools":{"call":{}}}});
                }
                Ok(
                    json!({"protocolVersion":match requested {"2025-11-25"|"2025-06-18"|"2025-03-26"=>requested,_=>"2025-03-26"},"capabilities":caps,"serverInfo":{"name":"signet-mcp-bridge","version":env!("CARGO_PKG_VERSION")}}),
                )
            }
            "ping" | "logging/setLevel" => Ok(json!({})),
            "tools/list" => {
                let mut tools = Vec::new();
                let discovery = self.wallet.catalog().await;
                if let Err(catalog_error) = &discovery {
                    let _=self.out.send(json!({"jsonrpc":"2.0","method":"notifications/message","params":{"level":"warning","logger":"signet","data":diagnostic(catalog_error)}})).await;
                }
                let catalog = discovery.ok();
                self.watch_catalog(fingerprint(catalog.as_ref().map(|ops| ops.as_slice())))
                    .await;
                if let Some(catalog) = catalog {
                    for op in catalog.iter() {
                        let mut args_schema = op.schema.clone();
                        if let Some(obj) = args_schema.as_object_mut() {
                            obj.insert("description".into(), json!(op.description));
                        }
                        let mut jit = jit_schema();
                        if let Some(obj) = jit.as_object_mut() {
                            obj.insert("description".into(), json!("Optional just-in-time grant request: reason plus requested call limit, budget cap, and lifetime. The owner's grant still bounds the final authority."));
                        }
                        let mut desc = json!({"name":format!("{}.{}",self.wallet.cfg.namespace,op.name),"description":op.description,"inputSchema":{"type":"object","additionalProperties":false,"required":["request_id","args"],"properties":{
                            "request_id":{"type":"string","minLength":1,"description":"Stable ID for this logical action. Reuse the exact same request_id with the exact same args to retry after a timeout or approval pause; use a fresh request_id for a new action."},
                            "args":args_schema,
                            "grant_id":{"type":"string","minLength":1,"description":"Optional explicit grant ID from the wallet owner. Omit to request a just-in-time grant via jit_grant."},
                            "jit_grant":jit
                        }}});
                        if self.modern.load(Ordering::Relaxed) {
                            desc["execution"] = json!({"taskSupport":"optional"});
                        }
                        tools.push(desc);
                    }
                }
                tools.push(json!({"name":"signet.get_task","description":"Read the current wallet task state.","inputSchema":{"type":"object","additionalProperties":false,"required":["id"],"properties":{"id":{"type":"string"}}}}));
                Ok(json!({"tools":tools}))
            }
            "tools/call" => {
                let name = p["name"].as_str().context("Missing tool name")?;
                let args = p["arguments"]
                    .as_object()
                    .context("Missing tool arguments")?;
                if name == "signet.get_task" {
                    ensure!(
                        args.len() == 1 && p.get("task").is_none(),
                        "Invalid task lookup"
                    );
                    return Ok(result(
                        &self
                            .get(
                                args.get("id")
                                    .and_then(Value::as_str)
                                    .context("Missing task ID")?,
                            )
                            .await?,
                    ));
                }
                let op = name
                    .strip_prefix(&format!("{}.", self.wallet.cfg.namespace))
                    .context("Unknown tool")?;
                let catalog = self.wallet.catalog().await?;
                let entry = catalog
                    .iter()
                    .find(|item| item.name == op)
                    .context("Operation unavailable")?;
                let rid = args
                    .get("request_id")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                    .context("Missing stable request ID")?;
                let values = args.get("args").context("Missing operation arguments")?;
                ensure!(
                    args.keys().all(|k| matches!(
                        k.as_str(),
                        "args" | "request_id" | "jit_grant" | "grant_id"
                    )) && entry.validator.is_valid(values),
                    "Invalid operation arguments"
                );
                let mut data = json!({"wallet_did":self.wallet.cfg.wallet,"request_id":rid,"action":"invoke","op":op,"args":values});
                if let Some(grant) = args.get("grant_id") {
                    let id = grant
                        .as_str()
                        .filter(|s| !s.is_empty())
                        .context("Invalid grant ID")?;
                    data["grant_id"] = json!(id);
                }
                if let Some(jit) = args.get("jit_grant") {
                    ensure!(
                        jsonschema::is_valid(&jit_schema(), jit),
                        "Invalid requested grant"
                    );
                    data["jit_grant"] = jit.clone();
                }
                let augmented = p.get("task").is_some();
                let ttl = if augmented {
                    ensure!(
                        self.modern.load(Ordering::Relaxed) && p["task"].is_object(),
                        "Task augmentation requires MCP 2025-11-25"
                    );
                    let mut tasks = self.tasks.lock().await;
                    tasks.retain(|_, tx| {
                        tx.borrow()["deadline"]
                            .as_i64()
                            .is_some_and(|deadline| deadline > now())
                    });
                    ensure!(tasks.len() < 256, "Task capacity reached");
                    match p["task"].get("ttl") {
                        Some(v) => v
                            .as_i64()
                            .filter(|t| *t > 0)
                            .context("Invalid task TTL")?
                            .min(600_000),
                        None => 600_000,
                    }
                } else {
                    0
                };
                let (reply, _)=self.wallet.rpc("SendMessage",json!({"message":{"role":"ROLE_USER","messageId":rid,"parts":[{"data":data}]}})).await?;
                let task = &reply["task"];
                ensure!(task["id"].is_string(), "Missing wallet task");
                if !augmented {
                    return Ok(result(task));
                }
                self.register(task, ttl, p["_meta"]["progressToken"].clone())
                    .await
            }
            "tasks/get" | "tasks/result" | "tasks/cancel" => {
                ensure!(
                    self.modern.load(Ordering::Relaxed),
                    "Unsupported MCP task request"
                );
                let id = p["taskId"].as_str().context("Missing task ID")?;
                let mut rx = self
                    .tasks
                    .lock()
                    .await
                    .get(id)
                    .context("Unknown task")?
                    .subscribe();
                if method == "tasks/cancel" {
                    let (task, _) = self.wallet.rpc("CancelTask", json!({"id":id})).await?;
                    self.update(id, &task).await;
                }
                if method == "tasks/result" {
                    loop {
                        let record = rx.borrow().clone();
                        if terminal(&record) {
                            let mut answer = result(&record["wallet"]);
                            answer["isError"] = json!(record["status"] != "completed");
                            answer["_meta"] =
                                json!({"io.modelcontextprotocol/related-task":{"taskId":id}});
                            return Ok(answer);
                        }
                        rx.changed().await.context("Task expired")?;
                    }
                }
                Ok(public_task(&rx.borrow()))
            }
            _ => bail!("Unknown method"),
        }
    }
    async fn get(&self, id: &str) -> Result<Value> {
        Ok(self.wallet.rpc("GetTask", json!({"id":id})).await?.0)
    }
    async fn register(self: &Arc<Self>, task: &Value, ttl: i64, progress: Value) -> Result<Value> {
        let id = task["id"].as_str().context("Missing task ID")?.to_owned();
        let mut table = self.tasks.lock().await;
        table.retain(|_, s| s.borrow()["deadline"].as_i64().unwrap_or(0) > now());
        if let Some(tx) = table.get(&id) {
            return Ok(json!({"task":public_task(&tx.borrow())}));
        }
        let at = timestamp();
        let record = json!({"taskId":id,"status":status(task),"createdAt":at,"lastUpdatedAt":at,"ttl":ttl,"pollInterval":1000,"deadline":now()+(ttl+999)/1000,"wallet":task});
        let (tx, _) = watch::channel(record.clone());
        table.insert(id.clone(), tx);
        drop(table);
        let server = self.clone();
        let monitor = tokio::spawn(async move {
            let _ = tokio::time::timeout(
                Duration::from_millis(ttl as u64),
                server.monitor(&id, progress),
            )
            .await;
            // Keep completed results available for the balance of the negotiated TTL.
            let wait = server
                .tasks
                .lock()
                .await
                .get(&id)
                .and_then(|s| s.borrow()["deadline"].as_i64())
                .unwrap_or(0)
                - now();
            if wait > 0 {
                tokio::time::sleep(Duration::from_secs(wait as u64)).await;
            }
            server.tasks.lock().await.remove(&id);
        });
        let mut monitors = self.monitors.lock().await;
        monitors.retain(|h| !h.is_finished());
        monitors.push(monitor.abort_handle());
        Ok(json!({"task":public_task(&record)}))
    }
    async fn update(&self, id: &str, task: &Value) -> Option<Value> {
        if task["id"] != id {
            return None;
        }
        let table = self.tasks.lock().await;
        let tx = table.get(id)?;
        let state = status(task);
        let changed = tx.send_if_modified(|r| {
            if r["status"] == state {
                return false;
            }
            r["status"] = json!(state);
            r["wallet"] = task.clone();
            r["lastUpdatedAt"] = json!(timestamp());
            true
        });
        if changed {
            Some(public_task(&tx.borrow()))
        } else {
            None
        }
    }
    async fn monitor(&self, id: &str, progress: Value) {
        let mut stream = self.wallet.stream(id).await.ok();
        let mut count = 0;
        let mut poll = Duration::from_secs(3);
        loop {
            if let Ok(task) = self.get(id).await {
                if let Some(view) = self.update(id, &task).await {
                    let _=self.out.send(json!({"jsonrpc":"2.0","method":"notifications/tasks/status","params":view})).await;
                    if progress.is_string() || progress.is_number() {
                        count += 1;
                        let _=self.out.send(json!({"jsonrpc":"2.0","method":"notifications/progress","params":{"progressToken":progress,"progress":count,"message":view["status"]}})).await;
                    }
                }
                if matches!(status(&task), "completed" | "failed" | "cancelled") {
                    return;
                }
            }
            // A stream frame is only a wake-up: GetTask supplies the result
            // data. While SSE stays healthy, keep the poll cadence slow so a
            // paused task does not spin the signer on every cycle.
            poll = poll.saturating_mul(2).min(Duration::from_secs(30));
            if let Some(s) = stream.as_mut() {
                match tokio::time::timeout(poll, s.chunk()).await {
                    Ok(Ok(Some(_))) => {
                        poll = Duration::from_secs(3);
                        tokio::time::sleep(Duration::from_millis(100)).await;
                    }
                    Ok(_) => stream = None,
                    Err(_) => {}
                }
            } else {
                tokio::time::sleep(poll).await;
            }
        }
    }
}

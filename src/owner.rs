use anyhow::ensure;
use askama::Template;
use axum::{
    Form, Router,
    extract::{Path, State},
    http::{HeaderMap, StatusCode, header},
    response::{Html, IntoResponse, Redirect, Response},
    routing::{get, post},
};
use serde::Deserialize;
use signet_core::{
    identity,
    policy::Grant,
    providers::{COMMENT, GET},
    runtime::Runtime,
    vault::Credential,
};
use sqlx::Row;
use std::sync::Arc;
use subtle::ConstantTimeEq;

#[derive(Template)]
#[template(path = "owner.html")]
struct Page<'a> {
    did: &'a str,
    csrf: &'a str,
    handles: Vec<String>,
    agents: Vec<String>,
    grants: Vec<String>,
    attempts: Vec<(String, String, String)>,
}
#[derive(Deserialize, Default)]
#[serde(default)]
struct Input {
    csrf: String,
    value: String,
    id: String,
    provider: String,
    token: String,
    region: String,
    endpoint: String,
    access_key: String,
    secret_key: String,
    agent: String,
    credential: String,
    op: String,
    owner: String,
    repo: String,
    issue: Option<u64>,
    bucket: String,
    key: String,
    minutes: Option<i64>,
    allowance: Option<i64>,
    approval: String,
}
impl Input {
    fn grant(&self) -> anyhow::Result<Grant> {
        if !self.value.is_empty() {
            return Ok(serde_json::from_str(&self.value)?);
        }
        let target = match self.op.as_str() {
            GET => serde_json::json!({"bucket":self.bucket,"key":self.key}),
            COMMENT => serde_json::json!({"owner":self.owner,"repo":self.repo,"issue":self.issue}),
            _ => anyhow::bail!("unsupported operation"),
        };
        let minutes = self.minutes.unwrap_or(0);
        ensure!(
            (1..=525600).contains(&minutes),
            "choose a duration between one minute and a year"
        );
        ensure!(
            matches!(self.approval.as_str(), "step_up" | "auto"),
            "choose approval mode"
        );
        Ok(Grant {
            agent: self.agent.clone(),
            credential: self.credential.clone(),
            op: self.op.clone(),
            target,
            expires: identity::now() + minutes * 60,
            limit: self.allowance.unwrap_or(0),
            step_up: self.approval == "step_up",
        })
    }
}
fn matches(a: &str, b: &str) -> bool {
    bool::from(a.as_bytes().ct_eq(b.as_bytes()))
}
fn signed_in(h: &HeaderMap, w: &Runtime) -> bool {
    h.get(header::COOKIE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .split(';')
        .filter_map(|item| item.trim().strip_prefix("signet_owner="))
        .any(|v| matches(v, &w.session))
}
async fn home(State(w): State<Arc<Runtime>>, h: HeaderMap) -> Response {
    if !signed_in(&h, &w) {
        return Html("<!doctype html><title>Unlock Signet</title><form method='post' action='/login'><label>Local owner token <input type='password' name='value' required></label><button>Sign in</button></form>").into_response();
    }
    match page(&w).await {
        Ok(p) => Html(p).into_response(),
        Err(_) => StatusCode::SERVICE_UNAVAILABLE.into_response(),
    }
}
async fn page(w: &Runtime) -> anyhow::Result<String> {
    let handles = w.custody.accounts().await.into_keys().collect();
    let agents = sqlx::query_scalar("SELECT did FROM agents ORDER BY did")
        .fetch_all(&w.store.pool)
        .await?;
    let grants=sqlx::query("SELECT id,agent,op,target,revoked,expires,allowance FROM grants ORDER BY rowid DESC LIMIT 100").fetch_all(&w.store.pool).await?.into_iter().map(|r|format!("{} · {} · {} {} · {} · remaining {} · expires {}", r.get::<String,_>(0),r.get::<String,_>(1),r.get::<String,_>(2),r.get::<String,_>(3),if r.get::<bool,_>(4){"revoked"}else{"active"},r.get::<i64,_>(6),r.get::<i64,_>(5))).collect();
    sqlx::query("UPDATE attempts SET state='expired',pending_args=NULL WHERE state IN ('pending','ready') AND expires<=?").bind(identity::now()).execute(&w.store.pool).await?;
    let attempts=sqlx::query("SELECT a.id,a.state,a.agent,g.op,a.pending_args,a.grant_id FROM attempts a JOIN grants g ON a.grant_id=g.id ORDER BY a.rowid DESC LIMIT 100").fetch_all(&w.store.pool).await?.into_iter().map(|r|(r.get(0),r.get(1),format!("{} · {} · grant {}\n{}",r.get::<String,_>(2),r.get::<String,_>(3),r.get::<String,_>(5),r.get::<Option<String>,_>(4).unwrap_or_default()))).collect();
    Ok(Page {
        did: &w.store.wallet,
        csrf: &w.csrf,
        handles,
        agents,
        grants,
        attempts,
    }
    .render()?)
}
async fn login(State(w): State<Arc<Runtime>>, Form(f): Form<Input>) -> Response {
    if !matches(&f.value, &w.owner_token) {
        return StatusCode::FORBIDDEN.into_response();
    }
    (
        [(
            header::SET_COOKIE,
            format!(
                "signet_owner={}; HttpOnly; SameSite=Strict; Path=/",
                w.session
            ),
        )],
        Redirect::to("/"),
    )
        .into_response()
}
async fn change(
    State(w): State<Arc<Runtime>>,
    Path(action): Path<String>,
    h: HeaderMap,
    Form(f): Form<Input>,
) -> Response {
    if !signed_in(&h, &w) || !matches(&w.csrf, &f.csrf) {
        return StatusCode::FORBIDDEN.into_response();
    }
    match run(&w, &action, f).await {
        Ok(Some(v)) => v.into_response(),
        Ok(None) => Redirect::to("/").into_response(),
        Err(_) => (StatusCode::BAD_REQUEST, "Wallet declined this change.").into_response(),
    }
}
async fn run(w: &Runtime, action: &str, f: Input) -> anyhow::Result<Option<String>> {
    match action {
        "credential" => {
            let credential = if !f.value.is_empty() {
                serde_json::from_str(&f.value)?
            } else {
                match f.provider.as_str() {
                    "github" => Credential::Github { token: f.token },
                    "s3" => Credential::S3 {
                        region: f.region,
                        endpoint: f.endpoint,
                        access_key: f.access_key,
                        secret_key: f.secret_key,
                    },
                    _ => anyhow::bail!("unsupported credential"),
                }
            };
            w.custody.connect(f.id, credential).await?
        }
        "challenge" => return Ok(Some(w.store.challenge(f.value.trim()).await?)),
        "enroll" => {
            let (_, claims) = identity::inspect::<identity::Enrollment>(&f.value)?;
            let outstanding: bool = sqlx::query_scalar(
                "SELECT EXISTS(SELECT 1 FROM challenges WHERE nonce=? AND did=? AND expires>?)",
            )
            .bind(&claims.nonce)
            .bind(&claims.iss)
            .bind(identity::now())
            .fetch_one(&w.store.pool)
            .await?;
            ensure!(outstanding, "unknown enrollment");
            let history = w.history(&claims.iss).await?;
            w.store.enroll(&f.value, &history).await?;
        }
        "grant" => {
            let g = f.grant()?;
            ensure!(
                w.custody.accounts().await.get(&g.credential) == Some(&g.op),
                "credential mismatch"
            );
            return Ok(Some(w.store.grant(&g).await?));
        }
        "revoke" => {
            let _lock = w.dispatch.lock().await;
            w.store.revoke(&f.id).await?;
        }
        "approve" => w.store.approve(&f.id).await?,
        _ => anyhow::bail!("unknown action"),
    }
    Ok(None)
}
pub fn router(w: Arc<Runtime>) -> Router {
    Router::new().route("/",get(home)).route("/login",post(login)).route("/{action}",post(change)).layer(axum::middleware::map_response(|mut r:Response|async move{
        r.headers_mut().insert(header::CACHE_CONTROL,"no-store".parse().unwrap());
        r.headers_mut().insert(header::CONTENT_SECURITY_POLICY,"default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'".parse().unwrap());
        r.headers_mut().insert("referrer-policy","no-referrer".parse().unwrap());r
    })).with_state(w)
}

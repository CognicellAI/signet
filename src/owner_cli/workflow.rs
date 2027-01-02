use super::*;
mod comparison;

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Intent {
    format: String,
    wallet_did: String,
    agent_did: String,
    operation: String,
    calls: i64,
    seconds: i64,
    recurring: bool,
}

impl Intent {
    fn read(path: &std::path::Path, did: &Value) -> Result<Self> {
        ensure!(path.metadata()?.len() <= 16384, "intent too large");
        let value: Self = serde_json::from_slice(&std::fs::read(path)?)?;
        ensure!(
            value.format == "signet.grant.intent.v1" && value.wallet_did == *did,
            "wrong format or wallet"
        );
        ensure!(
            (1..=100_000).contains(&value.calls)
                && (1..=31_536_000).contains(&value.seconds)
                && value.recurring == (value.calls > 1),
            "invalid ceilings or recurrence"
        );
        Ok(value)
    }
}

use anyhow::ensure;
use std::{
    io::{IsTerminal, Write},
    sync::OnceLock,
};
#[derive(Default)]
pub(super) struct Options {
    pub table: bool,
    pub quiet: bool,
    pub expected: Option<String>,
    profile: Option<String>,
    pub owner_sign_key: Option<PathBuf>,
}
static OPTIONS: OnceLock<Options> = OnceLock::new();
pub fn options(
    format: Option<&str>,
    quiet: bool,
    expected: Option<String>,
    profile: Option<String>,
    owner_sign_key: Option<PathBuf>,
) {
    let _ = OPTIONS.set(Options {
        table: format.map_or(std::io::stdout().is_terminal(), |v| v == "table"),
        quiet,
        expected,
        profile,
        owner_sign_key,
    });
}
pub(super) fn opts() -> &'static Options {
    OPTIONS.get_or_init(Default::default)
}
pub(super) fn render(v: &Value) {
    if let Some(map) = v.as_object() {
        for (name, val) in map {
            if let Some(rows) = val.as_array() {
                println!("{}", name.to_uppercase());
                if rows.is_empty() {
                    println!("  (none)");
                }
                for row in rows {
                    super::operator::row(name, row);
                }
            } else {
                println!("{name:24} {val}")
            }
        }
    } else {
        println!("{v}")
    }
}
pub(super) fn select(v: &Value, collection: &str, key: &str, id: &str) -> Result<()> {
    let found: Vec<_> = v[collection]
        .as_array()
        .context("invalid response")?
        .iter()
        .filter(|r| r[key] == id || r[key].as_u64().is_some_and(|n| n.to_string() == id))
        .collect();
    ensure!(!found.is_empty(), "unknown identifier");
    if found.len() == 1 {
        print_json(found[0]);
    } else {
        print_json(&json!(found));
    }
    Ok(())
}
pub(super) fn read_document(path: &Path) -> Result<Value> {
    let mut bytes = Vec::new();
    if path == Path::new("-") {
        std::io::stdin().read_to_end(&mut bytes)?;
    } else {
        bytes = std::fs::read(path)?;
    }
    crate::policy::read_owner_document(&bytes)
}
fn ask(label: &str) -> Result<String> {
    ensure!(
        !opts().quiet && std::io::stdin().is_terminal(),
        "interactive review required"
    );
    eprint!("{label} > ");
    std::io::stderr().flush()?;
    let mut line = String::new();
    ensure!(std::io::stdin().read_line(&mut line)? > 0, "cancelled");
    Ok(line.trim().into())
}
pub(super) fn confirm(label: &str) -> Result<()> {
    ensure!(
        ask(&format!("{label}? [y/N]"))?.eq_ignore_ascii_case("y"),
        "declined"
    );
    Ok(())
}
#[derive(Clone, Subcommand)]
pub enum ActivityAction {
    List {
        /// Show only recent events matching this exact caller request ID.
        #[arg(long)]
        request_id: Option<String>,
    },
    Describe {
        id: String,
    },
}
#[derive(Clone, Subcommand)]
pub enum PolicyAction {
    /// Preview and save one explicitly shared policy revision.
    Share {
        id: String,
        revision: String,
        file: PathBuf,
    },
    /// Compare a draft locally. Nothing is applied unless --adopt is confirmed.
    Compare {
        draft: PathBuf,
        /// Local JSON array of examples. Omit to enter examples interactively.
        #[arg(long)]
        cases: Option<PathBuf>,
        /// Move only this exact grant_id@revision pin. Repeat to select more.
        #[arg(long)]
        move_pin: Vec<String>,
        /// Preview and save a limited comparison summary.
        #[arg(long)]
        report: Option<PathBuf>,
        /// Request protected owner confirmation after simulation.
        #[arg(long)]
        adopt: bool,
    },
    Delete {
        id: String,
    },
    Export {
        id: String,
        revision: String,
        file: PathBuf,
    },
    Prepare {
        file: PathBuf,
    },
    Confirm {
        file: PathBuf,
        #[arg(long)]
        review_digest: String,
        #[arg(long)]
        proof: Option<PathBuf>,
        #[arg(long)]
        confirm_delete: Option<String>,
        #[arg(long)]
        acknowledge: Vec<String>,
    },
    Schema,
    List,
    Describe {
        id: String,
    },
    Simulate {
        file: PathBuf,
    },
    Validate {
        #[arg(long)]
        file: PathBuf,
        #[arg(long)]
        id: String,
        #[arg(long)]
        revision: String,
    },
    Create {
        #[arg(long)]
        file: PathBuf,
        #[arg(long)]
        id: String,
        #[arg(long)]
        revision: String,
        #[arg(long)]
        wallet_wide: bool,
    },
}
impl OwnerClient {
    pub(super) async fn post(&self, path: &str, doc: &Value) -> Result<Value> {
        self.send_json(reqwest::Method::POST, path, doc).await
    }
    pub(super) async fn simulate(&self, file: &Path) -> Result<()> {
        let doc = read_document(file)?;
        print_json(&self.post("/policies/simulate", &doc).await?);
        Ok(())
    }
    pub(super) async fn policies(&self, act: PolicyAction) -> Result<()> {
        let wide = matches!(
            &act,
            PolicyAction::Create {
                wallet_wide: true,
                ..
            }
        );
        let validate = matches!(&act, PolicyAction::Validate { .. });
        match act {
            PolicyAction::Share { id, revision, file } => {
                self.share_policy(&id, &revision, &file).await?
            }
            PolicyAction::Compare {
                draft,
                cases,
                move_pin,
                report,
                adopt,
            } => {
                self.compare_policy(
                    &draft,
                    cases.as_deref(),
                    &move_pin,
                    report.as_deref(),
                    adopt,
                )
                .await?
            }
            PolicyAction::Schema => print_json(&self.get_json("/authorization/describe").await?),
            PolicyAction::Prepare { file } => print_json(
                &self
                    .post("/authorization/prepare", &read_document(&file)?)
                    .await?,
            ),
            PolicyAction::Confirm {
                file,
                review_digest,
                proof,
                confirm_delete,
                acknowledge,
            } => {
                let mut acks = std::collections::BTreeMap::<usize, Vec<String>>::new();
                for ack in acknowledge {
                    let (index, field) = ack.split_once(':').context("expected index:dimension")?;
                    acks.entry(index.parse()?).or_default().push(field.into())
                }
                print_json(&self.post("/authorization/confirm",&json!({"change":read_document(&file)?,"review_digest":review_digest,"proof":proof.as_deref().map(read_document).transpose()?,"confirm_delete":confirm_delete,"acknowledgements":acks})).await?);
            }
            PolicyAction::Delete { id } => print_json(&self.review(json!({"delete":id})).await?),
            PolicyAction::Export { id, revision, file } => {
                let rows = self.get_json("/policies").await?;
                let row = rows["policies"]
                    .as_array()
                    .context("policies")?
                    .iter()
                    .find(|p| p["policy_id"] == id && p["policy_revision"] == revision)
                    .context("unknown revision")?;
                let source = row["source"].as_str().context("no source")?;
                crate::transfer::private_write(&file, source.as_bytes(), false)?;
                print_json(row);
            }
            PolicyAction::List => print_json(&self.get_json("/policies").await?),
            PolicyAction::Describe { id } => select(
                &self.get_json("/policies").await?,
                "policies",
                "policy_id",
                &id,
            )?,
            PolicyAction::Simulate { file } => self.simulate(&file).await?,
            PolicyAction::Create {
                file, id, revision, ..
            }
            | PolicyAction::Validate { file, id, revision } => {
                let policy = json!({"policy_id":id,"policy_revision":revision,"source":std::fs::read_to_string(file)?,"enabled":wide});
                if validate {
                    print_json(&self.post("/authorization/validate", &policy).await?)
                } else {
                    print_json(&self.review(json!({"policy":policy})).await?);
                }
            }
        }
        Ok(())
    }
    pub(super) async fn review(&self, change: Value) -> Result<Value> {
        self.review_after(change, None).await
    }
    pub(super) async fn review_after(
        &self,
        change: Value,
        simulated: Option<Value>,
    ) -> Result<Value> {
        let wallet = self.get_json("/wallet").await?;
        let review = self.post("/authorization/prepare", &change).await?;
        if let Some(digest) = simulated {
            ensure!(
                digest == review["review_digest"],
                "wallet or planned change has changed, prepare and review again"
            );
        }
        eprintln!(
            "Profile {:?}   wallet {}",
            opts().profile.as_deref().unwrap_or("local"),
            wallet["wallet_did"]
        );
        if review["issued"].is_object()
            && change["policy"].is_null()
            && review["rebound"] == json!([])
            && change["delete"].is_null()
        {
            super::operator::grant_review(&review);
            if !review["authority"]["additional_rules"]
                .as_array()
                .is_some_and(Vec::is_empty)
            {
                eprintln!(
                    "Review additional rules: {}",
                    serde_json::to_string_pretty(&review["after"]["policies"])?
                );
            }
            if ask("Show full review [y/N]")? == "y" {
                eprintln!("{}", serde_json::to_string_pretty(&review)?);
            }
        } else {
            eprintln!("{}", serde_json::to_string_pretty(&review)?);
        }
        ensure!(review["errors"] == json!([]), "review rejected");
        let required = review["required_acknowledgements"]
            .as_object()
            .context("missing limits")?;
        for (position, values) in required {
            for value in values.as_array().context("invalid limits")? {
                ensure!(
                    ask(&format!("Grant {position} · type {value} to acknowledge"))?
                        == value.as_str().context("invalid acknowledgement")?,
                    "declined"
                );
            }
        }
        if let Some(id) = change["delete"].as_str() {
            ensure!(
                ask("Type the policy ID to delete every revision")? == id,
                "deletion cancelled"
            );
        }
        confirm("Apply exactly this change")?;
        let proof = if let Some(challenge) = review.get("authorization_challenge") {
            if let Some(key_path) = opts().owner_sign_key.as_deref() {
                Some(super::sign_challenge_with_key(key_path, challenge)?)
            } else {
                Some(read_document(Path::new(&ask(
                    "Path to signed authorization proof",
                )?))?)
            }
        } else {
            None
        };
        let result=self.post("/authorization/confirm",&json!({"change":change,"confirm_delete":change["delete"],"proof":proof,"review_digest":review["review_digest"],"acknowledgements":required})).await?;
        Ok(result)
    }
    async fn pending_decision(&self, row: &Value) -> Result<bool> {
        let reviewed_at = identity::now();
        eprintln!("{}", serde_json::to_string_pretty(row)?);
        let id = row["id"].as_str().context("task ID")?;
        let action = ask(if row["grant_id"].is_null() {
            "[a] approve, [n] narrow, [d] deny, [q] quit, [s] skip"
        } else {
            "[a] approve under standing grant, [d] deny, [q] quit, [s] skip"
        })?;
        match action.as_str() {
            "q" => return Ok(false),
            "d" => {
                let result = self.post(&format!("/tasks/{id}/deny"), &json!({})).await?;
                print_json(&result);
                eprintln!("Denied");
            }
            "a" | "n" => {
                ensure!(row["approval_current"] == true, "stale approval");
                let mut choices = json!({});
                if row["grant_id"].is_null() {
                    let accounts = self.get_json("/accounts").await?;
                    let handles: Vec<_> = accounts["accounts"]
                        .as_array()
                        .context("accounts")?
                        .iter()
                        .filter(|account| {
                            account["operations"]
                                .as_array()
                                .is_some_and(|ops| ops.contains(&row["op"]))
                        })
                        .map(|a| a["handle"].clone())
                        .collect();
                    eprintln!("Eligible accounts {}", json!(handles));
                    let handle = ask("Credential handle")?;
                    if !handles.contains(&json!(handle)) {
                        eprintln!("Unknown or ineligible account");
                        return Ok(true);
                    }
                    choices["credential_handle"] = json!(handle);
                    if action == "n" {
                        for (key, title) in [
                            ("limit_calls", "Call limit"),
                            ("budget_max", "Budget maximum"),
                            ("expires_in", "Duration in seconds"),
                        ] {
                            let input = ask(title)?;
                            if !input.is_empty() {
                                let n = input.parse::<i64>()?;
                                ensure!(n > 0, "positive bounds required");
                                choices[key] = json!(n);
                            }
                        }
                        ensure!(
                            choices.as_object().unwrap().len() > 1,
                            "enter at least one narrower bound"
                        );
                    }
                    if choices["limit_calls"]
                        .as_i64()
                        .or(row["jit_grant"]["requested_limit"].as_i64())
                        != Some(1)
                        && ask("Allow future calls without routine approval? [y/N]")? == "y"
                    {
                        choices["step_up"] = json!(false);
                    }
                    let mut acks = Vec::new();
                    for ack in row["required_acknowledgements"]
                        .as_array()
                        .context("missing limit review")?
                    {
                        let field = match ack.as_str() {
                            Some("no_expiry") => "expires_in",
                            Some("no_call_limit") => "limit_calls",
                            Some("no_budget_limit") => "budget_max",
                            _ => bail!("unknown acknowledgement"),
                        };
                        if choices[field].is_null() {
                            confirm(&format!("Accept {ack}"))?;
                            acks.push(ack.clone());
                        }
                    }
                    let mut material = json!([
                        id,
                        row["canonical_request_digest"],
                        row["decision"]["decision_id"],
                        reviewed_at,
                        acks,
                        choices
                    ]);
                    material.sort_all_objects();
                    choices["consent"] = json!({"reviewed_at":reviewed_at,"acknowledgements":acks,"review_digest":identity::sha256_hex(&serde_json::to_vec(&material)?)});
                } else {
                    ensure!(action == "a", "standing approval cannot be modified");
                }
                let result = self.approve_task_with_consent(id, row, &choices).await?;
                print_json(&result);
                eprintln!("Approved");
            }
            _ => {}
        }
        Ok(true)
    }
    pub(super) async fn watch(&self) -> Result<()> {
        ensure!(
            std::io::stdin().is_terminal() && !opts().quiet,
            "watch requires an interactive terminal"
        );
        eprintln!("Watching Signet approvals");
        loop {
            let response = self
                .get_json("/tasks?state=TASK_STATE_AUTH_REQUIRED")
                .await?;
            for row in response["tasks"].as_array().context("invalid tasks")? {
                if !self.pending_decision(row).await? {
                    return Ok(());
                }
            }
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
    }
    pub(super) async fn guide(&self, path: Option<&std::path::Path>) -> Result<()> {
        ensure!(
            !opts().quiet && std::io::stdin().is_terminal(),
            "supply grant parameters or use an interactive terminal"
        );
        let agents = self.get_json("/agents").await?;
        let callers: Vec<_> = agents["agents"]
            .as_array()
            .context("invalid agent list")?
            .iter()
            .filter(|a| a["connected"] == true && a["deactivated"] != true)
            .collect();
        let intent = if let Some(path) = path {
            Some(Intent::read(
                path,
                &self.get_json("/wallet").await?["wallet_did"],
            )?)
        } else {
            None
        };
        let agent = if let Some(i) = &intent {
            ensure!(
                callers.iter().any(|a| a["did"] == i.agent_did),
                "caller unavailable"
            );
            eprintln!(
                "Untrusted proposal for {:?} and {:?}, {} call(s) over {} seconds. This creates a new grant. Check existing grants before retrying.",
                i.agent_did, i.operation, i.calls, i.seconds
            );
            for g in self
                .grants()
                .await?
                .iter()
                .filter(|g| g.agent_did == i.agent_did && g.op == i.operation)
            {
                eprintln!(
                    "Existing {:?} revision {}, used {} calls, spent {}, expires {:?}, revoked {}",
                    g.id, g.version, g.used_calls, g.budget_spent, g.expires_utc, g.revoked
                );
            }
            ensure!(ask("Continue with a new grant [y/N]")? == "y", "declined");
            i.agent_did.clone()
        } else {
            choose(&json!(callers), "did", "Caller DID")?
        };
        let accounts = self.get_json("/accounts").await?;
        let handle = choose(&accounts["accounts"], "handle", "Connected account")?;
        let account = accounts["accounts"]
            .as_array()
            .context("invalid account list")?
            .iter()
            .find(|r| r["handle"] == handle)
            .context("unknown account")?;
        let operations = self.get_json("/authorization/describe").await?;
        let choices: Vec<_> = operations["operations"]
            .as_array()
            .context("operations")?
            .iter()
            .filter(|r| r["provider"] == account["provider"])
            .collect();
        let op = if let Some(i) = &intent {
            i.operation.clone()
        } else {
            choose(&json!(choices), "operation", "Operation")?
        };
        let desc = choices
            .iter()
            .find(|r| r["operation"] == op)
            .context("unknown operation")?;
        eprintln!(
            "Account {account}\nOperation {}  Manifest {}",
            desc["operation"], desc["manifest_sha256"]
        );
        if let Some(summary) = desc["inspection"]["summary"].as_str() {
            for line in summary.lines() {
                eprintln!("{}", line.escape_debug());
            }
        }
        let schema = &desc["grant_target_schema"];
        let mut target = json!({});
        let props = schema["properties"]
            .as_object()
            .context("operation has no guided scope")?;
        let budget_key = desc["meta"]["budget_field"].as_str().unwrap_or("");
        let monetary = |name: &str| {
            !desc["money"].is_null() && (name == budget_key || name == format!("max_{budget_key}"))
        };
        let mut keys: Vec<_> = props.keys().collect();
        keys.sort_by_key(|name| monetary(name));
        for k in keys {
            let required = schema["required"]
                .as_array()
                .is_some_and(|a| a.iter().any(|v| v == k));
            let field_type = &props[k]["type"];
            if !required && !matches!(field_type.as_str(), Some("integer" | "string" | "boolean")) {
                continue;
            }
            let field = &schema["properties"][k];
            let suffix = if required {
                "required"
            } else {
                "optional, leave blank for no restriction"
            };
            let value = if monetary(k) {
                ask(&format!("{k} (enter decimal currency, {suffix})"))?
            } else {
                ask(&format!("{k} ({}, {suffix})", field["type"]))?
            };
            if value.is_empty() && !required {
                continue;
            }
            ensure!(!value.is_empty(), "required field");
            target[k] = match field["type"].as_str() {
                Some("integer") if monetary(k) => self
                    .post(
                        "/authorization/draft",
                        &json!({"kind":"amount","operation":op,"target":target,"value":value}),
                    )
                    .await?["amount"]
                    .clone(),
                Some("integer") => json!(value.parse::<i64>()?),
                Some("boolean") => json!(value.parse::<bool>()?),
                Some("string") => json!(value),
                _ => bail!("unsupported guided scope, use a reviewed file"),
            };
        }
        ensure!(
            target != json!({}),
            "no supported required restrictions, supply explicit target"
        );
        let (calls, seconds) = if let Some(i) = &intent {
            (i.calls, i.seconds)
        } else {
            (
                ask("Maximum calls")?.parse::<i64>()?,
                parse_ttl_secs(&ask("Duration, e.g. 30m")?)?,
            )
        };
        let metered = !desc["meta"]["budget_field"].is_null();
        let label = if desc["money"].is_null() {
            "integer units"
        } else {
            "decimal currency"
        };
        let budget = if metered {
            Some(ask(&format!("Total budget ({label})"))?)
        } else {
            None
        };
        let step_up = match ask("Always require approval [always] or apply attached rules [rules]")?
            .as_str()
        {
            "always" => true,
            "rules" => false,
            _ => bail!("choose always or rules"),
        };
        let mut pins = Vec::new();
        let policies = self.get_json("/policies").await?;
        for row in policies["policies"].as_array().context("policies")? {
            let id = &row["policy_id"];
            let rev = &row["policy_revision"];
            if ask(&format!("Attach {id}@{rev} [y/N]"))? == "y" {
                pins.push(json!({"policy_id":id,"policy_revision":rev}));
            }
        }
        if metered {
            for (review, title) in [(true, "Ask above"), (false, "Deny above")] {
                let value = ask(&format!("{title} ({label}, blank skips)"))?;
                if value.is_empty() {
                    continue;
                }
                let id = ask("New policy ID")?;
                let revision = ask("Revision")?;
                let template=self.post("/authorization/draft",&json!({"kind":"threshold","operation":op,"target":target,"policy_id":id,"revision":revision,"review":review,"value":value})).await?;
                eprintln!(
                    "{} · save attachment-only policy first",
                    template["threshold"]
                );
                self.review(template["change"].clone()).await?;
                pins.push(json!({"policy_id":id,"policy_revision":revision}));
            }
        }
        let draft=self.post("/authorization/draft",&json!({"kind":"grant","agent_did":agent,"credential_handle":handle,"operation":op,"target":target,"calls":calls,"seconds":seconds,"budget":budget,"step_up":step_up,"attachments":pins})).await?;
        let change = &draft["change"];
        let mut simulated = None;
        if metered {
            let key = desc["meta"]["budget_field"]
                .as_str()
                .context("budget field")?;
            let mut args = json!({});
            for field in desc["input_schema"]["required"]
                .as_array()
                .into_iter()
                .flatten()
            {
                let k = field.as_str().context("field")?;
                if k != key && !target[k].is_null() {
                    args[k] = target[k].clone();
                }
            }
            let mut cases = Vec::new();
            for v in ask("Simulate amounts separated by spaces, blank skips")?.split_whitespace() {
                let result = self
                    .post(
                        "/authorization/draft",
                        &json!({"kind":"amount","operation":op,"target":target,"value":v}),
                    )
                    .await?;
                args[key] = result["amount"].clone();
                cases.push(json!({"grant_id":"$new","args":args,"if_approved":true}));
            }
            if !cases.is_empty() {
                let result = self
                    .post(
                        "/policies/simulate",
                        &json!({"change":change,"scenarios":cases}),
                    )
                    .await?;
                simulated = Some(result["review_digest"].clone());
                eprintln!("Simulation only. Provider state and external vetoes are unchecked.");
                for (case, row) in cases.iter().zip(
                    result["results"]
                        .as_array()
                        .context("missing simulation results")?,
                ) {
                    eprintln!(
                        "{} {}  {}  {}",
                        case["args"][key],
                        desc["unit"],
                        row["candidate"]["verdict"],
                        row["candidate"]["reason_code"]
                    );
                }
                eprintln!("Review digest {}", result["review_digest"]);
            }
        }
        let result = self.review_after(change.clone(), simulated).await?;
        print_json(&result["issued"]);
        Ok(())
    }
}
fn choose(rows: &Value, key: &str, title: &str) -> Result<String> {
    let items = rows.as_array().context("invalid choices")?;
    ensure!(!items.is_empty(), "no available choices for {title}");
    for (n, item) in items.iter().enumerate() {
        let label = item
            .get("account_label")
            .and_then(Value::as_str)
            .unwrap_or("");
        eprintln!("{}  {}  {:?}", n + 1, item[key], label);
    }
    let selection = ask(title)?;
    if let Some(id) = items.iter().find(|r| r[key] == selection) {
        return Ok(id[key].as_str().context("invalid identifier")?.to_owned());
    }
    if !selection.is_empty() && selection.parse::<usize>().is_err() {
        let matching: Vec<_> = items
            .iter()
            .filter(|r| r["account_label"] == selection)
            .collect();
        ensure!(
            matching.len() == 1,
            "use a unique name or a listed identifier"
        );
        return Ok(matching[0][key]
            .as_str()
            .context("invalid identifier")?
            .to_owned());
    }
    let index = selection
        .parse::<usize>()?
        .checked_sub(1)
        .context("invalid selection")?;
    Ok(items
        .get(index)
        .and_then(|v| v[key].as_str())
        .context("invalid selection")?
        .into())
}

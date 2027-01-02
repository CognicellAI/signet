//! Operator views and reviewed changes. Authorization always stays in the wallet.
use super::*;
use crate::policy::GrantSummary;
use anyhow::ensure;
use serde::Deserialize;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Plan {
    schema_version: u8,
    wallet_did: String,
    review_digest: String,
    change: Value,
}

pub(super) enum Successor<'a> {
    Draft(&'a Path),
    Template(&'a Path),
    Renew,
}
#[derive(serde::Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Template {
    schema_version: u8,
    wallet_did: String,
    manifest_sha256: String,
    duration_seconds: i64,
    grant_template: Value,
}

impl Template {
    fn instantiate(mut self, wallet: &str, now: i64) -> Result<(Value, String)> {
        ensure!(
            self.schema_version == 1 && self.wallet_did == wallet,
            "template wallet or version mismatch"
        );
        ensure!(
            self.duration_seconds > 0
                && self.grant_template.is_object()
                && self.grant_template.get("expires_at").is_none(),
            "invalid template duration or scope"
        );
        self.grant_template["expires_at"] = json!(
            now.checked_add(self.duration_seconds)
                .context("invalid expiry")?
        );
        Ok((json!({"grant":self.grant_template}), self.manifest_sha256))
    }
}

fn state(g: &GrantSummary, now: i64) -> &'static str {
    if g.revoked {
        "revoked"
    } else if g.expires_at.is_some_and(|t| t <= now) {
        "expired"
    } else if g.limit_calls.is_some_and(|n| g.used_calls >= n)
        || g.budget_max.is_some_and(|n| g.budget_spent >= n)
    {
        "exhausted"
    } else {
        "unexpired"
    }
}
fn remaining(limit: Option<i64>, used: i64) -> Option<i64> {
    limit.map(|n| n.saturating_sub(used).max(0))
}
fn text(v: &Value) -> String {
    v.as_str()
        .map(|s| s.escape_debug().to_string())
        .unwrap_or_else(|| v.to_string())
}
fn rules(facts: &Value) -> Vec<String> {
    let mut lines = Vec::new();
    if let Some(rows) = facts["template_bounds"].as_array() {
        for b in rows {
            let effect = match b["effect"].as_str() {
                Some("deny") => "Deny",
                Some("step_up") => "Ask above threshold",
                _ => "Review rule",
            };
            lines.push(format!(
                "{} when amount > {} {} ({})",
                effect,
                b["above"],
                text(&b["unit"]),
                text(&b["revision"])
            ));
        }
    }
    for (key, label) in [
        ("additional_rules", "Other rules"),
        ("wallet_wide", "Wallet-wide policies"),
        ("potential_overlap", "Possible overlap"),
    ] {
        if let Some(values) = facts[key].as_array()
            && !values.is_empty()
        {
            lines.push(format!(
                "{label}: {}",
                values.iter().map(text).collect::<Vec<_>>().join(", ")
            ));
        }
    }
    lines
}
pub(super) fn grant_review(review: &Value) {
    let g = &review["issued"];
    eprintln!(
        "New standing grant  {}\nAgent     {}\nAccount   {}\nOperation {}\nTarget    {}",
        text(&g["id"]),
        text(&g["agent_did"]),
        text(&g["credential_handle"]),
        text(&g["op"]),
        g["target"]
    );
    if let Some(kid) = g.get("pinned_kid") {
        eprintln!("Key       {kid}");
    }
    let limit = &review["limit_review"][0];
    eprintln!(
        "Calls     {}\nBudget    {} {}\nExpires   {}\nBoundary  {}",
        text(&limit["calls"]),
        text(&limit["budget"]),
        text(&g["budget_unit"]),
        text(&limit["expiry"]),
        limit["boundary"]
    );
    eprintln!(
        "Approval  {} ({} seconds)\nPins      {}",
        if g["step_up"] == true {
            "Always ask"
        } else {
            "Apply rules"
        },
        g["approval_ttl"],
        g["attachments"]
    );
    for line in rules(&review["authority"]) {
        eprintln!("  {line}");
    }
    for key in ["warnings", "errors"] {
        if let Some(messages) = review[key].as_array() {
            for message in messages {
                eprintln!("  {key}  {}", text(message));
            }
        }
    }
    if let Some(summary) = review["inspection"]["summary"].as_str() {
        for line in summary.lines() {
            eprintln!("{}", line.escape_debug());
        }
    }
    eprintln!(
        "External veto configured  {}\nManifest  {}\nReview    {}",
        review["external_check"],
        text(&g["manifest_sha256"]),
        text(&review["review_digest"])
    );
    if let Some(challenge) = review.get("authorization_challenge") {
        eprintln!("Authorization challenge {challenge}");
    }
}

pub(super) fn row(name: &str, r: &Value) {
    let v = |k: &str| text(&r[k]);
    match name {
        "grants" if let Ok(g) = serde_json::from_value::<GrantSummary>(r.clone()) => {
            let pins = g
                .attachments
                .iter()
                .map(|b| b.key())
                .collect::<Vec<_>>()
                .join(", ");
            println!(
                "  {}  {}  {}  {}\n    {}  calls {}/{}  budget {}/{} {}  expires {}\n    {}  policies {}",
                v("id"),
                state(&g, identity::now()),
                v("op"),
                v("credential_handle"),
                v("agent_did"),
                g.used_calls,
                g.limit_calls.map_or("uncapped".into(), |n| n.to_string()),
                g.budget_spent,
                g.budget_max.map_or("—".into(), |n| n.to_string()),
                v("budget_unit"),
                g.expires_utc.as_deref().unwrap_or("never").escape_debug(),
                if g.step_up {
                    "always ask"
                } else {
                    "apply rules"
                },
                if pins.is_empty() {
                    "none".into()
                } else {
                    pins.escape_debug().to_string()
                }
            );
        }
        "policies" if r["policy_id"].is_string() => println!(
            "  {}@{}  {}",
            v("policy_id"),
            v("policy_revision"),
            if r["enabled"] == true {
                "wallet-wide"
            } else {
                "attachment only"
            }
        ),
        "agents" => println!(
            "  {}  {}  {}",
            v("account_label"),
            if r["connected"] == true && r["deactivated"] != true {
                "connected"
            } else {
                "inactive"
            },
            v("did")
        ),
        "accounts" => println!("  {}  {}  {}", v("handle"), v("provider"), v("operations")),
        "packs" => println!(
            "  {}  v{}  {}  {}",
            text(r.get("name").unwrap_or(&r["pack_id"])),
            v("version"),
            v("operations"),
            text(r.get("bundle_sha256").unwrap_or(&r["pack_sha256"]))
        ),
        "bridge_tokens" => println!(
            "  {}  {}  {}  created {}  last_used {}",
            v("token_id"),
            if r["revoked_at"].is_null() {
                "active"
            } else {
                "revoked"
            },
            v("label"),
            v("created_at"),
            if r["last_used_at"].is_null() {
                "never".into()
            } else {
                v("last_used_at")
            }
        ),
        _ => println!("  {r}"),
    }
}

fn resolve(rows: &Value, label: &str) -> Result<String> {
    ensure!(!label.trim().is_empty(), "empty agent label");
    let mut hits = rows["agents"]
        .as_array()
        .context("invalid agents")?
        .iter()
        .filter(|r| r["account_label"] == label);
    let row = hits.next().context("unknown agent label")?;
    ensure!(
        hits.next().is_none(),
        "ambiguous agent label, use the full DID"
    );
    Ok(row["did"].as_str().context("missing DID")?.to_owned())
}

impl OwnerClient {
    pub(super) async fn resolve_agent(&self, name: &str) -> Result<String> {
        if name.starts_with("did:") {
            return Ok(name.into());
        }
        resolve(&self.get_json("/agents").await?, name)
    }
    pub(super) async fn grants(&self) -> Result<Vec<GrantSummary>> {
        Ok(serde_json::from_value(
            self.get_json("/grants").await?["grants"].take(),
        )?)
    }
    pub(super) async fn authority(&self, id: &str) -> Result<()> {
        let mut all = self.grants().await?;
        let pos = all
            .iter()
            .position(|r| r.id == id)
            .context("unknown grant")?;
        let g = all.remove(pos);
        let policies = serde_json::from_value::<Vec<crate::pdp::StoredPolicy>>(
            self.get_json("/policies").await?["policies"].take(),
        )?;
        let now = identity::now();
        let facts = crate::policy::guided::review_facts(&g, &policies, &all, now);
        if opts().table {
            row("grants", &serde_json::to_value(&g)?);
            println!(
                "Target    {}\nUnused calls    {}\nUnused budget   {} {}",
                g.target,
                remaining(g.limit_calls, g.used_calls).map_or("uncapped".into(), |v| v.to_string()),
                remaining(g.budget_max, g.budget_spent)
                    .map_or("no budget cap".into(), |v| v.to_string()),
                g.budget_unit.escape_debug()
            );
            for line in rules(&facts) {
                println!("  {line}");
            }
            println!(
                "Snapshot only. Expiry and revocation override unused limits. Simulate a request to check policy."
            );
            return Ok(());
        }
        print_json(
            &json!({"grant_id":id,"state":state(&g,now),"agent":g.agent_did,"account":g.credential_handle,"operation":g.op,"target":g.target,"expires_utc":g.expires_utc,"remaining_calls":remaining(g.limit_calls,g.used_calls),"remaining_budget":remaining(g.budget_max,g.budget_spent),"unit":g.budget_unit,"attachments":g.attachments,"rules":facts,"manifest_sha256":g.manifest_sha256,"note":"Snapshot only. Simulate a specific request before relying on it. Revocation or expiry overrides any unused balance."}),
        );
        Ok(())
    }
    pub(super) async fn successor(&self, id: &str, ttl: &str, out: Successor<'_>) -> Result<()> {
        let g = self
            .grants()
            .await?
            .into_iter()
            .find(|g| g.id == id)
            .context("unknown grant")?;
        let now = identity::now();
        ensure!(!g.revoked, "revoked grant cannot be renewed or cloned");
        ensure!(
            !matches!(out, Successor::Renew) || matches!(state(&g, now), "expired" | "exhausted"),
            "renew only an expired or exhausted grant"
        );
        let mut draft = serde_json::to_value(&g)?;
        draft.as_object_mut().unwrap().retain(|k, _| {
            matches!(
                k.as_str(),
                "agent_did"
                    | "pinned_kid"
                    | "credential_handle"
                    | "op"
                    | "target"
                    | "limit_calls"
                    | "budget_max"
                    | "step_up"
                    | "approval_ttl"
                    | "attachments"
            )
        });
        draft["expires_at"] = json!(
            now.checked_add(parse_ttl_secs(ttl)?)
                .context("invalid expiry")?
        );
        let change = json!({"grant":draft});
        let review = self.post("/authorization/prepare", &change).await?;
        ensure!(
            g.manifest_sha256.is_some()
                && review["issued"]["manifest_sha256"].as_str() == g.manifest_sha256.as_deref()
                && review["errors"] == json!([]),
            "source contract unavailable or changed"
        );
        if let Successor::Draft(path) | Successor::Template(path) = out {
            let data = if matches!(out, Successor::Template(_)) {
                let mut grant_template = change["grant"].clone();
                grant_template
                    .as_object_mut()
                    .context("invalid grant")?
                    .remove("expires_at");
                serde_json::to_vec_pretty(&Template {
                    schema_version: 1,
                    wallet_did: self.get_json("/wallet").await?["wallet_did"]
                        .as_str()
                        .context("missing DID")?
                        .to_owned(),
                    manifest_sha256: g.manifest_sha256.context("missing digest")?,
                    duration_seconds: parse_ttl_secs(ttl)?,
                    grant_template,
                })?
            } else {
                serde_json::to_vec_pretty(&change)?
            };
            crate::transfer::private_write(path, &data, false)?;
            print_json(&json!({"draft":path,"source":id,"issued":false}));
        } else {
            eprintln!(
                "A new grant starts with the full call limit and budget. The original grant and its usage remain unchanged."
            );
            print_json(
                &self
                    .review_after(change, Some(review["review_digest"].clone()))
                    .await?,
            );
        }
        Ok(())
    }
    pub(super) async fn plan(
        &self,
        path: &Path,
        out: Option<&Path>,
        cases: Option<&Path>,
        validate: bool,
    ) -> Result<()> {
        let change = read_document(path)?;
        let did = self.get_json("/wallet").await?["wallet_did"]
            .as_str()
            .context("missing wallet DID")?
            .to_owned();
        let (change, pin) = if change.get("grant_template").is_some() {
            let template: Template = serde_json::from_value(change)?;
            let (doc, hash) = template.instantiate(&did, identity::now())?;
            (doc, Some(hash))
        } else {
            (change, None)
        };
        let review = self.post("/authorization/prepare", &change).await?;
        if let Some(pin) = pin {
            ensure!(
                review["issued"]["manifest_sha256"] == pin,
                "installed operation differs from the template"
            );
        }
        ensure!(
            review["errors"] == json!([]),
            "validation failed: {}",
            review["errors"]
        );
        if let Some(file) = cases {
            let suite = read_document(file)?;
            let scenarios = suite["scenarios"]
                .as_array()
                .context("expected scenarios array")?;
            ensure!(
                suite.as_object().is_some_and(|m| m.len() == 1)
                    && !scenarios.is_empty()
                    && scenarios.iter().all(|c| matches!(
                        c["expected"]["verdict"].as_str(),
                        Some("allow" | "deny" | "step_up")
                    )),
                "supply only scenarios, each with an expected verdict of allow, deny or step_up"
            );
            let result = self
                .post(
                    "/policies/simulate",
                    &json!({"change":change,"scenarios":scenarios}),
                )
                .await?;
            ensure!(
                review["review_digest"] == result["review_digest"],
                "wallet changed during simulation"
            );
            let rows = result["results"]
                .as_array()
                .context("missing simulation results")?;
            ensure!(rows.len() == scenarios.len(), "incomplete simulation");
            for (row, case) in rows.iter().zip(scenarios) {
                eprintln!(
                    "{}  expected {}  received {}",
                    case["name"], case["expected"]["verdict"], row["candidate"]["verdict"]
                );
                ensure!(
                    row["candidate"]["verdict"] == case["expected"]["verdict"]
                        && row["mismatches"] == json!([]),
                    "scenario mismatch, plan not saved"
                );
            }
        }
        if let Some(dest) = out {
            let plan = json!({"schema_version":1,"wallet_did":did,"change":review["change"],"review_digest":review["review_digest"]});
            crate::transfer::private_write(dest, &serde_json::to_vec_pretty(&plan)?, false)?;
        }
        if validate {
            print_json(&json!({"valid":true,"wallet_did":did,"warnings":review["warnings"]}));
        } else if opts().table {
            println!(
                "Wallet {}\nReview {}",
                text(&json!(did)),
                text(&review["review_digest"])
            );
            if review["issued"].is_object() {
                println!("NEW GRANT");
                row("grants", &review["issued"]);
                println!(
                    "Target {}\nRules {}\nManifest {}",
                    review["issued"]["target"],
                    review["authority"],
                    review["issued"]["manifest_sha256"]
                );
            }
            println!(
                "Change {}\nAffected grants {}\nWarnings {}\nNo authorization applied.",
                review["change"], review["affected_grants"], review["warnings"]
            );
        } else {
            print_json(&review);
        }
        Ok(())
    }
    pub(super) async fn apply_plan(&self, path: &Path) -> Result<()> {
        let plan: Plan = serde_json::from_value(read_document(path)?)?;
        ensure!(
            plan.schema_version == 1
                && plan.wallet_did == self.get_json("/wallet").await?["wallet_did"],
            "plan belongs to another wallet or version"
        );
        print_json(
            &self
                .review_after(plan.change, Some(json!(plan.review_digest)))
                .await?,
        );
        Ok(())
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn aliases_must_be_unique() {
        let row = json!({"did":"did:example:a","account_label":"helper"});
        assert_eq!(
            resolve(&json!({"agents":[row]}), "helper").unwrap(),
            "did:example:a"
        );
        assert!(resolve(&json!({"agents":[row,row]}), "helper").is_err());
        assert!(resolve(&json!({"agents":[row]}), "missing").is_err());
    }
}

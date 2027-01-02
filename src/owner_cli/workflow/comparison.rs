//! Explicit file exchange for a single policy revision. No authority in a file.
use super::*;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

const LIMIT: usize = 256 * 1024;

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Revision {
    policy_revision: String,
    source_digest: String,
    enabled: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Draft {
    format: String,
    wallet_did: String,
    policy_id: String,
    baseline: Revision,
    candidate: Revision,
    source: String,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Example {
    name: String,
    grant_id: String,
    args: Value,
}

fn read<T: serde::de::DeserializeOwned>(path: &Path, limit: usize) -> Result<T> {
    let bytes = crate::packs::read_limited(path, limit)?;
    Ok(serde_json::from_value(crate::policy::read_owner_document(
        &bytes,
    )?)?)
}

fn disclose(path: &Path, doc: &Value) -> Result<()> {
    let bytes = serde_json::to_vec_pretty(doc)?;
    ensure!(
        bytes.len() <= LIMIT,
        "Reduce the number of examples or pins"
    );
    eprintln!(
        "Private export preview. Check all identifiers and text before sharing.\n{}",
        std::str::from_utf8(&bytes)?
    );
    confirm("Save this exact disclosure locally")?;
    crate::transfer::private_write(path, &bytes, false)?;
    Ok(())
}

impl Draft {
    fn check(&self, did: &Value, policies: &Value) -> Result<()> {
        ensure!(
            self.format == "signet.policy.draft.v1" && did == &self.wallet_did,
            "Unexpected file type or wallet"
        );
        ensure!(
            self.candidate.source_digest == identity::sha256_hex(self.source.as_bytes()),
            "Draft digest mismatch"
        );
        let rows = policies.as_array().context("Policy list unavailable")?;
        let matches = |row: &&Value| row["policy_id"] == self.policy_id;
        let base = rows
            .iter()
            .filter(matches)
            .find(|p| p["policy_revision"] == self.baseline.policy_revision)
            .context("Baseline missing")?;
        ensure!(
            base["enabled"] == self.baseline.enabled
                && base["source_digest"] == self.baseline.source_digest,
            "Baseline changed. Share a fresh copy"
        );
        ensure!(
            !rows
                .iter()
                .filter(matches)
                .any(|p| p["policy_revision"] == self.candidate.policy_revision),
            "Choose a new revision"
        );
        Ok(())
    }

    fn change(&self, grants: &[Value], moves: &[String]) -> Result<Value> {
        let mut rebind = vec![];
        let mut seen = BTreeSet::new();
        for selection in moves {
            let (id, version) = selection
                .rsplit_once('@')
                .context("Expected grant_id@revision")?;
            ensure!(seen.insert(id), "Duplicate migration");
            let grant = find(grants, id)?;
            ensure!(grant["version"] == version.parse::<i64>()?, "Grant changed");
            let mut pins = grant["attachments"]
                .as_array()
                .context("Pins unavailable")?
                .clone();
            let pin = pins
                .iter_mut()
                .find(|p| {
                    p["policy_id"] == self.policy_id
                        && p["policy_revision"] == self.baseline.policy_revision
                })
                .context("Selected grant does not pin the baseline")?;
            pin["policy_revision"] = json!(self.candidate.policy_revision);
            rebind
                .push(json!({"grant_id":id,"grant_revision":grant["version"],"attachments":pins}));
        }
        Ok(
            json!({"policy":{"policy_id":self.policy_id,"policy_revision":self.candidate.policy_revision,"enabled":self.candidate.enabled,"source":self.source},"rebind":rebind}),
        )
    }

    fn scope(&self, grant: &Value) -> Value {
        let pins: Vec<_> = grant["attachments"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|p| p["policy_id"] == self.policy_id)
            .map(|p| &p["policy_revision"])
            .collect();
        json!({"revision":grant["version"],"pins":pins})
    }
}

fn find<'a>(grants: &'a [Value], id: &str) -> Result<&'a Value> {
    grants
        .iter()
        .find(|g| g["id"] == id)
        .context("Unknown grant")
}

fn examples(path: Option<&Path>) -> Result<Vec<Example>> {
    if let Some(path) = path {
        return read(path, 65536);
    }
    let mut cases = vec![];
    loop {
        let grant_id = ask("Grant ID (empty to finish)")?;
        if grant_id.is_empty() {
            break;
        }
        let name = ask("Example label (included in exported report)")?;
        let args = crate::policy::read_owner_document(
            ask("Local synthetic arguments as JSON")?.as_bytes(),
        )?;
        cases.push(Example {
            name,
            grant_id,
            args,
        });
    }
    Ok(cases)
}

fn verdict(row: &Value) -> Result<Value> {
    let verdict = row["verdict"].as_str().context("Missing verdict")?;
    ensure!(
        matches!(verdict, "allow" | "step_up" | "deny" | "invalid"),
        "Unexpected verdict"
    );
    Ok(json!({"verdict":verdict,"applicable":row["applicable_policy_revisions"]}))
}

impl OwnerClient {
    pub(super) async fn share_policy(&self, id: &str, rev: &str, path: &Path) -> Result<()> {
        let wallet = self.get_json("/wallet").await?;
        let rows = self.get_json("/policies").await?;
        let p = rows["policies"]
            .as_array()
            .context("Missing policies")?
            .iter()
            .find(|p| p["policy_id"] == id && p["policy_revision"] == rev)
            .context("Unknown policy revision")?;
        disclose(
            path,
            &json!({
                "format": "signet.policy.baseline.v1",
                "wallet_did": wallet["wallet_did"], "policy_id": id,
                "captured_at": identity::now(), "source": p["source"],
                "baseline": {
                    "policy_revision": rev, "source_digest": p["source_digest"], "enabled": p["enabled"]
                }
            }),
        )
    }

    pub(super) async fn compare_policy(
        &self,
        path: &Path,
        cases: Option<&Path>,
        moves: &[String],
        report: Option<&Path>,
        adopt: bool,
    ) -> Result<()> {
        let draft: Draft = read(path, LIMIT)?;
        let wallet = self.get_json("/wallet").await?;
        let did = &wallet["wallet_did"];
        draft.check(did, &self.get_json("/policies").await?["policies"])?;
        let grants = self.get_json("/grants").await?;
        let grants = grants["grants"].as_array().context("Missing grants")?;
        let change = draft.change(grants, moves)?;
        let plan = self.post("/authorization/prepare", &change).await?;
        ensure!(
            plan["errors"] == json!([]),
            "Cannot prepare change: {}",
            plan["errors"]
        );
        draft.check(did, &plan["before"]["policies"])?;
        let before = plan["before"]["grants"]
            .as_array()
            .context("Missing current grants")?;
        let after = plan["after"]["grants"]
            .as_array()
            .context("Missing planned grants")?;
        if cases.is_none() {
            for g in before {
                eprintln!(
                    "{}@{} · {} · {}",
                    g["id"],
                    g["version"],
                    g["op"],
                    draft.scope(g)
                );
            }
        }
        let cases = examples(cases)?;
        ensure!(
            !cases.is_empty() && cases.len() <= 100,
            "Provide 1–100 examples"
        );
        let mut ids = BTreeSet::new();
        let mut labels = BTreeSet::new();
        for c in &cases {
            ensure!(
                c.args.is_object()
                    && !c.name.trim().is_empty()
                    && c.name.len() <= 80
                    && !c.name.chars().any(char::is_control)
                    && labels.insert(&c.name),
                "Provide object arguments and distinct short labels"
            );
            find(before, &c.grant_id)?;
            ids.insert(c.grant_id.as_str());
        }
        for item in moves {
            ids.insert(item.rsplit_once('@').context("Missing revision")?.0);
        }
        let scope=ids.iter().map(|id|->Result<_>{Ok(json!({"grant_id":id,"current":draft.scope(find(before,id)?),"candidate":draft.scope(find(after,id)?)}))}).collect::<Result<Vec<_>>>()?;
        let preview = self
            .post(
                "/policies/simulate",
                &json!({"change":change,"scenarios":cases}),
            )
            .await?;
        let digest = plan["review_digest"]
            .as_str()
            .context("Missing review digest")?;
        ensure!(
            preview["review_digest"] == digest,
            "Wallet changed during comparison"
        );
        let results = preview["results"]
            .as_array()
            .context("Results unavailable")?;
        ensure!(results.len() == cases.len(), "Incomplete comparison");
        let rows = cases
            .iter()
            .zip(results)
            .map(|(case, row)| -> Result<_> {
                ensure!(row["name"] == case.name, "Unexpected example");
                Ok(json!({
                    "name": case.name, "grant_id": case.grant_id,
                    "current": verdict(&row["current"])?,
                    "candidate": verdict(&row["candidate"])?,
                }))
            })
            .collect::<Result<Vec<_>>>()?;
        let summary = json!({
            "format": "signet.policy.comparison.v1",
            "wallet_did": did, "policy_id": draft.policy_id,
            "baseline": draft.baseline, "candidate": draft.candidate,
            "captured_at": identity::now(), "review_digest": digest,
            "scope": scope, "results": rows, "authzen_skipped": preview["authzen_skipped"]
        });
        for row in results {
            if let Some(d) = row.get("diagnostic") {
                eprintln!("Local diagnostic for {}: {}", row["name"], d);
            }
        }
        if let Some(path) = report {
            disclose(path, &summary)?;
        }
        if adopt {
            ensure!(
                wallet["protected"] == true,
                "Adoption requires a protected wallet"
            );
            ensure!(
                rows.iter().all(|r| r["current"]["verdict"] != "invalid"
                    && r["candidate"]["verdict"] != "invalid"),
                "Resolve invalid scenarios first"
            );
            eprintln!(
                "Local synthetic examples {}\n{}",
                serde_json::to_string_pretty(&cases)?,
                serde_json::to_string_pretty(&summary)?
            );
            self.review_after(change, Some(json!(digest)))
                .await
                .context("Check live revisions before retrying if confirmation was interrupted")?;
            let live = self.get_json("/policies").await?;
            ensure!(
                live["policies"]
                    .as_array()
                    .context("Read back policies")?
                    .iter()
                    .any(|p| p["policy_id"] == draft.policy_id
                        && p["policy_revision"] == draft.candidate.policy_revision
                        && p["source_digest"] == draft.candidate.source_digest
                        && p["enabled"] == draft.candidate.enabled),
                "Publication unconfirmed. Inspect locally"
            );
            let live = self.get_json("/grants").await?;
            for row in &scope {
                let grant = find(
                    live["grants"].as_array().context("Read back grants")?,
                    row["grant_id"].as_str().context("Grant ID")?,
                )?;
                ensure!(
                    draft.scope(grant) == row["candidate"],
                    "Grant changed. Inspect locally"
                );
            }
            eprintln!("Confirmed policy and selected grant revisions locally");
        }
        print_json(&summary);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn draft() -> Value {
        json!({"format":"signet.policy.draft.v1","wallet_did":"did:example:one","policy_id":"review",
            "baseline":{"policy_revision":"r1","source_digest":"old","enabled":true},
            "candidate":{"policy_revision":"r2","source_digest":identity::sha256_hex(b"new"),"enabled":true},
            "source":"new"})
    }

    #[test]
    fn reject_extra_authority_and_stale_or_substituted_inputs() -> Result<()> {
        let did = json!("did:example:one");
        let rows = json!([{"policy_id":"review","policy_revision":"r1","source_digest":"old","enabled":true}]);
        let valid: Draft = serde_json::from_value(draft())?;
        valid.check(&did, &rows)?;
        assert!(valid.check(&json!("did:example:other"), &rows).is_err());
        for key in ["delete", "grant", "rebind", "proof"] {
            let mut extra = draft();
            extra[key] = json!({});
            assert!(serde_json::from_value::<Draft>(extra).is_err());
        }
        let mut altered = draft();
        altered["source"] = json!("changed");
        assert!(
            serde_json::from_value::<Draft>(altered)?
                .check(&did, &rows)
                .is_err()
        );
        let mut stale = rows.clone();
        stale[0]["enabled"] = json!(false);
        assert!(valid.check(&did, &stale).is_err());
        let mut reused = rows;
        reused
            .as_array_mut()
            .unwrap()
            .push(json!({"policy_id":"review","policy_revision":"r2"}));
        assert!(valid.check(&did, &reused).is_err());
        Ok(())
    }

    #[test]
    fn move_only_selected_baseline_pin_and_preserve_other_rules() -> Result<()> {
        let draft: Draft = serde_json::from_value(draft())?;
        let pins = json!([{"policy_id":"review","policy_revision":"r1"},{"policy_id":"ceiling","policy_revision":"r3"}]);
        let grants = [
            json!({"id":"a","version":3,"attachments":pins}),
            json!({"id":"b","version":4,"attachments":pins}),
            json!({"id":"c","version":1,"attachments":[]}),
        ];
        assert_eq!(draft.change(&grants, &[])?["rebind"], json!([]));
        let change = draft.change(&grants, &["a@3".into()])?;
        assert_eq!(
            change["rebind"],
            json!([{"grant_id":"a","grant_revision":3,"attachments":[{"policy_id":"review","policy_revision":"r2"},pins[1]]}])
        );
        for invalid in ["a@2", "b@3", "c@1", "a", "d@1"] {
            assert!(draft.change(&grants, &[invalid.into()]).is_err());
        }
        assert!(
            draft
                .change(&grants, &["a@3".into(), "a@3".into()])
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn report_omits_private_facts_and_free_text() -> Result<()> {
        let row = json!({"verdict":"step_up","applicable_policy_revisions":["review@r1"],"evidence":{"account":"private"},"reason_code":"private","diagnostic":"private"});
        assert_eq!(
            verdict(&row)?,
            json!({"verdict":"step_up","applicable":["review@r1"]})
        );
        assert!(verdict(&json!({"verdict":"unknown"})).is_err());
        Ok(())
    }
}

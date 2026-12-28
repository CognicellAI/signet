//! Credential-free, development-only downloads. No URL from metadata is followed.
use anyhow::{Context, Result, ensure};
use signet_core::{
    identity,
    packs::{MAX_BUNDLE_BYTES, strict_json},
};
use std::time::Duration;

async fn get(client: &reqwest::Client, path: &str) -> Result<Vec<u8>> {
    let mut response = client
        .get(format!("https://registry.signetlock.dev/v1/{path}"))
        .send()
        .await
        .context("Registry unavailable")?;
    ensure!(
        response.status() == reqwest::StatusCode::OK,
        "Registry returned {}",
        response.status()
    );
    let mut data = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        ensure!(
            data.len() + chunk.len() <= MAX_BUNDLE_BYTES,
            "oversized Registry response"
        );
        data.extend_from_slice(&chunk);
    }
    Ok(data)
}

fn eligible(bytes: &[u8], id: &str, version: u32, pin: &str) -> Result<()> {
    let metadata = strict_json(bytes)?;
    ensure!(
        metadata["schema_version"] == 1
            && metadata["namespace"] == "example"
            && metadata["pack_id"] == id,
        "unexpected Registry metadata"
    );
    let mut matches = metadata["versions"]
        .as_array()
        .context("missing versions")?
        .iter()
        .filter(|v| v["version"] == version);
    let entry = matches.next().context("unknown Registry version")?;
    ensure!(
        matches.next().is_none() && entry["yanked"] == false && entry["bundle_sha256"] == pin,
        "ambiguous, withdrawn or unpinned Registry version"
    );
    Ok(())
}

pub(super) async fn download(name: &str, version: u32, pin: &str) -> Result<Vec<u8>> {
    let id = name
        .strip_prefix("example/")
        .context("expected example/pack")?;
    ensure!(
        (1..=256).contains(&id.len())
            && id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))
            && version > 0
            && identity::valid_sha256_hex(pin),
        "invalid Registry name, version or digest"
    );
    let client = reqwest::Client::builder()
        .https_only(true)
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(15))
        .build()?;
    eligible(
        &get(&client, &format!("packs/example/{id}/versions.json")).await?,
        id,
        version,
        pin,
    )?;
    get(
        &client,
        &format!("packs/example/{id}/{version}/bundle.json"),
    )
    .await
}

pub(super) async fn search(query: &str) -> Result<serde_json::Value> {
    let client = reqwest::Client::builder()
        .https_only(true)
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(15))
        .build()?;
    let index = strict_json(&get(&client, "index.json").await?)?;
    ensure!(index["schema_version"] == 1, "unsupported Registry index");
    let mut matches = Vec::new();
    for item in index["packs"]
        .as_array()
        .context("expected Registry packs")?
    {
        if item["namespace"] != "example" {
            continue;
        }
        let id = item["pack_id"].as_str().context("invalid identifier")?;
        if !id.contains(query) {
            continue;
        }
        ensure!(
            !id.is_empty()
                && id.len() <= 256
                && id
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b)),
            "invalid pack identifier"
        );
        let bytes = get(&client, &format!("packs/example/{id}/versions.json")).await?;
        ensure!(
            item["versions_sha256"] == identity::sha256_hex(&bytes),
            "Registry changed during search"
        );
        let versions = strict_json(&bytes)?;
        for v in versions["versions"]
            .as_array()
            .context("missing versions")?
        {
            if v["yanked"] == false && v["version"] == item["latest_version"] {
                matches.push(serde_json::json!({"name":format!("example/{id}"),"version":v["version"],"bundle_sha256":v["bundle_sha256"],"operations":item["operations"],"publisher_verified":false}));
            }
        }
        ensure!(matches.len() <= 100, "narrow your search");
    }
    Ok(serde_json::json!({"packs":matches}))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn requires_one_current_pinned_version() {
        let mut doc = serde_json::json!({"schema_version":1,"namespace":"example","pack_id":"stripe","versions":[{"version":1,"bundle_sha256":"pin","yanked":false}]});
        let check =
            |v: &serde_json::Value| eligible(&serde_json::to_vec(v).unwrap(), "stripe", 1, "pin");
        assert!(check(&doc).is_ok());
        let entry = doc["versions"][0].clone();
        doc["versions"].as_array_mut().unwrap().push(entry);
        assert!(check(&doc).is_err());
        doc["versions"].as_array_mut().unwrap().pop();
        doc["versions"][0]["yanked"] = true.into();
        assert!(check(&doc).is_err());
        doc["versions"][0]["yanked"] = false.into();
        doc["versions"][0]["bundle_sha256"] = "other".into();
        assert!(check(&doc).is_err());
    }
}

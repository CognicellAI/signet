//! Credential-free, development-only downloads. No URL from metadata is followed.
use anyhow::{Context, Result, ensure};
use signet_core::{
    identity,
    packs::{MAX_BUNDLE_BYTES, strict_json},
};
use std::time::Duration;

async fn get(client: &reqwest::Client, path: &str) -> Result<Vec<u8>> {
    let mut response = client
        .get(format!(
            "https://registry.signetlock.dev/v1/packs/example/{path}"
        ))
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
        &get(&client, &format!("{id}/versions.json")).await?,
        id,
        version,
        pin,
    )?;
    get(&client, &format!("{id}/{version}/bundle.json")).await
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

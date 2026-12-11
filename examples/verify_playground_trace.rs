//! Verify the historical public DID histories and RFC 9421 signatures in a
//! playground trace. This does not treat expired demo proofs as live requests.
use anyhow::{Context, Result, ensure};
use serde_json::Value;
use signet_core::identity;

fn text<'a>(value: &'a Value, key: &str) -> Result<&'a str> {
    value[key]
        .as_str()
        .with_context(|| format!("missing {key}"))
}

#[tokio::main]
async fn main() -> Result<()> {
    let mut args = std::env::args().skip(1);
    let path = args.next().context("expected trace path or --pack")?;
    if path == "--pack" {
        let directory = args.next().context("expected pack directory")?;
        ensure!(args.next().is_none(), "unexpected pack argument");
        signet_core::packs::Bundle::from_dir(std::path::Path::new(&directory))?
            .verify(None, true, None)
            .await?;
        println!("Verified unsigned demo pack and manifest pins");
        return Ok(());
    }
    ensure!(args.next().is_none(), "unexpected trace argument");
    let trace: Value = serde_json::from_slice(&std::fs::read(path)?)?;
    let agent_did = text(&trace, "agent_did")?;
    let wallet_did = text(&trace, "wallet_did")?;
    let agent = identity::validate_history(agent_did, text(&trace, "agent_history")?)?;
    let wallet = identity::validate_history(wallet_did, text(&trace, "wallet_history")?)?;
    ensure!(!wallet.deactivated, "wallet identity is deactivated");
    let frames = trace["frames"].as_array().context("missing frames")?;
    let mut checked = 0;
    for frame in frames {
        let capture = &frame["capture"];
        if capture["kind"] != "a2a" {
            continue;
        }
        let request = &capture["request"];
        let headers = &request["headers"];
        let target = text(headers, "a2a-target-did")?;
        ensure!(target == wallet_did, "wallet target mismatch");
        let digest_header = text(headers, "content-digest")?;
        let digest = identity::parse_content_digest_value(digest_header)?;
        let matches_body = digest == identity::sha256_bytes(text(request, "body")?.as_bytes());
        ensure!(
            matches_body == (frame["beat"] != "tamper-body"),
            "unexpected content digest"
        );
        let signature = identity::parse_http_message_signature(
            text(headers, "signature-input")?,
            text(headers, "signature")?,
        )?;
        ensure!(
            signature.kid.starts_with(&format!("{agent_did}#")),
            "unexpected signing identity"
        );
        ensure!(
            signature.expires > signature.created && signature.expires - signature.created <= 120,
            "invalid proof lifetime"
        );
        identity::verify_http_message_signature(
            &signature,
            digest_header,
            target,
            "POST",
            &agent.did,
            agent.deactivated,
            &agent.auth_keys,
        )?;
        checked += 1;
    }
    ensure!(checked > 0, "no signed A2A frames");
    println!("Verified {checked} historical RFC 9421 signatures and both DID histories");
    Ok(())
}

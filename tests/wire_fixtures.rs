//! Static RFC 9421 + RFC 9530 wire fixtures are verified by the Rust core and,
//! independently, by `scripts/verify-wire.py` (Python cryptography).

use anyhow::Result;
use serde_json::Value;
use signet_core::identity;

#[tokio::test]
async fn committed_rfc9421_fixture_verifies() -> Result<()> {
    let cases: Vec<Value> =
        serde_json::from_str(include_str!("fixtures/rfc9421.json"))?;
    for case in cases {
        let did = case["issuer"].as_str().unwrap();
        let hist = identity::validate_history(did, case["history"].as_str().unwrap())?;
        let headers = &case["headers"];
        let parsed = identity::parse_http_message_signature(
            headers["signature-input"].as_str().unwrap(),
            headers["signature"].as_str().unwrap(),
        )?;
        assert_eq!(parsed.kid, format!("{did}#authentication"));
        assert_eq!(parsed.tag, identity::REQUEST_INTEGRITY_PURPOSE);
        let digest = identity::parse_content_digest_value(
            headers["content-digest"].as_str().unwrap(),
        )?;
        assert_eq!(
            digest.as_slice(),
            &identity::sha256_bytes(case["raw_body"].as_str().unwrap().as_bytes())[..]
        );
        identity::verify_http_message_signature(
            &parsed,
            headers["content-digest"].as_str().unwrap(),
            headers["a2a-target-did"].as_str().unwrap(),
            "POST",
            &hist.did,
            hist.deactivated,
            &hist.auth_keys,
        )?;
    }
    Ok(())
}

//! Disclosure-safe projection of reviewed operation contracts.
use crate::providers::CapabilityAdapter;
use serde_json::Value;

pub const URI: &str = "urn:signet:operation-discovery:v1";
pub const MAX_OPERATIONS: usize = 32;
pub const MAX_CARD_BYTES: usize = 64 * 1024;

// Declarative manifests are already validated at installation. Restrict what
// can be published: widening a schema by dropping constraints would mislead callers.
pub fn safe_schema(schema: &Value) -> bool {
    schema.as_object().is_some_and(|obj| {
        obj.iter().all(|(key, value)| match key.as_str() {
            "type"
            | "additionalProperties"
            | "required"
            | "asciiClass"
            | "minLength"
            | "maxLength"
            | "minimum"
            | "maximum"
            | "minItems"
            | "maxItems" => true,
            "description" => value.as_str().is_some_and(safe_description),
            "properties" => value
                .as_object()
                .is_some_and(|p| p.values().all(safe_schema)),
            "items" => safe_schema(value),
            _ => false,
        })
    })
}

pub(crate) fn safe_description(s: &str) -> bool {
    s.chars().count() <= 256 && !s.chars().any(char::is_control)
}

pub(crate) fn disclosable(adapter: &dyn CapabilityAdapter) -> bool {
    // Native schemas are part of the reviewed binary. Manifest literals may contain account data.
    safe_description(adapter.description())
        && (adapter.manifest_digest().is_none() || safe_schema(&adapter.input_schema()))
}

/// Verify the issuer, session caller and exact signed request before using the catalog.
pub fn verify_card<'a>(
    card: &'a Value,
    wallet: &crate::identity::History,
    caller: &str,
    request_sha256: &str,
) -> anyhow::Result<&'a Vec<Value>> {
    use anyhow::{Context, ensure};
    ensure!(
        serde_json::to_vec(card)?.len() <= MAX_CARD_BYTES,
        "catalog too large"
    );
    crate::identity::verify_agent_card(card, wallet)?;
    let endpoint = card["supportedInterfaces"][0]["url"]
        .as_str()
        .context("missing endpoint")?;
    ensure!(
        wallet.service_endpoints.iter().any(|s| s == endpoint),
        "wallet endpoint mismatch"
    );
    let mut entries = card["capabilities"]["extensions"]
        .as_array()
        .context("missing extensions")?
        .iter()
        .filter(|e| e["uri"] == URI);
    let entry = entries.next().context("missing discovery extension")?;
    ensure!(entries.next().is_none(), "ambiguous discovery extension");
    let params = &entry["params"];
    ensure!(
        params["wallet_did"] == wallet.did
            && params["agent_did"] == caller
            && params["request_sha256"] == request_sha256,
        "discovery binding mismatch"
    );
    let issued = params["issued_at"]
        .as_i64()
        .context("missing issuance time")?;
    let expires = params["expires_at"]
        .as_i64()
        .context("missing expiry time")?;
    let now = crate::identity::now();
    ensure!(
        issued <= now.saturating_add(30)
            && now < expires
            && (1..=60).contains(&expires.saturating_sub(issued)),
        "invalid catalog lifetime"
    );
    let operations = params["operations"]
        .as_array()
        .context("missing operations")?;
    ensure!(operations.len() <= MAX_OPERATIONS, "catalog too large");
    ensure!(
        operations.iter().all(|operation| operation["description"]
            .as_str()
            .is_some_and(safe_description)),
        "unsafe operation description"
    );
    Ok(operations)
}

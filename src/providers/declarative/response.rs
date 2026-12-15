//! Explicit HTTP response expectations. The original document, including the
//! wire projection, is hashed before being lowered to the shared JSON projector.
use super::*;

#[derive(Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum ResponseBody {
    Empty,
    Json,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ResponseContract {
    pub body: ResponseBody,
    pub success_status: Vec<u16>,
}

impl ResponseContract {
    pub(super) fn extract(doc: &mut Value) -> Result<Option<Self>> {
        let fields = doc.as_object_mut().context("expected a manifest object")?;
        let Some(mut response) = fields.remove("response") else {
            return Ok(None);
        };
        ensure!(
            fields.get("transport").and_then(Value::as_str) == Some("http"),
            "response contracts require HTTP"
        );
        ensure!(
            !fields.contains_key("success_status") && !fields.contains_key("output_projection"),
            "cannot mix response and legacy response fields"
        );
        ensure!(
            response["body"].is_string(),
            "expected a response body mode"
        );
        let projection = response
            .as_object_mut()
            .context("expected response object")?
            .remove("projection");
        let contract: Self = serde_json::from_value(response)?;
        let mut seen = BTreeSet::new();
        ensure!(
            !contract.success_status.is_empty(),
            "missing accepted HTTP statuses"
        );
        for &s in &contract.success_status {
            ensure!(
                (200..300).contains(&s) && seen.insert(s),
                "invalid or duplicate success status"
            );
            ensure!(
                contract.body != ResponseBody::Json || !matches!(s, 204 | 205),
                "JSON requires a status that permits a response body"
            );
        }
        match contract.body {
            ResponseBody::Json => {
                fields.insert(
                    "output_projection".into(),
                    projection.context("JSON requires a projection")?,
                );
            }
            ResponseBody::Empty => {
                ensure!(
                    projection.is_none() && !fields.contains_key("output_schema"),
                    "an empty response has a fixed acknowledgement schema"
                );
                fields.insert("output_projection".into(), json!({}));
                fields.insert("output_schema".into(),json!({
                    "type":"object","additionalProperties":false,"required":["acknowledged","status"],
                    "properties":{"acknowledged":{"type":"boolean"},"status":{"type":"integer","minimum":200,"maximum":299}}
                }));
            }
        }
        Ok(Some(contract))
    }
}

pub(super) async fn read(
    mut response: reqwest::Response,
    limit: usize,
    contract: Option<&ResponseContract>,
) -> Result<(u16, Value)> {
    let status = response.status().as_u16();
    if !response.status().is_success() {
        return Err(ProviderStatus(status).into());
    }
    if let Some(contract) = contract {
        ensure!(
            contract.success_status.contains(&status),
            "unexpected provider status"
        );
        if contract.body == ResponseBody::Empty {
            // Content-Length can be absent. Require EOF, including for chunked responses.
            while let Some(chunk) = response.chunk().await? {
                ensure!(chunk.is_empty(), "expected empty provider response");
            }
            return Ok((status, json!({"acknowledged":true,"status":status})));
        }
    }
    Ok((status, bounded_json_with_limit(response, limit).await?))
}

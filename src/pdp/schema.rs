//! Map the adapter's validated operation shape into Cedar action context types.
//! Length, numeric range and enum checks stay in the operation parser.
use anyhow::{Context, Result, bail, ensure};
use cedar_policy::{PolicySet, Schema, ValidationMode, Validator};
use serde_json::{Value, json};

fn field_type(field: &Value, root: bool) -> Result<Value> {
    Ok(match field["type"].as_str() {
        Some("integer") => json!({"type":"Long"}),
        Some("boolean") => json!({"type":"Boolean"}),
        Some("string") => json!({"type":"String"}),
        Some("object") => {
            ensure!(
                field["additionalProperties"] == false,
                "open operation schema"
            );
            let mut attrs = json!({});
            let required = field["required"].as_array();
            let mut has_rows = false;
            for (name, child) in field["properties"]
                .as_object()
                .context("missing schema fields")?
            {
                if child["type"] == "array" {
                    let mandatory = required.is_some_and(|keys| keys.iter().any(|k| k == name));
                    let mut add = |key: String, mut ty: Value| -> Result<()> {
                        ensure!(
                            field["properties"].get(&key).is_none() && attrs.get(&key).is_none(),
                            "ambiguous collection fact"
                        );
                        ty["required"] = json!(mandatory);
                        attrs[key] = ty;
                        Ok(())
                    };
                    add(format!("{name}_count"), json!({"type":"Long"}))?;
                    let item = &child["items"];
                    ensure!(
                        item["type"] == "object" && item["additionalProperties"] == false,
                        "unsupported collection shape"
                    );
                    ensure!(
                        root && !has_rows && mandatory,
                        "expected one required top-level collection"
                    );
                    has_rows = true;
                    ensure!(
                        child["minItems"].as_u64().is_some_and(|n| n >= 1)
                            && child["maxItems"].as_u64().is_some_and(|n| n <= 1024),
                        "collection requires explicit nonempty bounds up to 1024"
                    );
                    let fields = item["properties"]
                        .as_object()
                        .context("missing collection fields")?;
                    ensure!(!fields.is_empty(), "empty collection record");
                    for (key, field) in fields {
                        ensure!(
                            item["required"]
                                .as_array()
                                .is_some_and(|keys| keys.iter().any(|k| k == key))
                                && matches!(
                                    field["type"].as_str(),
                                    Some("string" | "integer" | "boolean")
                                ),
                            "collection fields must be required scalars"
                        );
                    }
                    add(format!("{name}_item"), field_type(item, false)?)?;
                    add(format!("{name}_index"), json!({"type":"Long"}))?;
                    continue;
                }
                let mut ty = field_type(child, false)?;
                ty["required"] = json!(required.is_some_and(|keys| keys.iter().any(|k| k == name)));
                attrs[name] = ty;
            }
            json!({"type":"Record","attributes":attrs})
        }
        _ => bail!("operation requires explicit typed policy facts"),
    })
}

pub(crate) fn action_schema(operation: &str, input: &Value) -> Result<Schema> {
    // Cache one immutable schema per worker, comparing the entire operation
    // shape. A pack update cannot retrieve a schema by operation name alone.
    thread_local! {
        static LAST: std::cell::RefCell<Option<(String,Value,Schema)>> = const { std::cell::RefCell::new(None) };
    }
    LAST.with_borrow_mut(|last| {
        if let Some((op, shape, schema)) = last
            && op == operation
            && shape == input
        {
            return Ok(schema.clone());
        }
        let schema = actions([(operation, input)])?;
        *last = Some((operation.to_owned(), input.clone(), schema.clone()));
        Ok(schema)
    })
}

pub(crate) fn actions<'a>(specs: impl IntoIterator<Item = (&'a str, &'a Value)>) -> Result<Schema> {
    Schema::from_json_value(description(specs)?).context("invalid Cedar action schema")
}

pub(crate) fn description<'a>(
    specs: impl IntoIterator<Item = (&'a str, &'a Value)>,
) -> Result<Value> {
    let mut actions = json!({});
    let strings = json!({"type":"Set","element":{"type":"String"}});
    for (name, input) in specs {
        ensure!(input["type"] == "object", "expected object arguments");
        let args = field_type(input, true)?;
        actions[name] = json!({"appliesTo":{
            "principalTypes":["Agent"],"resourceTypes":["Grant"],
            "context":{"type":"Record","attributes":{
                "args":args,
                "cost":{"type":"Record","attributes":{"amount":{"type":"Long"},"unit":{"type":"String"}}},
                "caller_kid":{"type":"String"},"manifest_sha256":{"type":"String"},
                "wallet_scid":{"type":"String"},"app_origin":{"type":"String"},
                "now":{"type":"Extension","name":"datetime"},"approved_step_ups":strings,
                "wallet_labels":strings,"agent_labels":strings,
                "hour_utc":{"type":"Long"},"weekday_utc":{"type":"Long"},"phase":{"type":"String"}
            }}
        }});
    }
    Ok(json!({"":{
        "entityTypes":{
            "Agent":{},
            "Grant":{"shape":{"type":"Record","attributes":{
                "revoked":{"type":"Boolean"},"used_calls":{"type":"Long"},"budget_spent":{"type":"Long"},
                "limit_calls":{"required":false,"type":"Long"},"budget_max":{"required":false,"type":"Long"},"revision":{"type":"Long"},
                "expires_at":{"required":false,"type":"Extension","name":"datetime"}
            }}}
        },"actions":actions
    }}))
}

pub(crate) fn validate(schema: &Schema, set: &PolicySet) -> Result<()> {
    let result = Validator::new(schema.clone()).validate(set, ValidationMode::Strict);
    if let Some(e) = result.validation_errors().next() {
        return Err(anyhow::anyhow!(
            crate::policy::authoring::Diagnostic::cedar(e)
        ))
        .context("Cedar validation");
    }
    Ok(())
}
pub(crate) fn registry_schema(
    registry: &crate::providers::CapabilityRegistry,
) -> Result<cedar_policy::Schema> {
    let specs = registry.specs();
    actions(
        specs
            .iter()
            .map(|spec| (spec.operation.as_str(), &spec.input_schema)),
    )
}

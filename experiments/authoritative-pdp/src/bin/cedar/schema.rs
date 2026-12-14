use cedar_policy::{PolicySet, Schema, ValidationMode, Validator};
use serde_json::{Value, json};
use std::fs;

fn record(input: &Value) -> Value {
    assert_eq!(input["type"], "object");
    assert_eq!(input["additionalProperties"], false);
    let mut fields = json!({});
    for (key, field) in input["properties"].as_object().unwrap() {
        let kind = match field["type"].as_str().unwrap() {
            "string" => "String",
            "integer" => "Long",
            "boolean" => "Boolean",
            other => panic!("unsupported action field {key}: {other}"),
        };
        fields[key] = json!({"type":kind,"required":input["required"].as_array().unwrap().iter().any(|v|v==key)});
    }
    json!({"type":"Record","attributes":fields})
}

pub fn schema(op: &str, input: &Value) -> Schema {
    let strings = json!({"type":"Set","element":{"type":"String"}});
    Schema::from_json_value(json!({"":{
        "entityTypes":{
            "Agent":{},
            "Grant":{"shape":{"type":"Record","attributes":{
                "revoked":{"type":"Boolean"},"used_calls":{"type":"Long"},"budget_spent":{"type":"Long"}
            }}}
        },
        "actions":{(op):{"appliesTo":{
            "principalTypes":["Agent"],"resourceTypes":["Grant"],
            "context":{"type":"Record","attributes":{
                "args":record(input),"cost":{"type":"Record","attributes":{"amount":{"type":"Long"},"unit":{"type":"String"}}},
                "caller_kid":{"type":"String"},"manifest_sha256":{"type":"String"},
                "now":{"type":"Extension","name":"datetime"},"approved_step_ups":strings,
                "wallet_labels":strings,"agent_labels":strings
            }}
        }}}
    }})).unwrap()
}

pub fn validates(schema: &Schema, policies: &PolicySet) -> bool {
    Validator::new(schema.clone())
        .validate(policies, ValidationMode::Strict)
        .validation_passed()
}

fn check(op: &str, input: &Value) {
    let schema = schema(op, input);
    let check_field = |field: &str| {
        let literal = match input["properties"][field]["type"].as_str() {
            Some("integer") => "1",
            Some("boolean") => "true",
            _ => r#""sample""#,
        };
        let guard = if input["properties"].get(field).is_some()
            && !input["required"]
                .as_array()
                .unwrap()
                .iter()
                .any(|v| v == field)
        {
            format!("context.args has {field} && ")
        } else {
            String::new()
        };
        let text = format!(
            r#"permit(principal,action == Action::"{op}",resource) when {{ {guard}context.args.{field} == {literal} }};"#
        );
        validates(&schema, &text.parse().unwrap())
    };
    for field in input["properties"].as_object().unwrap().keys() {
        assert!(check_field(field));
    }
    assert!(!check_field("unknown_attribute"));
    println!("schema + field checks passed: {op}");
}

pub fn verify_adapters() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .find(|dir| dir.join("packs/slack").is_dir())
        .expect("Signet checkout");
    for pack in ["slack", "linear"] {
        let mut count = 0;
        for entry in fs::read_dir(root.join("packs").join(pack)).unwrap() {
            let path = entry.unwrap().path();
            if !path.ends_with("pack.json") && path.extension().is_some_and(|x| x == "json") {
                let m: Value = serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
                check(m["operation"].as_str().unwrap(), &m["input_schema"]);
                count += 1;
            }
        }
        assert!(count > 0);
    }
    // Read the literal in the real adapter without linking the wallet into the size probe.
    let source = include_str!("../../../../../src/providers/s3.rs");
    let literal = source
        .split_once("fn input_schema(")
        .unwrap()
        .1
        .split_once("json!(")
        .unwrap()
        .1
        .split_once(')')
        .unwrap()
        .0;
    check("s3.presign.get.v1", &serde_json::from_str(literal).unwrap());
}

pub(crate) mod document;
mod mcp;
#[cfg(feature = "import")]
pub use mcp::{open_session, rpc_result};
mod response;
mod schema;
use super::{
    AdapterMeta, BeforeDispatch, CapabilityAdapter, DispatchBounds, DispatchResult, EgressClient,
    EnforcementBoundary, ProviderStatus, RESPONSE_LIMIT, bounded_json_with_limit,
};
use crate::{custody::CustodyBackend, http_auth, identity};
use anyhow::{Context, Result, bail, ensure};
use async_trait::async_trait;
pub use response::{ResponseBody, ResponseContract};
use schema::{Schema, slug};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, BTreeSet};
use url::Url;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    version: u32,
    operation: String,
    description: Option<String>,
    provider: String,
    transport: String,
    signing_service: Option<String>,
    max_ttl_secs: Option<u64>,
    sample_arguments: Option<Value>,
    #[serde(default)]
    review_fields: Vec<String>,
    auth_scheme: String,
    origin: String,
    method: String,
    path_template: String,
    redirects: bool,
    supports_idempotency_key: bool,
    idempotency_header: Option<String>,
    budget_field: Option<String>,
    param_bindings: BTreeMap<String, Binding>,
    input_schema: Value,
    #[serde(default)]
    required_scope_fields: Vec<String>,
    budget_unit: Option<String>,
    target_ref_template: String,
    output_schema: Value,
    output_projection: BTreeMap<String, Projection>,
    preflight: Option<Preflight>,
    success_status: Option<u16>,
    tool: Option<String>,
    protocol_version: Option<String>,
    upstream_output_schema: Option<Value>,
    #[serde(default)]
    parse_text_json: bool,
    #[serde(default)]
    initialize_session: bool,
    #[serde(default)]
    discard_unlisted_upstream_fields: bool,
}
#[derive(Deserialize)]
#[serde(untagged, deny_unknown_fields)]
enum Projection {
    Field(String),
    List {
        pointer: String,
        max_items: usize,
        items: BTreeMap<String, String>,
    },
}

impl Projection {
    fn check(&self, schema: &Schema) -> Result<()> {
        match self {
            Self::Field(p) => {
                ptr(p)?;
            }
            Self::List {
                pointer,
                max_items,
                items,
            } => {
                if !pointer.is_empty() {
                    ptr(pointer)?;
                }
                let item = schema
                    .items
                    .as_ref()
                    .context("list projection requires array output")?;
                ensure!(
                    schema.kind == "array"
                        && (1..=1024).contains(max_items)
                        && schema.max_items == Some(*max_items)
                        && item.kind == "object"
                        && !items.is_empty()
                        && items.keys().eq(item.properties.keys()),
                    "invalid list projection"
                );
                for path in items.values() {
                    ptr(path)?;
                }
            }
        }
        Ok(())
    }

    fn apply(&self, raw: &Value) -> Result<Option<Value>> {
        match self {
            Self::Field(path) => Ok(raw.pointer(path).cloned()),
            Self::List {
                pointer,
                max_items,
                items,
            } => {
                let rows = raw
                    .pointer(pointer)
                    .and_then(Value::as_array)
                    .context("missing upstream array")?;
                ensure!(rows.len() <= *max_items, "upstream array exceeds bound");
                let mut result = Vec::with_capacity(rows.len());
                for row in rows {
                    ensure!(row.is_object(), "expected object in upstream array");
                    let fields = items
                        .iter()
                        .filter_map(|(name, path)| {
                            row.pointer(path).map(|v| (name.clone(), v.clone()))
                        })
                        .collect();
                    result.push(Value::Object(fields));
                }
                Ok(Some(Value::Array(result)))
            }
        }
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Binding {
    #[serde(rename = "in")]
    location: String,
    pointer: Option<String>,
    name: Option<String>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Preflight {
    method: String,
    path: String,
    assertions: Vec<Assertion>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Assertion {
    pointer: String,
    op: String,
    arg: Option<String>,
    target: Option<String>,
    add_arg: Option<String>,
}

pub struct DeclarativeAdapter {
    pub(crate) discovery_eligible: bool,
    m: Manifest,
    response: Option<ResponseContract>,
    input: Schema,
    target: Schema,
    scope_schema: Value,
    output: Schema,
    upstream: Option<Schema>,
    digest: String,
}

/// Render the inspection as a deterministic plain-language authority
/// summary. Same data as the JSON card — no judgment added, nothing omitted.
pub fn plain_summary(inspection: &Inspection) -> String {
    let upstream = &inspection.upstream;
    let mut lines = Vec::new();
    if upstream.transport == "sigv4_query" {
        lines.push(format!("Locally sign GET {} for service {} using the credential endpoint. The returned URL may work for up to {} seconds even after revocation.",upstream.path_template.as_deref().unwrap_or_default(),upstream.signing_service.as_deref().unwrap_or_default(),upstream.max_ttl_secs.unwrap_or_default()));
    } else if upstream.transport == "mcp_http" {
        let session = if upstream.initialize_session == Some(true) {
            "with session negotiation"
        } else {
            "stateless"
        };
        lines.push(format!(
            "You are authorizing: an MCP tool call \"{}\" at {}{} (MCP protocol {}, {}).",
            upstream.tool.clone().unwrap_or_default(),
            upstream.origin,
            upstream.path_template.clone().unwrap_or_default(),
            upstream.protocol_version.clone().unwrap_or_default(),
            session
        ));
    } else {
        lines.push(format!(
            "You are authorizing: {} {}{}.",
            upstream.method.clone().unwrap_or_default(),
            upstream.origin,
            upstream.path_template.clone().unwrap_or_default()
        ));
    }
    lines.push(format!(
        "Credential: {} — supplied by the wallet from sealed custody; it is never an argument.",
        match upstream.auth_scheme.as_str() {
            "bearer" => "a bearer token".to_owned(),
            "basic" => "an HTTP Basic credential".to_owned(),
            "header_key" => "an API key header".to_owned(),
            "oauth2" => "an OAuth 2.0 credential the wallet refreshes".to_owned(),
            other => other.to_owned(),
        }
    ));

    let describe = |input: &InspectInput| {
        let bounds = match input.kind.as_str() {
            "integer" => match (input.minimum, input.maximum) {
                (Some(min), Some(max)) => format!("between {min} and {max}"),
                (Some(min), None) => format!("at least {min}"),
                (None, Some(max)) => format!("at most {max}"),
                (None, None) => String::new(),
            },
            "string" => {
                if !input.choices.is_empty() {
                    let options: Vec<String> = input
                        .choices
                        .iter()
                        .map(|c| c.as_str().unwrap_or_default().to_owned())
                        .collect();
                    format!("one of: {}", options.join(", "))
                } else {
                    match (input.min_length, input.max_length) {
                        (Some(min), Some(max)) if min == max => {
                            format!("exactly {min} characters")
                        }
                        (Some(min), Some(max)) => format!("{min} to {max} characters"),
                        (Some(min), None) => format!("at least {min} characters"),
                        (None, Some(max)) => format!("up to {max} characters"),
                        (None, None) => String::new(),
                    }
                }
            }
            _ => String::new(),
        };
        let bounds = if let Some(schema) = &input.row_schema {
            format!(
                "{} to {} records, Cedar checks every {}_item",
                schema["minItems"], schema["maxItems"], input.name
            )
        } else if input.ascii_class.as_deref() == Some("relativePath") {
            format!("relative path of slash-separated slugs {bounds}")
                .trim_end()
                .to_string()
        } else {
            bounds
        };
        (
            input.name.clone(),
            bounds,
            destination_phrase(&input.destination),
            input.required,
        )
    };

    if inspection.bound_inputs.is_empty() {
        lines.push(
            "The grant pins no argument values — every argument the agent sends is within its authority.".to_owned(),
        );
    } else {
        let items: Vec<String> = inspection
            .bound_inputs
            .iter()
            .map(|input| {
                let (name, bounds, destination, _required) = describe(input);
                if bounds.is_empty() {
                    format!("- {name} — exactly the value pinned in the grant, sent as {destination}")
                } else {
                    format!("- {name} ({bounds}) — exactly the value pinned in the grant, sent as {destination}")
                }
            })
            .collect();
        lines.push(format!("The agent must send:\n{}", items.join("\n")));
    }

    if inspection.caller_chosen_inputs.is_empty() {
        lines.push(
            "The agent chooses nothing freely — every argument is pinned by the grant.".to_owned(),
        );
    } else {
        let items: Vec<String> = inspection
            .caller_chosen_inputs
            .iter()
            .map(|input| {
                let (name, bounds, destination, required) = describe(input);
                let required_note = if required { "" } else { " (optional)" };
                if bounds.is_empty() {
                    format!("- {name}{required_note} — the agent picks the value, sent as {destination}")
                } else {
                    format!(
                        "- {name}{required_note} ({bounds}) — the agent picks the value, sent as {destination}"
                    )
                }
            })
            .collect();
        lines.push(format!("The agent freely chooses:\n{}", items.join("\n")));
    }

    if let Some(preflight) = &inspection.grant_bounds.preflight {
        let assertions: Vec<String> = preflight
            .assertions
            .iter()
            .map(|a| {
                let pointer = a.pointer.trim_start_matches('/');
                match (a.op.as_str(), a.arg.as_ref(), a.target.as_ref(), a.add_arg.as_ref()) {
                    ("exact", Some(arg), _, _) => {
                        format!("\"{pointer}\" must equal the {arg} argument")
                    }
                    ("exact", _, Some(target), _) => {
                        format!("\"{pointer}\" must equal the grant's {target} value")
                    }
                    ("lte", _, Some(target), Some(add)) => format!(
                        "\"{pointer}\" plus the {add} argument must stay within the grant's {target}"
                    ),
                    ("lte", _, Some(target), _) => {
                        format!("\"{pointer}\" must stay within the grant's {target}")
                    }
                    ("lte", Some(arg), _, _) => {
                        format!("\"{pointer}\" must stay within the {arg} argument")
                    }
                    ("gte", Some(arg), _, _) => {
                        format!("\"{pointer}\" must reach at least the {arg} argument")
                    }
                    _ => format!("\"{pointer}\" is checked ({})", a.op),
                }
            })
            .collect();
        lines.push(format!(
            "Before the call, Signet first sends {} {} and asserts:\n{}",
            preflight.method,
            preflight.path,
            assertions.join("\n")
        ));
    }

    let mut outputs = Vec::new();
    for output in &inspection.disclosed_outputs {
        match output {
            InspectOutput::Field { label, .. } => outputs.push(label.clone()),
            InspectOutput::List {
                label,
                max_items,
                item_fields,
                ..
            } => outputs.push(format!(
                "{label} — at most {max_items} items, each disclosing {}",
                item_fields.keys().cloned().collect::<Vec<_>>().join(", ")
            )),
        }
    }
    if let Some(contract) = &upstream.response {
        let statuses = contract
            .success_status
            .iter()
            .map(u16::to_string)
            .collect::<Vec<_>>()
            .join(", ");
        match contract.body {
            ResponseBody::Empty => lines.push(format!("HTTP {statuses} requires an empty body. Signet returns only acknowledged and status. Verify the resulting state separately.")),
            ResponseBody::Json => lines.push(format!("HTTP {statuses} requires JSON.")),
        }
    }
    if !upstream.review_fields.is_empty() {
        lines.push(format!(
            "Signed approval review fields: {}.",
            upstream.review_fields.join(", ")
        ));
    }
    if upstream.transport == "sigv4_query" {
        lines.push(format!(
            "The wallet returns these fields locally: {}.",
            outputs.join(", ")
        ));
    } else if !outputs.is_empty() {
        lines.push(format!(
        "The provider response is filtered to only: {} — every other response field is discarded.",
        outputs.join(", ")
    ));
    }
    lines.push(format!(
        "This summary is computed from manifest digest {}; changing anything in the manifest changes the digest and requires new authorization.",
        inspection.manifest_sha256
    ));
    lines.join("\n")
}

fn destination_phrase(destination: &str) -> String {
    if let Some(name) = destination.strip_prefix("form:") {
        format!("form field \"{name}\"")
    } else if let Some(name) = destination.strip_prefix("query:") {
        format!("query parameter \"{name}\"")
    } else if let Some(name) = destination.strip_prefix("header:") {
        format!("header \"{name}\"")
    } else if let Some(pointer) = destination.strip_prefix("json_body:") {
        format!("the JSON body at \"{pointer}\"")
    } else if destination == "path" {
        "the URL path".to_owned()
    } else if destination.starts_with("preflight") {
        "the preflight check only (never sent with the call)".to_owned()
    } else {
        destination.to_owned()
    }
}

/// Deterministic authority summary rendered strictly from the pinned manifest
/// digest. Shown to owners before install and at grant approval so they can
/// see the upstream call, the bounds they may set, the inputs the caller
/// chooses freely, and exactly which upstream fields are disclosed.
#[derive(Serialize)]
pub struct Inspection {
    pub operation: String,
    pub provider: String,
    pub version: u32,
    pub manifest_sha256: String,
    pub upstream: InspectUpstream,
    pub grant_bounds: InspectBounds,
    pub caller_chosen_inputs: Vec<InspectInput>,
    pub bound_inputs: Vec<InspectInput>,
    pub disclosed_outputs: Vec<InspectOutput>,
    /// The plain-language rendering of this card (plain_summary).
    pub summary: String,
}

#[derive(Serialize)]
pub struct InspectUpstream {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signing_service: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_ttl_secs: Option<u64>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub review_fields: Vec<String>,
    pub transport: String,
    pub auth_scheme: String,
    pub origin: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub method: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path_template: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tool: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub protocol_version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub initialize_session: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub idempotency_header: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub success_status: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub response: Option<ResponseContract>,
}

#[derive(Serialize)]
pub struct InspectAssertion {
    pub pointer: String,
    pub op: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub arg: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub add_arg: Option<String>,
}

#[derive(Serialize)]
pub struct InspectPreflight {
    pub method: String,
    pub path: String,
    pub assertions: Vec<InspectAssertion>,
}

#[derive(Serialize)]
pub struct InspectBounds {
    pub required_scope_fields: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub budget_field: Option<String>,
    pub budget_unit: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub preflight: Option<InspectPreflight>,
}

#[derive(Serialize)]
pub struct InspectInput {
    pub name: String,
    pub kind: String,
    pub required: bool,
    pub destination: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ascii_class: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub row_schema: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub min_length: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_length: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub minimum: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub maximum: Option<i64>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub choices: Vec<Value>,
}

#[derive(Serialize)]
#[serde(untagged)]
pub enum InspectOutput {
    Field {
        label: String,
        upstream_pointer: String,
    },
    List {
        label: String,
        array_pointer: String,
        max_items: usize,
        item_fields: BTreeMap<String, String>,
    },
}

impl std::fmt::Debug for InspectOutput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        serde_json::to_string(self)
            .map(|s| f.write_str(&s))
            .unwrap_or_else(|_| f.write_str("<inspection output>"))
    }
}
fn scalar(value: &Value) -> Result<String> {
    match value {
        Value::String(s) => Ok(s.clone()),
        Value::Bool(_) | Value::Number(_) => Ok(value.to_string()),
        _ => bail!("expected scalar"),
    }
}
fn template(pattern: &str, mut value: impl FnMut(&str) -> Result<String>) -> Result<String> {
    let mut result = String::new();
    let mut rest = pattern;
    while let Some((literal, after)) = rest.split_once('{') {
        ensure!(!literal.contains('}'), "invalid template");
        result.push_str(literal);
        let (key, tail) = after.split_once('}').context("unclosed template")?;
        ensure!(slug(key), "invalid binding");
        result.push_str(&value(key)?);
        rest = tail;
    }
    ensure!(!rest.contains('}'), "invalid template");
    result.push_str(rest);
    Ok(result)
}
// A multi-segment binding owns the complete suffix. Never let a value
// change the interpretation of adjacent route parameters.
fn path(
    pattern: &str,
    input: Option<&Schema>,
    mut arg: impl FnMut(&str) -> Result<String>,
) -> Result<String> {
    let p = template(pattern, |key| {
        let s = arg(key)?;
        if input
            .and_then(|schema| schema.properties.get(key))
            .and_then(|field| field.ascii_class.as_deref())
            == Some("relativePath")
        {
            let suffix = format!("/{{{key}}}");
            ensure!(
                pattern.ends_with(&suffix)
                    && pattern.matches(&format!("{{{key}}}")).count() == 1
                    && schema::relative_path(&s),
                "invalid relative path binding"
            );
        } else {
            ensure!(slug(&s), "invalid path argument");
        }
        Ok(s)
    })?;
    ensure!(
        p == "/" || p.strip_prefix('/').is_some_and(|p| p.split('/').all(slug)),
        "invalid API path"
    );
    Ok(p)
}
/// Check the same route shape the executor will construct, before an author adds policy.
#[cfg(feature = "import")]
pub fn source_path_shape(pattern: &str) -> Result<String> {
    path(pattern, None, |_| Ok("segment".into()))?;
    template(pattern, |_| Ok("{}".into()))
}
// Preflight caps constrain upstream state plus the proposed increment. Their
// type comes from the operation, never from a second manifest policy schema.
fn preflight_caps(m: &Manifest) -> impl Iterator<Item = (&str, &str)> {
    m.preflight
        .iter()
        .flat_map(|f| &f.assertions)
        .filter_map(|a| {
            if a.op != "lte" {
                return None;
            }
            Some((a.target.as_deref()?, a.add_arg.as_deref()?))
        })
}

fn scope_schema(m: &Manifest) -> Result<Value> {
    let mut scope = m.input_schema.clone();
    let required = m.input_schema["required"].as_array();
    let mut pins = BTreeSet::new();
    for field in &m.required_scope_fields {
        ensure!(
            pins.insert(field)
                && required.is_some_and(|r| r.iter().any(|v| v == field))
                && matches!(
                    m.input_schema["properties"][field]["type"].as_str(),
                    Some("integer" | "boolean" | "string")
                ),
            "invalid required scope field"
        );
    }
    let mut fields = m.required_scope_fields.clone();
    for (bound, arg) in preflight_caps(m) {
        ensure!(
            m.budget_field.as_deref() == Some(arg)
                && bound == format!("max_{arg}")
                && scope["properties"].get(bound).is_none()
                && m.input_schema["properties"][arg]["type"] == "integer",
            "invalid preflight cap"
        );
        scope["properties"][bound] = m.input_schema["properties"][arg].clone();
        fields.push(bound.to_owned());
    }
    scope["properties"]
        .as_object_mut()
        .context("missing properties")?
        .retain(|_, field| {
            matches!(
                field["type"].as_str(),
                Some("string" | "integer" | "boolean")
            )
        });
    scope["required"] = json!(fields);
    Ok(scope)
}

pub(crate) fn parse_schema(v: &Value) -> Result<Schema> {
    let s: Schema = serde_json::from_value(v.clone())?;
    s.check()?;
    ensure!(s.kind == "object", "root schema must be object");
    Ok(s)
}
fn ptr(raw: &str) -> Result<Vec<&str>> {
    let keys = raw
        .strip_prefix('/')
        .context("expected JSON pointer")?
        .split('/')
        .collect::<Vec<_>>();
    ensure!(keys.iter().all(|k| slug(k)), "unsupported JSON pointer");
    Ok(keys)
}
fn set_pointer(root: &mut Map<String, Value>, pointer: &str, v: Value) -> Result<()> {
    let keys = ptr(pointer)?;
    let mut obj = root;
    for k in &keys[..keys.len() - 1] {
        obj = obj
            .entry(k.to_string())
            .or_insert_with(|| json!({}))
            .as_object_mut()
            .context("overlapping bindings")?;
    }
    ensure!(
        obj.insert(keys.last().unwrap().to_string(), v).is_none(),
        "duplicate binding"
    );
    Ok(())
}
impl DeclarativeAdapter {
    pub fn parse(raw: &[u8]) -> Result<Self> {
        ensure!(raw.len() <= 128 * 1024, "manifest too large");
        let document::Document(mut doc) = serde_json::from_slice::<document::Document>(raw)?;
        let digest = identity::sha256_hex(&serde_json_canonicalizer::to_vec(&doc)?);
        let discovery_eligible = crate::packs::portable_literals(&doc);
        let response = ResponseContract::extract(&mut doc)?;
        let m: Manifest = serde_json::from_value(doc)?;
        ensure!(
            m.description
                .as_deref()
                .is_none_or(crate::discovery::safe_description),
            "invalid operation description"
        );
        ensure!(
            m.version == 1
                && slug(&m.operation)
                && !m.operation.starts_with("signet.")
                && slug(&m.provider)
                && !m.redirects,
            "invalid manifest"
        );
        let signed = m.transport == "sigv4_query";
        if signed {
            ensure!(
                m.auth_scheme == "sigv4"
                    && m.origin == "credential"
                    && m.method == "GET"
                    && m.signing_service.as_deref().is_some_and(slug)
                    && matches!(m.max_ttl_secs, Some(1..=60))
                    && m.preflight.is_none()
                    && m.success_status.is_none()
                    && !m.supports_idempotency_key
                    && m.budget_field.is_none()
                    && response.is_none()
                    && m.param_bindings.values().all(|v| v.location == "path")
                    && m.output_projection
                        .iter()
                        .all(|(k, v)| matches!(v,Projection::Field(ptr) if ptr==&format!("/{k}"))),
                "invalid signed URL contract"
            );
        } else {
            http_auth::origin(&m.origin)?;
            ensure!(
                m.signing_service.is_none()
                    && m.max_ttl_secs.is_none()
                    && matches!(
                        m.auth_scheme.as_str(),
                        "bearer" | "basic" | "header_key" | "oauth2"
                    ),
                "invalid auth scheme"
            );
        }
        let input = parse_schema(&m.input_schema)?;
        if signed {
            ensure!(
                input
                    .properties
                    .keys()
                    .all(|k| m.required_scope_fields.contains(k)),
                "every signed path field must be pinned"
            );
        }
        if let Some(sample) = &m.sample_arguments {
            input.validate(sample)?;
        }
        ensure!(
            m.review_fields.iter().all(|k| input.required.contains(k)
                && (m.required_scope_fields.contains(k)
                    || m.budget_field.as_ref() == Some(k)
                    || m.target_ref_template.contains(&format!("{{{k}}}")))
                && input
                    .properties
                    .get(k)
                    .is_some_and(|field| field.kind == "integer"
                        || (field.kind == "string"
                            && matches!(
                                field.ascii_class.as_deref(),
                                Some("slug" | "relativePath")
                            )))),
            "review fields must be required identifiers or budget values"
        );
        let scope_schema = scope_schema(&m)?;
        let target = parse_schema(&scope_schema)?;
        crate::pdp::schema::action_schema(&m.operation, &m.input_schema)?;
        let output = parse_schema(&m.output_schema)?;
        let upstream = m
            .upstream_output_schema
            .as_ref()
            .map(parse_schema)
            .transpose()?;
        let is_mcp = m.transport == "mcp_http";
        ensure!(
            signed || is_mcp || m.transport == "http",
            "invalid transport"
        );
        ensure!(
            matches!(
                m.method.as_str(),
                "GET" | "POST" | "PUT" | "PATCH" | "DELETE"
            ),
            "invalid HTTP method"
        );
        ensure!(
            m.success_status.is_none_or(|s| (200..300).contains(&s)),
            "invalid success status"
        );
        ensure!(
            m.supports_idempotency_key == m.idempotency_header.is_some(),
            "idempotency header required"
        );
        if let Some(h) = &m.idempotency_header {
            http_auth::header(h)?;
        }
        let mut bound = BTreeSet::new();
        path(&m.path_template, Some(&input), |k| {
            bound.insert(k.to_string());
            Ok("value".into())
        })?;
        if is_mcp {
            ensure!(
                m.method == "POST"
                    && bound.is_empty()
                    && m.param_bindings.is_empty()
                    && m.tool.as_deref().is_some_and(slug)
                    && matches!(
                        m.protocol_version.as_deref(),
                        Some("2025-03-26" | "2025-06-18" | "2025-11-25" | "2026-07-28")
                    )
                    && (!m.initialize_session
                        || matches!(
                            m.protocol_version.as_deref(),
                            // Servers on these revisions negotiate Streamable
                            // HTTP sessions; 2026-07-28 is stateless.
                            Some("2025-03-26") | Some("2025-06-18") | Some("2025-11-25")
                        ))
                    && upstream.is_some()
                    && m.preflight.is_none(),
                "invalid pinned MCP tool"
            );
        } else {
            ensure!(
                m.tool.is_none()
                    && upstream.is_none()
                    && m.protocol_version.is_none()
                    && !m.parse_text_json
                    && !m.initialize_session
                    && !m.discard_unlisted_upstream_fields,
                "unexpected MCP fields"
            );
            ensure!(
                m.param_bindings.len() == input.properties.len(),
                "unbound input"
            );
            let mut destinations = BTreeSet::new();
            let mut body = Map::new();
            let mut seen_form = false;
            for (k, b) in &m.param_bindings {
                ensure!(
                    input.properties.contains_key(k) && (b.location == "path") == bound.contains(k),
                    "binding mismatch"
                );
                ensure!(
                    input.properties[k].kind != "array" || b.location == "json_body",
                    "record collection requires a JSON body binding"
                );
                let name = b.name.as_deref().unwrap_or(k);
                ensure!(
                    destinations.insert((
                        b.location.clone(),
                        if b.location == "json_body" {
                            b.pointer.clone().context("JSON pointer required")?
                        } else {
                            name.to_ascii_lowercase()
                        }
                    )),
                    "duplicate binding"
                );
                match b.location.as_str() {
                    "path" => ensure!(input.required.contains(k), "path argument must be required"),
                    "preflight" => ensure!(
                        m.preflight.as_ref().is_some_and(|p| p
                            .assertions
                            .iter()
                            .any(|a| a.arg.as_ref() == Some(k))),
                        "unchecked preflight-only input"
                    ),
                    "query" => ensure!(slug(name), "invalid query binding"),
                    "header" => {
                        let h = http_auth::header(name)?;
                        ensure!(
                            matches!(
                                h.as_str(),
                                "if-match"
                                    | "if-none-match"
                                    | "accept-language"
                                    | "if-modified-since"
                                    | "if-unmodified-since"
                            ),
                            "unsupported argument header"
                        );
                        ensure!(
                            m.idempotency_header
                                .as_ref()
                                .is_none_or(|x| !x.eq_ignore_ascii_case(h.as_str())),
                            "idempotency header collision"
                        );
                    }
                    "json_body" => {
                        set_pointer(&mut body, b.pointer.as_deref().unwrap(), Value::Null)?
                    }
                    "form" => {
                        ensure!(slug(name), "invalid form binding");
                        seen_form = true
                    }
                    _ => bail!("unknown binding location"),
                }
            }
            ensure!(
                bound.iter().all(|k| m.param_bindings.contains_key(k))
                    && (body.is_empty() || !seen_form)
                    && (m.method != "GET" || (body.is_empty() && !seen_form)),
                "invalid request bindings"
            );
        }
        ensure!(
            m.budget_field.is_some() == m.budget_unit.is_some()
                && m.budget_unit.as_deref().is_none_or(crate::pdp::label_token),
            "budget_field must be paired with a budget_unit"
        );
        if let Some(k) = &m.budget_field {
            ensure!(
                input.required.contains(k) && input.properties[k].kind == "integer",
                "invalid budget field"
            );
        }
        template(&m.target_ref_template, |k| {
            ensure!(target.properties.contains_key(k), "unknown audit field");
            Ok("x".into())
        })?;
        ensure!(
            m.target_ref_template.len() <= 256
                && !m.target_ref_template.chars().any(char::is_control),
            "invalid target reference"
        );
        if !response
            .as_ref()
            .is_some_and(|r| r.body == ResponseBody::Empty)
        {
            ensure!(
                !m.output_projection.is_empty()
                    && m.output_projection.keys().eq(output.properties.keys()),
                "projection does not cover output schema"
            );
            for (field, projection) in &m.output_projection {
                projection.check(&output.properties[field])?;
            }
        }
        if let Some(f) = &m.preflight {
            ensure!(
                f.method == "GET" && !f.assertions.is_empty(),
                "invalid read-only preflight"
            );
            path(&f.path, Some(&input), |k| {
                ensure!(
                    input.properties.contains_key(k),
                    "unknown preflight binding"
                );
                Ok("x".into())
            })?;
            for a in &f.assertions {
                ptr(&a.pointer)?;
                ensure!(
                    matches!(a.op.as_str(), "exact" | "lte" | "gte")
                        && a.arg.is_some() != a.target.is_some()
                        && a.arg
                            .as_ref()
                            .is_none_or(|k| input.properties.contains_key(k))
                        && a.target
                            .as_ref()
                            .is_none_or(|k| target.properties.contains_key(k))
                        && a.add_arg
                            .as_ref()
                            .is_none_or(|k| input.properties.contains_key(k)),
                    "invalid preflight assertion"
                );
            }
        }
        Ok(Self {
            discovery_eligible,
            response,
            m,
            input,
            scope_schema,
            target,
            output,
            upstream,
            digest,
        })
    }
    pub fn version(&self) -> u32 {
        self.m.version
    }
    /// Deterministic authority summary for owner inspection. Computed purely
    /// from the parsed manifest behind `manifest_sha256`.
    pub fn inspection(&self) -> Inspection {
        let bounded: BTreeSet<&str> = self
            .m
            .required_scope_fields
            .iter()
            .map(String::as_str)
            .collect();
        let input_view = |name: &str, s: &Schema| InspectInput {
            name: name.to_owned(),
            kind: s.kind.clone(),
            required: self.input.required.iter().any(|r| r == name),
            destination: if self.m.transport == "mcp_http" {
                "mcp tool argument".to_owned()
            } else {
                match self.m.param_bindings.get(name) {
                    Some(b) => match b.location.as_str() {
                        "query" => format!("query:{}", b.name.as_deref().unwrap_or(name)),
                        "header" => format!("header:{}", b.name.as_deref().unwrap_or(name)),
                        "form" => format!("form:{}", b.name.as_deref().unwrap_or(name)),
                        "json_body" => {
                            format!("json_body:{}", b.pointer.as_deref().unwrap_or(""))
                        }
                        "preflight" => "preflight check (validated, not sent)".to_owned(),
                        other => other.to_owned(),
                    },
                    None => "unused".to_owned(),
                }
            },
            ascii_class: s.ascii_class.clone(),
            row_schema: (s.kind == "array")
                .then(|| self.m.input_schema["properties"][name].clone()),
            min_length: s.min_length,
            max_length: s.max_length,
            minimum: s.minimum,
            maximum: s.maximum,
            choices: s.choices.clone().unwrap_or_default(),
        };
        let caller_chosen_inputs = self
            .input
            .properties
            .iter()
            .filter(|(k, _)| !bounded.contains(k.as_str()))
            .map(|(k, s)| input_view(k, s))
            .collect();
        let bound_inputs = self
            .input
            .properties
            .iter()
            .filter(|(k, _)| bounded.contains(k.as_str()))
            .map(|(k, s)| input_view(k, s))
            .collect();
        let upstream = InspectUpstream {
            signing_service: self.m.signing_service.clone(),
            max_ttl_secs: self.m.max_ttl_secs,
            review_fields: self.m.review_fields.clone(),
            transport: self.m.transport.clone(),
            auth_scheme: self.m.auth_scheme.clone(),
            origin: self.m.origin.clone(),
            method: Some(self.m.method.clone()),
            path_template: Some(self.m.path_template.clone()),
            tool: self.m.tool.clone(),
            protocol_version: self.m.protocol_version.clone(),
            initialize_session: self
                .m
                .initialize_session
                .then_some(self.m.initialize_session),
            idempotency_header: self.m.idempotency_header.clone(),
            success_status: self.m.success_status,
            response: self.response.clone(),
        };
        let preflight = self.m.preflight.as_ref().map(|p| InspectPreflight {
            method: p.method.clone(),
            path: p.path.clone(),
            assertions: p
                .assertions
                .iter()
                .map(|a| InspectAssertion {
                    pointer: a.pointer.clone(),
                    op: a.op.clone(),
                    arg: a.arg.clone(),
                    target: a.target.clone(),
                    add_arg: a.add_arg.clone(),
                })
                .collect(),
        });
        let disclosed_outputs = self
            .m
            .output_projection
            .iter()
            .map(|(label, p)| match p {
                Projection::Field(ptr) => InspectOutput::Field {
                    label: label.clone(),
                    upstream_pointer: ptr.clone(),
                },
                Projection::List {
                    pointer,
                    max_items,
                    items,
                } => InspectOutput::List {
                    label: label.clone(),
                    array_pointer: pointer.clone(),
                    max_items: *max_items,
                    item_fields: items.clone(),
                },
            })
            .collect();
        let mut inspection = Inspection {
            operation: self.m.operation.clone(),
            provider: self.m.provider.clone(),
            version: self.m.version,
            manifest_sha256: self.digest.clone(),
            upstream,
            grant_bounds: InspectBounds {
                required_scope_fields: self.m.required_scope_fields.clone(),
                budget_field: self.m.budget_field.clone(),
                budget_unit: self.m.budget_unit.clone(),
                preflight,
            },
            caller_chosen_inputs,
            bound_inputs,
            disclosed_outputs,
            summary: String::new(),
        };
        inspection.summary = plain_summary(&inspection);
        inspection
    }
    fn url(&self, pattern: &str, args: &Value) -> Result<Url> {
        let p = path(pattern, Some(&self.input), |k| {
            scalar(args.get(k).context("missing path argument")?)
        })?;
        let url = http_auth::origin(&self.m.origin)?.join(&p)?;
        ensure!(url.path() == p, "path changed during URL construction");
        Ok(url)
    }
    fn project(&self, raw: &Value) -> Result<Value> {
        let mut out = Map::new();
        for (k, p) in &self.m.output_projection {
            if let Some(v) = p.apply(raw)? {
                out.insert(k.clone(), v);
            }
        }
        let projected = Value::Object(out);
        self.output.validate(&projected)?;
        Ok(projected)
    }
    async fn authenticated_request(
        &self,
        req: reqwest::RequestBuilder,
        c: &dyn CustodyBackend,
        e: &EgressClient,
        h: &str,
    ) -> Result<reqwest::Request> {
        let mut req = req.header("User-Agent", "signet").build()?;
        c.inject_http_auth(h, &self.m.provider, &self.m.auth_scheme, &mut req, e)
            .await?;
        Ok(req)
    }
    async fn prepare(
        &self,
        c: &dyn CustodyBackend,
        e: &EgressClient,
        h: &str,
        idem: Option<&str>,
        target: &Value,
        args: &Value,
    ) -> Result<(reqwest::Request, String)> {
        self.validate_args(args)?;
        if let Some(f) = &self.m.preflight {
            let lookup = self
                .authenticated_request(e.client().get(self.url(&f.path, args)?), c, e, h)
                .await?;
            let (_, doc) =
                response::read(e.send_preflight(lookup).await?, RESPONSE_LIMIT, None).await?;
            for a in &f.assertions {
                let observed = doc.pointer(&a.pointer).context("missing preflight field")?;
                let limit = a
                    .arg
                    .as_ref()
                    .and_then(|k| args.get(k))
                    .or_else(|| a.target.as_ref().and_then(|k| target.get(k)))
                    .context("missing assertion bound")?;
                let ok = if a.op == "exact" && a.add_arg.is_none() {
                    observed == limit
                } else {
                    let add = match &a.add_arg {
                        Some(k) => args[k].as_i64().context("invalid preflight addition")?,
                        None => 0,
                    };
                    let n = observed
                        .as_i64()
                        .and_then(|x| x.checked_add(add))
                        .context("invalid preflight amount")?;
                    let bound = limit.as_i64().context("invalid preflight limit")?;
                    match a.op.as_str() {
                        "lte" => n <= bound,
                        "gte" => n >= bound,
                        _ => n == bound,
                    }
                };
                if !ok {
                    return Err(ProviderStatus(409).into());
                }
            }
        }
        let mut url = self.url(&self.m.path_template, args)?;
        let mut body = Map::new();
        let mut form = Vec::new();
        let mut headers = reqwest::header::HeaderMap::new();
        for (k, b) in &self.m.param_bindings {
            let Some(v) = args.get(k) else { continue };
            let n = b.name.as_deref().unwrap_or(k);
            match b.location.as_str() {
                "path" | "preflight" => {}
                "query" => {
                    url.query_pairs_mut().append_pair(n, &scalar(v)?);
                }
                "json_body" => set_pointer(&mut body, b.pointer.as_deref().unwrap(), v.clone())?,
                "form" => form.push((n.to_string(), scalar(v)?)),
                "header" => {
                    headers.insert(http_auth::header(n)?, scalar(v)?.parse()?);
                }
                _ => bail!("unknown binding"),
            }
        }
        if let Some(n) = &self.m.idempotency_header {
            headers.insert(
                http_auth::header(n)?,
                idem.context("missing idempotency key")?.parse()?,
            );
        }
        let mut req = e
            .client()
            .request(self.m.method.parse()?, url)
            .headers(headers);
        let id = identity::nonce();
        if self.m.transport == "mcp_http" {
            req=req.header("MCP-Protocol-Version",self.m.protocol_version.as_ref().unwrap()).header("Accept","application/json, text/event-stream").json(&json!({"jsonrpc":"2.0","id":id,"method":"tools/call","params":{"name":self.m.tool,"arguments":args}}));
        } else if !body.is_empty() {
            req = req.json(&body);
        } else if !form.is_empty() {
            req = req
                .header("Content-Type", "application/x-www-form-urlencoded")
                .body(
                    form_urlencoded::Serializer::new(String::new())
                        .extend_pairs(form)
                        .finish(),
                );
        }
        Ok((self.authenticated_request(req, c, e, h).await?, id))
    }
}
#[async_trait]
impl CapabilityAdapter for DeclarativeAdapter {
    fn discovery_eligible(&self) -> bool {
        self.discovery_eligible
    }
    fn manifest_digest(&self) -> Option<&str> {
        Some(&self.digest)
    }
    fn inspection(&self) -> Option<Inspection> {
        Some(self.inspection())
    }
    fn operation(&self) -> &str {
        &self.m.operation
    }
    fn provider_kind(&self) -> &str {
        &self.m.provider
    }
    fn description(&self) -> &str {
        self.m.description.as_deref().unwrap_or(&self.m.operation)
    }
    fn input_schema(&self) -> Value {
        self.m.input_schema.clone()
    }
    fn grant_target_schema(&self) -> Value {
        self.scope_schema.clone()
    }
    fn output_schema(&self) -> Value {
        self.m.output_schema.clone()
    }
    fn meta(&self) -> AdapterMeta {
        AdapterMeta {
            boundary: self
                .m
                .max_ttl_secs
                .map_or(EnforcementBoundary::WalletExecuted, |max_ttl_secs| {
                    EnforcementBoundary::TargetEnforced { max_ttl_secs }
                }),
            supports_idempotency_key: self.m.supports_idempotency_key,
            budget_field: self.m.budget_field.clone(),
        }
    }
    fn validate_args(&self, v: &Value) -> Result<()> {
        self.input.validate(v)
    }
    fn validate_grant_target(&self, v: &Value) -> Result<()> {
        self.target.validate(v)
    }
    fn summarize_args(&self, v: &Value) -> Result<Value> {
        self.validate_args(v)?;
        Ok(json!({"operation":self.operation(),"args":v}))
    }
    fn audit_target(&self, v: &Value) -> Option<String> {
        template(&self.m.target_ref_template, |k| {
            let s = scalar(v.get(k).context("missing target")?)?;
            ensure!(
                slug(&s)
                    || (self.m.input_schema["properties"][k]["asciiClass"] == "relativePath"
                        && schema::relative_path(&s)),
                "unsafe audit value"
            );
            Ok(s)
        })
        .ok()
    }
    fn audit_execution_target(&self, args: &Value) -> Option<String> {
        self.validate_args(args).ok()?;
        self.audit_target(args)
    }
    fn money_metadata(&self) -> Value {
        match self.m.budget_unit.as_deref() {
            Some("USD_CENTS") => {
                serde_json::json!({"unit":"USD_CENTS","currency":"USD","digits":2})
            }
            _ => Value::Null,
        }
    }
    fn budget_unit(&self, _: &Value) -> Result<String> {
        Ok(self.m.budget_unit.clone().unwrap_or_else(|| "calls".into()))
    }
    fn sample_arguments(&self) -> Option<Value> {
        self.m.sample_arguments.clone()
    }
    fn review_args(&self, args: &Value) -> Option<Value> {
        if self.m.review_fields.is_empty() || !crate::discovery::disclosable(self) {
            return None;
        }
        self.validate_args(args).ok()?;
        let mut summary = json!({});
        for field in &self.m.review_fields {
            summary[field] = args[field].clone();
        }
        Some(summary)
    }

    fn invocation_target(&self, args: &Value) -> Result<Value> {
        self.validate_args(args)?;
        let mut target = Map::new();
        for key in &self.m.required_scope_fields {
            target.insert(key.clone(), args[key].clone());
        }
        for (bound, arg) in preflight_caps(&self.m) {
            target.insert(bound.to_string(), args[arg].clone());
        }
        let value = Value::Object(target);
        self.validate_grant_target(&value)?;
        Ok(value)
    }
    fn validate_approval_target(&self, requested: &Value, approved: &Value) -> Result<()> {
        self.validate_grant_target(requested)?;
        self.validate_grant_target(approved)?;
        for (key, value) in requested.as_object().context("expected scope")? {
            let next = approved.get(key).context("cannot remove scope")?;
            if preflight_caps(&self.m).any(|(cap, _)| cap == key) {
                ensure!(
                    next.as_i64().context("invalid cap")?
                        <= value.as_i64().context("invalid cap")?,
                    "cannot increase cap"
                );
            } else {
                ensure!(next == value, "cannot change requested target");
            }
        }
        Ok(())
    }
    async fn execute(
        &self,
        c: &dyn CustodyBackend,
        e: &EgressClient,
        h: &str,
        idem: Option<&str>,
        target: &Value,
        args: &Value,
        bounds: DispatchBounds,
    ) -> Result<DispatchResult> {
        if let (Some(service), Some(limit)) = (&self.m.signing_service, self.m.max_ttl_secs) {
            self.validate_args(args)?;
            ensure!(target == args, "signed path differs from grant");
            let resource = path(&self.m.path_template, Some(&self.input), |k| {
                scalar(&args[k])
            })?;
            let cap = c
                .presign_get(
                    h,
                    &self.m.provider,
                    service,
                    &resource,
                    bounds.remaining_seconds.min(limit),
                    e.permit()?,
                )
                .await
                .context(BeforeDispatch("artifact_not_issued"))?;
            let payload=self.project(&json!({"method":cap.method,"presigned_url":cap.url,"ttl_seconds":cap.ttl_seconds,"expires_at":cap.expires_at}))?;
            return Ok(DispatchResult {
                payload,
                provider_status: None,
                artifact_expires_at: Some(cap.expires_at),
            });
        }
        let (req, id) = self
            .prepare(c, e, h, idem, target, args)
            .await
            .context(BeforeDispatch("pre_dispatch_failure"))?;
        let (status, mut raw) = if self.m.initialize_session {
            self.call_with_session(c, e, h, req, &id, bounds.max_response_bytes)
                .await?
        } else {
            response::read(
                e.send(req).await?,
                bounds.max_response_bytes,
                self.response.as_ref(),
            )
            .await?
        };
        ensure!(
            self.m.success_status.is_none_or(|s| s == status),
            "unexpected provider status"
        );
        if self.m.transport == "mcp_http" {
            ensure!(
                raw["jsonrpc"] == "2.0" && raw["id"] == id && raw.get("error").is_none(),
                "invalid upstream RPC result"
            );
            let r = raw.get_mut("result").context("missing tool result")?;
            ensure!(
                r.get("isError").is_none_or(|v| v == false),
                "upstream_tool_error"
            );
            let blocks = r
                .get("content")
                .map(|v| v.as_array().context("invalid tool content"))
                .transpose()?;
            ensure!(
                blocks.is_none_or(|a| a.iter().all(|b| b["type"] == "text")),
                "unsupported tool content"
            );
            raw = if let Some(v) = r.get("structuredContent") {
                v.clone()
            } else {
                let a = blocks.context("missing structured result")?;
                ensure!(
                    self.m.parse_text_json && a.len() == 1,
                    "missing structured result"
                );
                serde_json::from_str(a[0]["text"].as_str().context("invalid text result")?)
                    .context("invalid tool JSON")?
            };
            let upstream = self.upstream.as_ref().unwrap();
            if self.m.discard_unlisted_upstream_fields {
                raw.as_object_mut()
                    .context("expected tool result object")?
                    .retain(|key, _| upstream.properties.contains_key(key));
            }
            upstream.validate(&raw)?;
        }
        Ok(DispatchResult {
            payload: if self
                .response
                .as_ref()
                .is_some_and(|r| r.body == ResponseBody::Empty)
            {
                self.output.validate(&raw)?;
                raw
            } else {
                self.project(&raw)?
            },
            provider_status: Some(status),
            artifact_expires_at: None,
        })
    }
}

#[cfg(test)]
mod array_projection_tests {
    use super::*;
    #[test]
    fn returns_only_reviewed_fields_per_item_and_enforces_bounds() -> Result<()> {
        let mut m: Value = serde_json::from_str(include_str!(
            "../../../tests/fixtures/packs/github/github.issue.read.v1.json"
        ))?;
        m["output_schema"] = json!({"type":"object","additionalProperties":false,"required":["rows"],"properties":{
            "rows":{"type":"array","maxItems":2,"items":{"type":"object","additionalProperties":false,"required":["id"],"properties":{"id":{"type":"integer"}}}}}});
        m["output_projection"] =
            json!({"rows":{"pointer":"/results","max_items":2,"items":{"id":"/id"}}});
        let a = DeclarativeAdapter::parse(&serde_json::to_vec(&m)?)?;
        assert_eq!(
            a.project(&json!({"results":[{"id":1,"email":"private"},{"id":2,"email":"private"}]}))?,
            json!({"rows":[{"id":1},{"id":2}]})
        );
        for bad in [
            json!({}),
            json!({"results":{}}),
            json!({"results":[{ "email":"private"}]}),
            json!({"results":[{"id":"1"}]}),
            json!({"results":[{"id":1},{"id":2},{"id":3}]}),
        ] {
            assert!(a.project(&bad).is_err());
        }
        m["output_projection"]["rows"]["max_items"] = json!(3);
        assert!(DeclarativeAdapter::parse(&serde_json::to_vec(&m)?).is_err());
        Ok(())
    }
}

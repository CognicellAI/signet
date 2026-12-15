//! The deliberately small, closed JSON Schema dialect accepted by the executor.
use anyhow::{Context, Result, bail, ensure};
use serde::Deserialize;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Deserialize, Clone)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Schema {
    #[serde(rename = "type")]
    pub kind: String,
    pub description: Option<String>,
    #[serde(default)]
    pub properties: BTreeMap<String, Schema>,
    #[serde(default)]
    pub required: Vec<String>,
    pub additional_properties: Option<bool>,
    #[serde(rename = "enum")]
    pub choices: Option<Vec<Value>>,
    pub minimum: Option<i64>,
    pub maximum: Option<i64>,
    pub min_length: Option<usize>,
    pub max_length: Option<usize>,
    pub ascii_class: Option<String>,
    pub items: Option<Box<Schema>>,
    pub max_items: Option<usize>,
    pub min_items: Option<usize>,
}

pub fn slug(s: &str) -> bool {
    !s.is_empty()
        && s != "."
        && s != ".."
        && s.len() <= 256
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
}
pub(super) fn relative_path(value: &str) -> bool {
    value.len() <= 4096 && value.split('/').all(slug)
}
impl Schema {
    pub fn check(&self) -> Result<()> {
        ensure!(
            self.description
                .as_deref()
                .is_none_or(crate::discovery::safe_description),
            "invalid schema description"
        );
        ensure!(
            self.kind == "object"
                || (self.properties.is_empty()
                    && self.required.is_empty()
                    && self.additional_properties.is_none()),
            "unexpected object keyword"
        );
        ensure!(
            self.kind == "array"
                || (self.items.is_none() && self.min_items.is_none() && self.max_items.is_none()),
            "unexpected array keyword"
        );
        ensure!(
            self.kind == "integer" || (self.minimum.is_none() && self.maximum.is_none()),
            "unexpected integer keyword"
        );
        ensure!(
            self.kind == "string"
                || (self.min_length.is_none()
                    && self.max_length.is_none()
                    && self.ascii_class.is_none()),
            "unexpected string keyword"
        );
        match self.kind.as_str() {
            "object" => {
                ensure!(
                    self.additional_properties == Some(false),
                    "object must be closed"
                );
                let mut seen = BTreeSet::new();
                for k in &self.required {
                    ensure!(
                        seen.insert(k) && self.properties.contains_key(k),
                        "invalid required property"
                    );
                }
                for (k, s) in &self.properties {
                    ensure!(slug(k), "invalid property");
                    s.check()?;
                }
            }
            "array" => self.items.as_ref().context("missing items")?.check()?,
            "string" | "integer" | "boolean" => {}
            _ => bail!("unsupported schema type"),
        }
        ensure!(
            self.ascii_class
                .as_deref()
                .is_none_or(|s| matches!(s, "slug" | "relativePath")),
            "unsupported ASCII class"
        );
        ensure!(
            self.min_length.unwrap_or(0) <= self.max_length.unwrap_or(usize::MAX)
                && self.minimum.unwrap_or(i64::MIN) <= self.maximum.unwrap_or(i64::MAX)
                && self.min_items.unwrap_or(0) <= self.max_items.unwrap_or(usize::MAX),
            "invalid schema bounds"
        );
        if let Some(choices) = &self.choices {
            ensure!(!choices.is_empty(), "empty enum");
            for v in choices {
                self.validate(v)?;
            }
        }
        Ok(())
    }
    pub fn validate(&self, v: &Value) -> Result<()> {
        if let Some(opts) = &self.choices {
            ensure!(opts.contains(v), "value outside enum");
        }
        match self.kind.as_str() {
            "object" => {
                let obj = v.as_object().context("expected object")?;
                ensure!(
                    self.required.iter().all(|k| obj.contains_key(k)),
                    "missing required property"
                );
                for (k, v) in obj {
                    self.properties
                        .get(k)
                        .context("unknown property")?
                        .validate(v)?;
                }
            }
            "string" => {
                let s = v.as_str().context("expected string")?;
                ensure!(
                    (self.min_length.unwrap_or(0)..=self.max_length.unwrap_or(65536))
                        .contains(&s.chars().count())
                        && match self.ascii_class.as_deref() {
                            None => true,
                            Some("slug") => slug(s),
                            Some("relativePath") => relative_path(s),
                            _ => false,
                        },
                    "invalid string"
                );
            }
            "integer" => {
                let n = v.as_i64().context("expected integer")?;
                ensure!(
                    (self.minimum.unwrap_or(i64::MIN)..=self.maximum.unwrap_or(i64::MAX))
                        .contains(&n),
                    "integer outside bounds"
                );
            }
            "boolean" => ensure!(v.is_boolean(), "expected boolean"),
            "array" => {
                let a = v.as_array().context("expected array")?;
                ensure!(
                    (self.min_items.unwrap_or(0)..=self.max_items.unwrap_or(1024))
                        .contains(&a.len()),
                    "invalid array length"
                );
                for x in a {
                    self.items.as_ref().context("missing items")?.validate(x)?;
                }
            }
            _ => bail!("unsupported type"),
        }
        Ok(())
    }
}

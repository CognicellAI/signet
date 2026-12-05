//! Reject ambiguous JSON before pinning an RFC 8785 document. The manifest dialect
//! uses integers only, so its policy limits must survive conversion to IEEE 754.
use serde::{
    Deserialize, Deserializer,
    de::{Error, MapAccess, SeqAccess, Visitor},
};
use serde_json::{Map, Value};
use std::fmt;

pub struct Document(pub Value);
impl<'de> Deserialize<'de> for Document {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(DocumentVisitor).map(Self)
    }
}
struct DocumentVisitor;
impl<'de> Visitor<'de> for DocumentVisitor {
    type Value = Value;
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("an unambiguous JSON document with safe integers")
    }
    fn visit_unit<E: Error>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }
    fn visit_bool<E: Error>(self, v: bool) -> Result<Value, E> {
        Ok(v.into())
    }
    fn visit_str<E: Error>(self, v: &str) -> Result<Value, E> {
        Ok(v.into())
    }
    fn visit_i64<E: Error>(self, v: i64) -> Result<Value, E> {
        if v.unsigned_abs() > (1 << 53) - 1 {
            return Err(E::custom("integer exceeds JCS precision"));
        }
        Ok(v.into())
    }
    fn visit_u64<E: Error>(self, v: u64) -> Result<Value, E> {
        self.visit_i64(i64::try_from(v).map_err(E::custom)?)
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut a: A) -> Result<Value, A::Error> {
        let mut v = Vec::new();
        while let Some(Document(item)) = a.next_element()? {
            v.push(item)
        }
        Ok(Value::Array(v))
    }
    fn visit_map<A: MapAccess<'de>>(self, mut a: A) -> Result<Value, A::Error> {
        let mut v = Map::new();
        while let Some((k, Document(item))) = a.next_entry::<String, Document>()? {
            if v.insert(k, item).is_some() {
                return Err(A::Error::custom("duplicate manifest property"));
            }
        }
        Ok(Value::Object(v))
    }
}

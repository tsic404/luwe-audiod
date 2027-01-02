use serde::de::{self, Deserialize, DeserializeOwned, Deserializer, MapAccess, SeqAccess, Visitor};
use serde::Serialize;
use serde_json::{Map, Value};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StrictJsonError {
    NotUtf8,
    Malformed,
}

impl StrictJsonError {
    pub fn message(self) -> &'static str {
        match self {
            StrictJsonError::NotUtf8 => "packet is not UTF-8",
            StrictJsonError::Malformed => {
                "packet is not a JSON value without duplicate object keys"
            }
        }
    }
}

/// `serde_json::Value` silently keeps the last duplicate object key. Every
/// closed exchange schema rejects duplicates before value conversion.
pub fn parse_unique_value(bytes: &[u8]) -> Result<Value, StrictJsonError> {
    let text = std::str::from_utf8(bytes).map_err(|_| StrictJsonError::NotUtf8)?;
    serde_json::from_str::<UniqueValue>(text)
        .map(|unique| unique.0)
        .map_err(|_| StrictJsonError::Malformed)
}

pub fn unique_object<'a>(value: &'a Value, keys: &[&str]) -> Option<&'a Map<String, Value>> {
    let object = value.as_object()?;
    if object.len() != keys.len() || !keys.iter().all(|key| object.contains_key(*key)) {
        return None;
    }
    Some(object)
}

/// `serde_json::Value` deserializes arrays into derived structs through their
/// positional field visitor. Closed record parsers therefore check the JSON
/// object shape explicitly before handing the value to serde.
pub fn has_object_record_shape(value: &Value, tables: &[&str]) -> bool {
    let Some(object) = value.as_object() else {
        return false;
    };
    tables.iter().all(|table| match object.get(*table) {
        Some(Value::Array(items)) => items.iter().all(Value::is_object),
        Some(_) => false,
        None => true,
    })
}

struct UniqueValue(Value);

impl<'de> Deserialize<'de> for UniqueValue {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct UniqueVisitor;

        impl<'de> Visitor<'de> for UniqueVisitor {
            type Value = UniqueValue;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a JSON value without duplicate object keys")
            }

            fn visit_bool<E>(self, value: bool) -> Result<Self::Value, E> {
                Ok(UniqueValue(Value::Bool(value)))
            }

            fn visit_i64<E>(self, value: i64) -> Result<Self::Value, E> {
                Ok(UniqueValue(Value::Number(value.into())))
            }

            fn visit_u64<E>(self, value: u64) -> Result<Self::Value, E> {
                Ok(UniqueValue(Value::Number(value.into())))
            }

            fn visit_f64<E: de::Error>(self, value: f64) -> Result<Self::Value, E> {
                serde_json::Number::from_f64(value)
                    .map(|number| UniqueValue(Value::Number(number)))
                    .ok_or_else(|| E::custom("non-finite number"))
            }

            fn visit_str<E: de::Error>(self, value: &str) -> Result<Self::Value, E> {
                Ok(UniqueValue(Value::String(value.to_string())))
            }

            fn visit_string<E: de::Error>(self, value: String) -> Result<Self::Value, E> {
                Ok(UniqueValue(Value::String(value)))
            }

            fn visit_unit<E>(self) -> Result<Self::Value, E> {
                Ok(UniqueValue(Value::Null))
            }

            fn visit_none<E>(self) -> Result<Self::Value, E> {
                Ok(UniqueValue(Value::Null))
            }

            fn visit_seq<A: SeqAccess<'de>>(
                self,
                mut sequence: A,
            ) -> Result<Self::Value, A::Error> {
                let mut values = Vec::new();
                while let Some(element) = sequence.next_element::<UniqueValue>()? {
                    values.push(element.0);
                }
                Ok(UniqueValue(Value::Array(values)))
            }

            fn visit_map<A: MapAccess<'de>>(self, mut access: A) -> Result<Self::Value, A::Error> {
                let mut object = Map::new();
                while let Some(key) = access.next_key::<String>()? {
                    if object.contains_key(&key) {
                        return Err(de::Error::custom("duplicate object key"));
                    }
                    let value = access.next_value::<UniqueValue>()?;
                    object.insert(key, value.0);
                }
                Ok(UniqueValue(Value::Object(object)))
            }
        }

        deserializer.deserialize_any(UniqueVisitor)
    }
}

/// A required JSON field that may hold `null`. Unlike `Option<T>`, omitting the
/// field is a deserialization error; only an explicit `null` maps to `None`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Nullable<T>(pub Option<T>);

impl<T> Nullable<T> {
    pub fn as_ref(&self) -> Option<&T> {
        self.0.as_ref()
    }

    pub fn is_none(&self) -> bool {
        self.0.is_none()
    }

    pub fn into_option(self) -> Option<T> {
        self.0
    }
}

impl<T: Serialize> Serialize for Nullable<T> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match &self.0 {
            Some(value) => value.serialize(serializer),
            None => serializer.serialize_none(),
        }
    }
}

impl<'de, T: DeserializeOwned> Deserialize<'de> for Nullable<T> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = Value::deserialize(deserializer)?;
        if value.is_null() {
            Ok(Nullable(None))
        } else {
            serde_json::from_value(value)
                .map(Nullable)
                .map_err(de::Error::custom)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::Deserialize;

    #[derive(Debug, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Sample {
        value: Nullable<u64>,
    }

    #[test]
    fn duplicate_keys_are_rejected_before_value_conversion() {
        assert_eq!(
            parse_unique_value(br#"{"a":1,"a":2}"#),
            Err(StrictJsonError::Malformed)
        );
        assert_eq!(parse_unique_value(&[0xff]), Err(StrictJsonError::NotUtf8));
    }

    #[test]
    fn nullable_requires_the_field_but_accepts_explicit_null() {
        let explicit: Sample =
            serde_json::from_value(parse_unique_value(br#"{"value":null}"#).expect("unique value"))
                .expect("explicit null");
        assert!(explicit.value.is_none());
        let present: Sample =
            serde_json::from_value(parse_unique_value(br#"{"value":7}"#).expect("unique value"))
                .expect("present value");
        assert_eq!(present.value.into_option(), Some(7));
        let omitted: Result<Sample, _> =
            serde_json::from_value(parse_unique_value(b"{}").expect("unique value"));
        assert!(omitted.is_err(), "omitted required nullable was accepted");
    }
}

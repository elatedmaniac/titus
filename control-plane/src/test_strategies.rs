//! Generated inputs shared by the property tests.

use proptest::prelude::*;
use serde_json::{Map, Number, Value};

/// Keys and strings that stress an encoder: quotes, backslashes, control characters,
/// separators the canonical forms write, and characters outside ASCII.
pub(crate) fn text() -> impl Strategy<Value = String> {
    prop_oneof![
        "[a-z_]{0,8}",
        r#"[a-z":,{}\[\] \\\n\t\u{0}\u{7f}é漢🙂]{0,12}"#,
        any::<String>(),
    ]
}

/// Any JSON value, up to four levels deep.
pub(crate) fn json() -> impl Strategy<Value = Value> {
    let leaf = prop_oneof![
        Just(Value::Null),
        any::<bool>().prop_map(Value::Bool),
        any::<i64>().prop_map(|n| Value::Number(Number::from(n))),
        any::<u64>().prop_map(|n| Value::Number(Number::from(n))),
        // Every finite float, including subnormals and the largest magnitudes.
        any::<f64>().prop_filter_map("finite", |n| Number::from_f64(n).map(Value::Number)),
        text().prop_map(Value::String),
    ];
    leaf.prop_recursive(4, 48, 6, |inner| {
        prop_oneof![
            proptest::collection::vec(inner.clone(), 0..6).prop_map(Value::Array),
            object_of(inner).prop_map(Value::Object),
        ]
    })
}

pub(crate) fn object() -> impl Strategy<Value = Map<String, Value>> {
    object_of(json())
}

fn object_of(value: impl Strategy<Value = Value>) -> impl Strategy<Value = Map<String, Value>> {
    proptest::collection::vec((text(), value), 0..6).prop_map(|pairs| pairs.into_iter().collect())
}

/// The same value with every object's entries inserted in the opposite order.
pub(crate) fn reversed(value: &Value) -> Value {
    match value {
        Value::Object(map) => Value::Object(
            map.iter()
                .rev()
                .map(|(key, value)| (key.clone(), reversed(value)))
                .collect(),
        ),
        Value::Array(items) => Value::Array(items.iter().map(reversed).collect()),
        other => other.clone(),
    }
}

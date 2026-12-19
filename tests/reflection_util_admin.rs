//! Upstream's `org.keycloak.client.admin.cli.ReflectionUtilTest` (kcadm, Keycloak 26.5.3), ported, plus the values
//! upstream's `valueToJsonNode` gave for edge inputs in the oracle image (`tests/fixtures/jackson/Probe2.java`,
//! output in `probe2.out`).

use client_cli::json;
use client_cli::reflection::admin::value_to_json_node;
use serde_json::{Map, Value};

fn as_text(v: &Value) -> String {
    // `JsonNode.asText()` for the scalars the test reads.
    match v {
        Value::String(s) => s.clone(),
        other => json::to_compact_string(other),
    }
}

#[test]
fn test_value_to_json_node() {
    assert_eq!(as_text(&value_to_json_node("x").unwrap()), "x");
    assert_eq!(as_text(&value_to_json_node("'x'").unwrap()), "x");
    assert_eq!(as_text(&value_to_json_node("\"x\"").unwrap()), "x");
    assert_eq!(as_text(&value_to_json_node("\"x\"y\"").unwrap()), "x\"y");
    // should preserve the leading 0
    assert_eq!(as_text(&value_to_json_node("0123").unwrap()), "0123");
    let value = value_to_json_node("123").unwrap();
    assert!(value.is_number()); // instanceof NumericNode
    assert_eq!(value.as_i64(), Some(123));
    let value = value_to_json_node("[\"x\",\"y\"]").unwrap();
    assert!(value.is_array()); // instanceof ArrayNode
    assert_eq!(value[1].as_str(), Some("y"));
}

#[test]
fn value_to_json_node_matches_the_oracle() {
    let text = include_str!("fixtures/jackson/probe2.out");
    let mut checked = 0;
    for line in text.lines() {
        // `[<input>] -> <NodeClass> {"v":<json>}` or `[<input>] -> EXC <Class>: <message>`
        let (input, outcome) = line.strip_prefix('[').unwrap().split_once("] -> ").unwrap();
        let actual = value_to_json_node(input);
        if let Some(exc) = outcome.strip_prefix("EXC ") {
            let message = exc.split_once(": ").unwrap().1;
            assert_eq!(actual.unwrap_err().message(), message, "input [{input}]");
        } else {
            let expected_json = outcome.split_once(' ').unwrap().1;
            let mut wrapper = Map::new();
            wrapper.insert("v".into(), actual.unwrap());
            assert_eq!(json::to_compact_string(&Value::Object(wrapper)), expected_json, "input [{input}]");
        }
        checked += 1;
    }
    assert_eq!(checked, 23);
}

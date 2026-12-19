//! Upstream's `org.keycloak.client.cli.util.OuputUtilTest` (admin-cli, Keycloak 26.5.3, the class name's typo
//! included), ported, plus the CSV and JSON output the oracle's own classes printed for `tests/fixtures/jackson/Probe.java`
//! (run with the kcadm jars of `quay.io/keycloak/keycloak:26.5.3`; output in `probe.out`).

mod common;

use client_cli::json;
use client_cli::output::{convert_to_json_node, print_as_csv};
use client_cli::return_fields::ReturnFields;
use serde_json::json;

#[test]
fn test_conversion_to_csv() {
    // Two HashMap<Object, Object>s: {"not-x": "omit", "y": "v1"} and {"x": "v2"}.
    let node = convert_to_json_node(&vec![json!({"not-x": "omit", "y": "v1"}), json!({"x": "v2"})]);
    let mut result = Vec::new();
    print_as_csv(&node, Some(&ReturnFields::parse("x,y").unwrap()), false, &mut |s| result.push(s));
    assert_eq!(result[0], ",\"v1\"");
    assert_eq!(result[1], "\"v2\",");
}

#[test]
fn csv_matches_the_oracle() {
    let expected = common::probe_section("csv");
    let mut out = Vec::new();
    let rows = json::parse(r#"[{"x":"a\"b","y":{"z":[1,2]},"w":true},{"y":null}]"#).unwrap();
    let fields = ReturnFields::parse("x,y(z),w").unwrap();
    print_as_csv(&rows, Some(&fields), false, &mut |s| out.push(s));
    print_as_csv(&rows, Some(&fields), true, &mut |s| out.push(s));
    print_as_csv(&json::parse(r#"{"x":"a","y":["p","q"]}"#).unwrap(), None, false, &mut |s| out.push(s));
    assert_eq!(out.join("\n"), expected);
}

#[test]
fn pretty_json_matches_the_oracle() {
    let input = r#"{"a":[],"b":{},"c":[[],[1,{}]],"d":1.5,"e":1e20,"f":-0.0,"g":"\u0001\u001f\té /</","h":12345678901234567890123,"i":null,"j":true,"k":[{"x":1}]}"#;
    assert_eq!(json::to_pretty_string(&json::parse(input).unwrap()), common::probe_section("pretty"));
}

//! Upstream's `org.keycloak.client.cli.util.MergeAttributesTest` (admin-cli, Keycloak 26.5.3), ported. Upstream only
//! prints its results (`System.out.println(ctx)`, which prints an object identity); the port checks them against
//! what upstream's classes produced for the same inputs in the oracle image (`tests/fixtures/jackson/Probe.java`,
//! sections `merged-content`, `merged-local`, `merged-remote` of `probe.out`).

mod common;

use client_cli::attr::AttributeOperation;
use client_cli::json;
use client_cli::reflection::admin::{CmdStdinContext, merge};
use serde_json::{Map, Value};

#[test]
fn test_merge_attrs() {
    let attrs = vec![
        AttributeOperation::set("realm", "nurealm").unwrap(),
        AttributeOperation::set("enabled", "true").unwrap(),
        AttributeOperation::set("revokeRefreshToken", "true").unwrap(),
        AttributeOperation::set("accessTokenLifespan", "900").unwrap(),
        AttributeOperation::set("smtpServer.host", "localhost").unwrap(),
        AttributeOperation::set("extra.key1", "somevalue").unwrap(),
        AttributeOperation::set("extra.key2", "[\"somevalue\"]").unwrap(),
        AttributeOperation::set("extra.key3[1]", "second item").unwrap(),
        AttributeOperation::set("extra.key4", "\"true\"").unwrap(),
        AttributeOperation::set("extra.key5", "\"1000\"").unwrap(),
        AttributeOperation::delete("id").unwrap(),
        AttributeOperation::delete("attributes.\"_browser_header.xFrameOptions\"").unwrap(),
    ];

    let local_json = "{\n".to_string()
        + "  \"id\" : \"24e5d572-756a-435b-8b2b-edbd0a7aa93d\",\n"
        + "  \"realm\" : \"demorealm\",\n"
        + "  \"notBefore\" : 0,\n"
        + "  \"revokeRefreshToken\" : false,\n"
        + "  \"accessTokenLifespan\" : 300,\n"
        + "  \"defaultRoles\" : [ \"offline_access\", \"uma_authorization\" ],\n"
        + "  \"smtpServer\" : { },\n"
        + "  \"attributes\" : {\n"
        + "    \"_browser_header.xFrameOptions\" : \"SAMEORIGIN\",\n"
        + "    \"_browser_header.contentSecurityPolicy\" : \"frame-src 'self'\"\n"
        + "  }\n"
        + "}";

    let local_node = json::parse(&local_json).unwrap();
    let ctx = CmdStdinContext { result: Some(local_node), content: None };
    let ctx = ctx.merge_attributes(Map::new(), &attrs).unwrap();
    assert_eq!(ctx.content.as_deref().unwrap(), common::probe_section("merged-content"));

    let remote_json = "{\n".to_string()
        + "  \"id\" : \"xxxxxxxxxxxxxxxxxxxxxxxxxxxxxx\",\n"
        + "  \"realm\" : \"demorealm\",\n"
        + "  \"notBefore\" : 0,\n"
        + "  \"revokeRefreshToken\" : false,\n"
        + "  \"accessTokenLifespan\" : 300,\n"
        + "  \"defaultRoles\" : [ \"uma_authorization\" ],\n"
        + "  \"remote\" : \"value\",\n"
        + "  \"attributes\" : {\n"
        + "    \"_browser_header.xFrameOptions\" : \"SAMEORIGIN\",\n"
        + "    \"_browser_header.x\" : \"ORIGIN\",\n"
        + "    \"_browser_header.contentSecurityPolicy\" : \"frame-src 'self'\"\n"
        + "  }\n"
        + "}";

    let Value::Object(mut remote_node) = json::parse(&remote_json).unwrap() else { panic!("an object") };
    let local = ctx.result.unwrap();
    merge(&local, &mut remote_node).unwrap();
    assert_eq!(json::to_pretty_string(&local), common::probe_section("merged-local"));
    assert_eq!(json::to_pretty_string(&Value::Object(remote_node)), common::probe_section("merged-remote"));
}

// Not upstream's: the type checks upstream's merge and mergeAttributes make.
#[test]
fn merge_errors() {
    let mut dest = Map::new();
    dest.insert("a".into(), json::parse("{}").unwrap());
    let err = merge(&json::parse(r#"{"a":1}"#).unwrap(), &mut dest).unwrap_err();
    assert_eq!(err.message(), "Attribute is of incompatible type - a: 1");
    let err = merge(&json::parse("[1]").unwrap(), &mut dest).unwrap_err();
    assert_eq!(err.message(), "Not a JSON object: [1]");
    let ctx = CmdStdinContext { result: Some(json::parse("[1]").unwrap()), content: None };
    assert_eq!(ctx.merge_attributes(Map::new(), &[]).unwrap_err().message(), "Not a JSON object: [1]");
    let ctx =
        CmdStdinContext::default().merge_attributes(Map::new(), &[AttributeOperation::set("a.b[2]", "x").unwrap()]);
    assert_eq!(ctx.unwrap().content.as_deref(), Some(r#"{"a":{"b":[null,null,"x"]}}"#));
}

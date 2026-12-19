//! Upstream's `org.keycloak.client.registration.cli.ReflectionUtilTest` (kcreg, Keycloak 26.5.3), ported. Java
//! reflection over the test's `Data`/`BaseData` classes is replaced by their static description ([`Class`]); an
//! instance is a JSON object whose absent fields are Java's nulls. `testListAttributes` is `@Ignore`d upstream and
//! only prints; its listing is checked here with expected values read off the `Data` class.

use client_cli::attr::AttributeKey;
use client_cli::attr::AttributeOperation;
use client_cli::reflection::registration::{
    Class, Field, JavaType, get_attribute_list_with_json_types, set_attributes,
};
use serde_json::{Map, Value, json};

static BASE_DATA: Class = Class {
    name: "org.keycloak.client.registration.cli.ReflectionUtilTest$BaseData",
    fields: &[Field { name: "baseAttr", ty: JavaType::String, is_static: false, json: None }],
    superclass: None,
    bean: None,
};

static DATA: Class = Class {
    name: "org.keycloak.client.registration.cli.ReflectionUtilTest$Data",
    fields: &[
        Field { name: "strAttr", ty: JavaType::String, is_static: false, json: None },
        Field { name: "intAttr", ty: JavaType::Integer, is_static: false, json: None },
        Field { name: "longAttr", ty: JavaType::Long, is_static: false, json: None },
        Field { name: "boolAttr", ty: JavaType::Boolean, is_static: false, json: None },
        Field { name: "strList", ty: JavaType::List(&JavaType::String), is_static: false, json: None },
        Field { name: "intList", ty: JavaType::List(&JavaType::Integer), is_static: false, json: None },
        Field { name: "dataList", ty: JavaType::List(&JavaType::Object(&DATA)), is_static: false, json: None },
        Field {
            name: "deepList",
            ty: JavaType::List(&JavaType::List(&JavaType::String)),
            is_static: false,
            json: None,
        },
        Field { name: "nested", ty: JavaType::Object(&DATA), is_static: false, json: None },
        Field { name: "config", ty: JavaType::Map(&JavaType::String, &JavaType::String), is_static: false, json: None },
        Field {
            name: "nestedConfig",
            ty: JavaType::Map(&JavaType::String, &JavaType::Map(&JavaType::String, &JavaType::Object(&DATA))),
            is_static: false,
            json: None,
        },
    ],
    superclass: Some(&BASE_DATA),
    bean: None,
};

fn ops(list: &[(&str, Option<&str>)]) -> Vec<AttributeOperation> {
    list.iter()
        .map(|(k, v)| match v {
            Some(v) => AttributeOperation::set(k, *v).unwrap(),
            None => AttributeOperation::delete(k).unwrap(),
        })
        .collect()
}

#[test]
fn test_list_attributes() {
    // Upstream prints the listing for `dataList`, a list: none, so it lists the item class instead.
    let items = get_attribute_list_with_json_types(&DATA, &AttributeKey::parse("dataList").unwrap()).unwrap();
    assert!(items.is_empty());
    let items = get_attribute_list_with_json_types(&DATA, &AttributeKey::empty()).unwrap();
    let listed: Vec<(&str, &str)> = items.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
    assert_eq!(
        listed,
        [
            ("strAttr", "string"),
            ("intAttr", "int"),
            ("longAttr", "long"),
            ("boolAttr", "boolean"),
            ("strList", "array (string)"),
            ("intList", "array (int)"),
            ("dataList", "array (object)"),
            ("deepList", "array (array (string))"),
            ("nested", "object"),
            ("config", "object (string, string)"),
            ("nestedConfig", "object (string, object (string, object))"),
        ]
    );
    let err = get_attribute_list_with_json_types(&DATA, &AttributeKey::parse("nope").unwrap()).unwrap_err();
    assert_eq!(err.message(), "No such attribute: nope");
}

#[test]
fn test_setting_attibutes() {
    let mut data = Map::new();

    let attrs = ops(&[
        ("longAttr", Some("42")),
        ("strAttr", Some("not null")),
        ("strList+", Some("two")),
        ("strList+", Some("three")),
        ("strList[0]+", Some("one")),
        ("config", Some("{\"key1\": \"value1\"}")),
        ("config.key2", Some("value2")),
        ("nestedConfig", Some("{\"key1\": {\"sub key1\": \"sub value1\"}}")),
        ("nestedConfig.key1.\"sub key2\"", Some("sub value2")),
        ("nested.strList", Some("[1,2,3,4]")),
        ("nested.dataList+", Some("{\"baseAttr\": \"item1\", \"strList\": [\"confidential\", \"public\"]}")),
        ("nested.dataList+", Some("{\"baseAttr\": \"item2\", \"strList\": [\"external\"]}")),
        ("nested.dataList[1].baseAttr", Some("changed item2")),
        ("nested.nested.strList", Some("[\"first\",\"second\"]")),
        ("nested.strList[1]", None),
        ("nested.nested.nested", Some("{\"baseAttr\": \"NEW VALUE\", \"strList\": [true, false]}")),
        ("nested.strAttr", Some("NOT NULL")),
        ("nested.strAttr", None),
    ]);

    set_attributes(&DATA, &mut data, &attrs).unwrap();

    let root = Value::Object(data);
    let get = |path: &[&str]| -> Value {
        let mut v = &root;
        for p in path {
            v = match v {
                Value::Array(a) => &a[p.parse::<usize>().unwrap()],
                other => other.get(*p).unwrap_or(&Value::Null),
            };
        }
        v.clone()
    };

    assert_eq!(get(&["longAttr"]), json!(42), "longAttr");
    assert_eq!(get(&["strAttr"]), json!("not null"), "strAttr");
    assert_eq!(get(&["strList"]), json!(["one", "two", "three"]), "strList");

    assert_eq!(get(&["config"]), json!({"key1": "value1", "key2": "value2"}), "config");

    let nested_config = get(&["nestedConfig"]);
    assert!(!nested_config.is_null(), "nestedConfig");
    assert_eq!(nested_config.as_object().unwrap().len(), 1, "nestedConfig has one element");
    assert_eq!(
        get(&["nestedConfig", "key1"]),
        json!({"sub key1": "sub value1", "sub key2": "sub value2"}),
        "nestedConfig.key1"
    );

    assert_eq!(get(&["nested", "strAttr"]), Value::Null, "nested.strAttr");
    assert_eq!(get(&["nested", "strList"]), json!(["1", "3", "4"]), "nested.strList");
    assert_eq!(get(&["nested", "dataList", "0", "baseAttr"]), json!("item1"), "nested.dataList[0].baseAttr");
    assert_eq!(
        get(&["nested", "dataList", "0", "strList"]),
        json!(["confidential", "public"]),
        "nested.dataList[0].strList"
    );
    assert_eq!(get(&["nested", "dataList", "1", "baseAttr"]), json!("changed item2"), "nested.dataList[1].baseAttr");
    assert_eq!(get(&["nested", "dataList", "1", "strList"]), json!(["external"]), "nested.dataList[1].strList");

    assert_eq!(get(&["nested", "nested", "strList"]), json!(["first", "second"]), "nested.nested.strList");

    assert_eq!(get(&["nested", "nested", "nested", "baseAttr"]), json!("NEW VALUE"), "nested.nested.nested.baseAttr");
    assert_eq!(
        get(&["nested", "nested", "nested", "strList"]),
        json!(["true", "false"]),
        "nested.nested.nested.strList"
    );
}

fn assert_attribute_key(key: &str, args: &[(&str, i32)]) {
    let key = AttributeKey::parse(key).unwrap();
    let mut it = key.components().iter();
    for (name, idx) in args {
        let component = it.next().unwrap();
        assert_eq!(component.name(), *name);
        assert_eq!(component.index(), *idx);
    }
}

#[test]
fn test_key_parsing() {
    assert_attribute_key("am.bam.pet", &[("am", -1), ("bam", -1), ("pet", -1)]);
    assert_attribute_key("a", &[("a", -1)]);
    assert_attribute_key("a.b", &[("a", -1), ("b", -1)]);
    assert_attribute_key("a.b[1]", &[("a", -1), ("b", 1)]);
    assert_attribute_key("a[12].b", &[("a", 12), ("b", -1)]);
    assert_attribute_key("a[10].b[20]", &[("a", 10), ("b", 20)]);
    assert_attribute_key("\"am\".\"bam\".\"pet\"", &[("am", -1), ("bam", -1), ("pet", -1)]);
    assert_attribute_key("\"am\".bam.\"pet\"", &[("am", -1), ("bam", -1), ("pet", -1)]);
    assert_attribute_key("\"am.bam\".\"pet\"", &[("am.bam", -1), ("pet", -1)]);
    assert_attribute_key("\"am.bam[2]\".\"pet[6]\"", &[("am.bam", 2), ("pet", 6)]);

    for bad in [
        "a.",
        "a[]",
        "a[lala]",
        "a[\"lala\"]",
        ".a",
        "\"am\"..\"bam\".\"pet\"",
        "\"am\"ups.\"bam\".\"pet\"",
        "ups\"am\"ups.\"bam\".\"pet\"",
    ] {
        assert!(AttributeKey::parse(bad).is_err(), "Should have failed: {bad}");
    }
}

// Not upstream's: the error texts upstream throws for the failure modes kcreg's `-s` reaches.
#[test]
fn errors() {
    let mut data = Map::new();
    let err = set_attributes(&DATA, &mut data, &ops(&[("nope", Some("x"))])).unwrap_err();
    assert_eq!(
        err.message(),
        "Unknown attribute 'nope' on class org.keycloak.client.registration.cli.ReflectionUtilTest$Data"
    );
    assert_eq!(err.attribute_name(), Some("nope"));
    let err = set_attributes(&DATA, &mut data, &ops(&[("strAttr.x", Some("x"))])).unwrap_err();
    assert_eq!(err.message(), "Attribute is of primitive type, and can't be nested further: strAttr");
    let err = set_attributes(&DATA, &mut data, &ops(&[("intAttr", Some("x"))])).unwrap_err();
    assert_eq!(err.message(), "Failed to set attribute intAttr");
    let err = set_attributes(&DATA, &mut data, &ops(&[("strList[3]", Some("x"))])).unwrap_err();
    assert_eq!(err.message(), "Array index out of bounds for \"strList[3]\" in strList[3]");
    let err = set_attributes(&DATA, &mut data, &ops(&[("strList", Some("x"))])).unwrap_err();
    assert_eq!(err.message(), "List attribute value has to start with '[' - 'x'");
    set_attributes(&DATA, &mut data, &ops(&[("boolAttr", Some("TRUE")), ("intList", Some("[1, \"2\"]"))])).unwrap();
    assert_eq!(data["boolAttr"], json!(true));
    // "2" is not an Integer: convertValueToType(String, Integer) parses it.
    assert_eq!(data["intList"], json!([1, 2]));
}

// Not upstream's: Jackson writes a bean's fields superclass first, in declaration order; `merge` copies the non-null
// fields declared on the class itself.
#[test]
fn bean_order_and_merge() {
    let mut data = Map::new();
    let attrs = ops(&[("nested.strAttr", Some("n")), ("strAttr", Some("s")), ("baseAttr", Some("b"))]);
    set_attributes(&DATA, &mut data, &attrs).unwrap();
    assert_eq!(
        serde_json::to_string(&DATA.to_ordered_json(&data)).unwrap(),
        r#"{"baseAttr":"b","strAttr":"s","nested":{"strAttr":"n"}}"#
    );
    let mut dest = Map::new();
    dest.insert("intAttr".into(), json!(1));
    client_cli::reflection::registration::merge(&DATA, &data, &mut dest);
    assert_eq!(serde_json::to_string(&dest).unwrap(), r#"{"intAttr":1,"strAttr":"s","nested":{"strAttr":"n"}}"#);
    let f = client_cli::reflection::registration::resolve_field(
        &DATA,
        &AttributeKey::parse("dataList.nested.strList").unwrap(),
    )
    .unwrap();
    assert_eq!(f.name, "strList");
}

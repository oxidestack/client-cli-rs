//! Upstream's `org.keycloak.client.cli.util.ReturnFieldsTest` (admin-cli, Keycloak 26.5.3), ported test for test.

use client_cli::return_fields::ReturnFields;

fn join(fspec: &ReturnFields) -> String {
    fspec.iter().collect::<Vec<_>>().join(",")
}

#[test]
fn test_basic() {
    let spec = "field1,field2,field3";
    let fspec = ReturnFields::parse(spec).unwrap();
    assert_eq!(join(&fspec), spec);

    // check catching errors
    for filter in [Some(""), None, Some(","), Some("field1,"), Some(",field2")] {
        assert!(ReturnFields::parse_opt(filter).is_err(), "Parsing of fields spec should have failed! : {filter:?}");
    }
}

#[test]
fn test_exclude() {
    let spec = ReturnFields::parse("*,-name,dog(*,-color)").unwrap();

    assert!(spec.included(&["foo"]).unwrap());
    assert!(spec.included(&["bar"]).unwrap());
    assert!(!spec.included(&["name"]).unwrap());
    assert!(spec.included(&["dog"]).unwrap());
    assert!(spec.child("dog").included(&["breed"]).unwrap());
    assert!(!spec.child("dog").included(&["color"]).unwrap());

    assert!(spec.excluded("name"));
    assert!(!spec.excluded("foo"));
    assert!(!spec.excluded("bar"));
    assert!(spec.child("dog").excluded("color"));
    assert!(!spec.child("dog").excluded("breed"));
}

#[test]
fn test_nested_with_glob() {
    let spec = ReturnFields::parse("name,dog(*)").unwrap();

    assert!(spec.included(&["name"]).unwrap());
    assert!(!spec.included(&["tacos"]).unwrap());

    // assertNotNull(spec.child(…)): child() never returns null.
    assert!(spec.child("dog").included(&["dogname"]).unwrap());

    assert!(!spec.child("cat").included(&["name"]).unwrap());
}

#[test]
fn test_nested() {
    let spec = "field1,field2(sub1,sub2(subsub1)),field3";
    let fspec = ReturnFields::parse(spec).unwrap();
    assert_eq!(traverse(&fspec), spec);

    // check catching errors
    for filter in [
        "(",
        ")",
        "field1,(",
        "field1,)",
        "field1,field2(",
        "field1,field2)",
        "field1,field2()",
        "field1,field2(sub1)(",
        "field1,field2(sub1))",
        "field1,field2(sub1),",
    ] {
        assert!(ReturnFields::parse(filter).is_err(), "Parsing of fields spec should have failed! : {filter}");
    }
}

fn traverse(fspec: &ReturnFields) -> String {
    let mut buf = String::new();
    for field in fspec.iter() {
        if !buf.is_empty() {
            buf.push(',');
        }
        buf.push_str(field);

        let cspec = fspec.child(field);
        if !cspec.is_none() {
            buf.push('(');
            buf.push_str(&traverse(cspec));
            buf.push(')');
        }
    }
    buf
}

// Not upstream's: the error text and position upstream throws, and the constants' behaviour.
#[test]
fn errors_and_constants() {
    let err = ReturnFields::parse("field1,").unwrap_err();
    assert_eq!(err.message(), "Invalid fields specification at position 7: field1,");
    assert_eq!(ReturnFields::parse("  ").unwrap_err().message(), "Fields spec is null or empty!");
    assert!(ReturnFields::All.included(&["x"]).unwrap());
    assert!(ReturnFields::All.child("x").is_none());
    assert_eq!(ReturnFields::All.iter().collect::<Vec<_>>(), ["*"]);
    assert!(!ReturnFields::None.included(&["x"]).unwrap());
    assert!(ReturnFields::AllRecursively.child("x").included(&["y"]).unwrap());
    assert!(ReturnFields::parse("a").unwrap().included(&[]).is_err());
}

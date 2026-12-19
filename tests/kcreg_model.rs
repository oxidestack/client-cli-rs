//! kcreg's representations as the port describes them (`src/reflection/representations.rs`) against what the oracle's
//! admin-cli jar says about them (`tests/fixtures/kcreg-ops/model/`): the declared fields and their `attrs` type
//! strings, the Jackson properties in order, the names Jackson reads, the defaults (`model.out`, from
//! `ModelDump.java`); and what `JsonSerialization` makes of a set of documents (`jackson-cases.tsv` → `jackson.out`,
//! from `JacksonProbe.java`): the document written back, or the kind of exception.

use client_cli::json;
use client_cli::reflection::jackson::{self, ReadError};
use client_cli::reflection::registration::{Class, JavaType};
use client_cli::reflection::representations::ALL;

const DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/kcreg-ops/model");

/// `Type.getTypeName()` of a field's generic type.
fn generic_name(ty: &JavaType) -> String {
    match ty {
        JavaType::List(item) => format!("java.util.List<{}>", generic_name(item)),
        JavaType::Set(item) => format!("java.util.Set<{}>", generic_name(item)),
        JavaType::Map(k, v) => format!("java.util.Map<{}, {}>", generic_name(k), generic_name(v)),
        JavaType::Array(item) => format!("{}[]", generic_name(item)),
        other => other.java_class_name(),
    }
}

/// `JavaType.toCanonical()`.
fn canonical(ty: &JavaType) -> String {
    match ty {
        JavaType::List(item) => format!("java.util.List<{}>", canonical(item)),
        JavaType::Set(item) => format!("java.util.Set<{}>", canonical(item)),
        JavaType::Map(k, v) => format!("java.util.Map<{},{}>", canonical(k), canonical(v)),
        other => other.java_class_name(),
    }
}

fn dump(class: &Class) -> String {
    let mut out = String::new();
    let enum_ = class.fields.iter().any(|f| f.name == "$VALUES");
    out.push_str(&format!("class {}", class.name));
    if enum_ {
        out.push_str(" enum");
    } else if let Some(sup) = class.superclass {
        out.push_str(&format!(" extends {}", sup.name));
    }
    out.push('\n');
    for f in class.fields {
        let st = if f.is_static { "static " } else { "" };
        out.push_str(&format!("  field {} {st}[{}] {}\n", f.name, f.ty.type_string(), generic_name(&f.ty)));
    }
    let Some(bean) = class.bean else {
        if !enum_ {
            out.push_str("  abstract\n");
        }
        return out;
    };
    if bean.empty_bean {
        out.push_str("  serializer com.fasterxml.jackson.databind.ser.impl.UnknownSerializer\n");
    }
    for p in bean.properties {
        // The field backing the property, as Jackson's introspection names it.
        let mut chain = vec![class];
        while let Some(sup) = chain.last().unwrap().superclass {
            chain.push(sup);
        }
        let internal = chain
            .iter()
            .flat_map(|c| c.fields)
            .find(|f| f.json == Some(p.name) && !f.is_static)
            .map_or("?", |f| if f.name == "staticPath" { "-" } else { f.name });
        out.push_str(&format!("  ser {} {internal} {}\n", p.name, canonical(&p.ty)));
    }
    let deser: Vec<String> = bean.deserialized.iter().map(|p| format!("{}:{}", p.name, canonical(&p.ty))).collect();
    out.push_str(&format!("  deser {}\n", deser.join(" ")));
    out.push_str(&format!("  known {}\n", bean.known.join(",")));
    out.push_str(&format!("  ignoreAllUnknown {} anySetter {}\n", bean.ignore_unknown, bean.any_setter));
    match bean.defaults {
        Some(d) => out.push_str(&format!("  default {d}\n")),
        None => out.push_str(&format!("  default !java.lang.NoSuchMethodException: {}.<init>()\n", class.name)),
    }
    out
}

#[test]
fn representations_match_the_oracle_jar() {
    let expected = std::fs::read_to_string(format!("{DIR}/model.out")).unwrap();
    let actual: String = ALL.iter().map(|c| dump(c)).collect();
    if expected != actual {
        let e: Vec<&str> = expected.lines().collect();
        let a: Vec<&str> = actual.lines().collect();
        let first = e.iter().zip(&a).position(|(x, y)| x != y).unwrap_or(e.len().min(a.len()));
        panic!("model differs at line {}:\n  port   {:?}\n  oracle {:?}", first + 1, a.get(first), e.get(first));
    }
}

#[test]
fn jackson_reads_and_writes_like_the_oracle() {
    let cases = std::fs::read_to_string(format!("{DIR}/jackson-cases.tsv")).unwrap();
    let expected = std::fs::read_to_string(format!("{DIR}/jackson.out")).unwrap();
    let mut problems = Vec::new();
    for (line, expected) in cases.lines().filter(|l| !l.is_empty()).zip(expected.lines()) {
        let (class, doc) = line.split_once('\t').unwrap();
        let class = ALL.iter().find(|c| c.name == class).unwrap();
        let actual = match jackson::read(class, &json::parse(doc).unwrap()) {
            Ok(instance) => json::to_compact_string(&jackson::write(class, &instance)),
            Err(ReadError::Unrecognized { .. }) => {
                "ERR com.fasterxml.jackson.databind.exc.UnrecognizedPropertyException".to_owned()
            }
            Err(ReadError::Mismatch(_)) => "ERR mismatch".to_owned(),
        };
        // The kind of a value mismatch is Jackson's (MismatchedInput, InvalidFormat): the port has one.
        let expected = if expected.starts_with("ERR ") && !expected.ends_with("UnrecognizedPropertyException") {
            "ERR mismatch"
        } else {
            expected
        };
        if actual != expected {
            problems.push(format!("{doc}\n  port   {actual}\n  oracle {expected}"));
        }
    }
    assert!(problems.is_empty(), "{} differences:\n{}", problems.len(), problems.join("\n"));
}

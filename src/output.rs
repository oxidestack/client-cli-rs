//! `org.keycloak.client.cli.util.OutputUtil`: values as JSON nodes, and the `--format csv` printer.

use serde::Serialize;
use serde_json::Value;

use crate::json;
use crate::return_fields::ReturnFields;

/// `OutputUtil.convertToJsonNode`: any serializable value as a JSON tree.
pub fn convert_to_json_node<T: Serialize + ?Sized>(object: &T) -> Value {
    serde_json::to_value(object).expect("a value the tools print serializes to JSON")
}

/// `OutputUtil.printAsCsv`: one line per array item (a single object is one item), each the item's values as CSV.
/// `fields` (`null` upstream) selects and orders the columns; `unquoted` prints strings without quotes.
pub fn print_as_csv(node: &Value, fields: Option<&ReturnFields>, unquoted: bool, printer: &mut dyn FnMut(String)) {
    let single;
    let items: &[Value] = match node {
        Value::Array(items) => items,
        other => {
            single = [other.clone()];
            &single
        }
    };
    for item in items {
        let mut buffer = String::new();
        print_object_as_csv(&mut buffer, Some(item), fields, unquoted);
        printer(if buffer.is_empty() { String::new() } else { buffer[1..].to_string() });
    }
}

/// `OutputUtil.printAsCsv(object, fields, unquoted)`: the same to standard output.
pub fn print_as_csv_to_stdout(node: &Value, fields: Option<&ReturnFields>, unquoted: bool) {
    print_as_csv(node, fields, unquoted, &mut |line| println!("{line}"));
}

// A missing field (Java `null`) is an empty cell; a JSON null prints `null`.
fn print_object_as_csv(out: &mut String, node: Option<&Value>, fields: Option<&ReturnFields>, unquoted: bool) {
    match node {
        None => out.push(','),
        Some(Value::Object(map)) => match fields {
            None => {
                for value in map.values() {
                    print_object_as_csv(out, Some(value), None, unquoted);
                }
            }
            Some(fields) => {
                for field in fields.iter() {
                    print_object_as_csv(out, map.get(field), Some(fields.child(field)), unquoted);
                }
            }
        },
        Some(Value::Array(items)) => {
            for item in items {
                print_object_as_csv(out, Some(item), fields, unquoted);
            }
        }
        Some(Value::String(s)) if unquoted => {
            out.push(',');
            out.push_str(s);
        }
        Some(scalar) => {
            out.push(',');
            out.push_str(&json::node_to_string(scalar));
        }
    }
}

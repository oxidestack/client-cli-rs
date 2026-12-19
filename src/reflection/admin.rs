//! kcadm's `org.keycloak.client.admin.cli.ReflectionUtil` and `CmdStdinContext.mergeAttributes`: `-s`/`-d`
//! attribute operations applied to an untyped JSON document, and the merge of a local document into the server's.

use serde_json::{Map, Value};

use crate::attr::{AttributeOperation, OperationType};
use crate::error::{CliError, Result};
use crate::json;

/// `ReflectionUtil.setAttributes(JsonNode, attrs)`: applies each operation in order. Missing intermediate objects
/// (or arrays, for an indexed component) are created; an indexed set pads the array with nulls.
pub fn set_attributes(client: &mut Value, attrs: &[AttributeOperation]) -> Result<()> {
    for item in attrs {
        let attr = item.key();
        let cs = attr.components();
        let mut nested: &mut Value = client;

        for (i, c) in cs.iter().enumerate() {
            if i == cs.len() - 1 {
                let obj = as_object(nested)?;
                match item.kind() {
                    OperationType::Set => {
                        let val_node = value_to_json_node(item.value().unwrap_or_default())?;
                        if c.is_array() || attr.is_append() {
                            if !matches!(obj.get(c.name()), Some(Value::Array(_))) {
                                obj.insert(c.name().to_owned(), Value::Array(Vec::new()));
                            }
                            let Some(Value::Array(list)) = obj.get_mut(c.name()) else { unreachable!() };
                            set_array_item(list, c.index(), val_node);
                        } else {
                            obj.insert(c.name().to_owned(), val_node);
                        }
                    }
                    OperationType::Delete => {
                        if c.is_array() {
                            if let Some(Value::Array(list)) = obj.get_mut(c.name()) {
                                // ArrayNode.remove(index) ignores an index past the end.
                                let index = c.index() as usize;
                                if index < list.len() {
                                    list.remove(index);
                                }
                            }
                        } else {
                            obj.shift_remove(c.name());
                        }
                    }
                }
            } else {
                // `nested.get(name)` is null on anything but an object holding the name; the cast to ObjectNode
                // that follows fails on a non-object.
                let exists = matches!(nested, Value::Object(map) if map.contains_key(c.name()));
                if !exists {
                    let node = if c.is_array() { Value::Array(Vec::new()) } else { Value::Object(Map::new()) };
                    as_object(nested)?.insert(c.name().to_owned(), node);
                }
                let Value::Object(map) = nested else { unreachable!() };
                nested = map.get_mut(c.name()).expect("present");
            }
        }
    }
    Ok(())
}

// `(ObjectNode) nested`: upstream's ClassCastException, a RuntimeException.
fn as_object(node: &mut Value) -> Result<&mut Map<String, Value>> {
    match node {
        Value::Object(map) => Ok(map),
        other => Err(CliError::runtime(format!(
            "class com.fasterxml.jackson.databind.node.{} cannot be cast to class com.fasterxml.jackson.databind.node.ObjectNode",
            jackson_node_class(other)
        ))),
    }
}

fn jackson_node_class(node: &Value) -> &'static str {
    match node {
        Value::Null => "NullNode",
        Value::Bool(_) => "BooleanNode",
        Value::Number(_) => "NumericNode",
        Value::String(_) => "TextNode",
        Value::Array(_) => "ArrayNode",
        Value::Object(_) => "ObjectNode",
    }
}

fn set_array_item(list: &mut Vec<Value>, index: i32, val_node: Value) {
    if index == -1 {
        list.push(val_node);
        return;
    }
    let index = index as usize;
    while list.len() < index + 1 {
        list.push(Value::Null);
    }
    list[index] = val_node;
}

/// `ReflectionUtil.valueToJsonNode`: the value as JSON when it parses as one document (surrounding whitespace
/// allowed, nothing after it); blank is Jackson's MissingNode, written as null; otherwise a string, with one pair of
/// surrounding quotes (`'` or `"`) removed.
pub fn value_to_json_node(val: &str) -> Result<Value> {
    if val.trim_matches(is_json_whitespace).is_empty() {
        return Ok(Value::Null);
    }
    if let Ok(node) = json::parse(val) {
        return Ok(node);
    }
    if val.starts_with(['\'', '"']) {
        return unquote(val).map(Value::String);
    }
    Ok(Value::String(val.to_owned()))
}

fn is_json_whitespace(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\n' | '\r')
}

fn unquote(val: &str) -> Result<String> {
    if !val.ends_with(['\'', '"']) {
        return Err(CliError::runtime(format!("Invalid string value: {val}")));
    }
    // `val.substring(1, val.length() - 1)`: a lone quote is begin 1 > end 0.
    if val.len() < 2 {
        let len = val.encode_utf16().count();
        return Err(CliError::runtime(format!("Range [1, {}) out of bounds for length {len}", len - 1)));
    }
    Ok(val[1..val.len() - 1].to_owned())
}

/// `ReflectionUtil.merge(source, dest)`: copies `source`'s fields into `dest`, recursing into objects present in
/// both; an array replaces an array, a scalar replaces anything that is not an object or array.
pub fn merge(source: &Value, dest: &mut Map<String, Value>) -> Result<()> {
    let Value::Object(source) = source else {
        return Err(CliError::runtime(format!("Not a JSON object: {}", json::to_compact_string(source))));
    };
    for (name, node) in source {
        match dest.get_mut(name) {
            Some(Value::Object(dest_node)) => match node {
                Value::Object(_) => merge(node, dest_node)?,
                _ => return Err(incompatible(name, node)),
            },
            Some(Value::Array(_)) => match node {
                Value::Array(_) => {
                    dest.insert(name.clone(), node.clone());
                }
                _ => return Err(incompatible(name, node)),
            },
            _ => {
                dest.insert(name.clone(), node.clone());
            }
        }
    }
    Ok(())
}

fn incompatible(name: &str, node: &Value) -> CliError {
    CliError::runtime(format!("Attribute is of incompatible type - {name}: {}", json::to_compact_string(node)))
}

/// `CmdStdinContext`: a document from `--file` (or stdin) or built from attributes, with its text.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct CmdStdinContext {
    pub result: Option<Value>,
    pub content: Option<String>,
}

impl CmdStdinContext {
    /// `CmdStdinContext.mergeAttributes(ctx, newObject, attrs)`: applies `attrs` to the context's document, or to
    /// `new_object` when there is none, and stores the result and its compact JSON text.
    pub fn merge_attributes(
        mut self,
        new_object: Map<String, Value>,
        attrs: &[AttributeOperation],
    ) -> Result<CmdStdinContext> {
        let mut result = match self.result.take() {
            Some(node @ Value::Object(_)) => node,
            Some(node) => {
                return Err(CliError::runtime(format!("Not a JSON object: {}", json::to_compact_string(&node))));
            }
            None => Value::Object(new_object),
        };
        if let Err(e) = set_attributes(&mut result, attrs) {
            if let Some(name) = e.attribute_name() {
                let message = format!(
                    "Failed to set attribute '{name}' on document type 'com.fasterxml.jackson.databind.node.ObjectNode'"
                );
                return Err(CliError::runtime(message).caused_by(e));
            }
            return Err(e);
        }
        // `JsonSerialization.writeValueAsString`: Keycloak's compact mapper.
        self.content = Some(json::to_compact_string(&result));
        self.result = Some(result);
        Ok(self)
    }
}

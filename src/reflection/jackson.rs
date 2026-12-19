//! Jackson's typed binding of kcreg's representations, as `JsonSerialization.readValue(text, X.class)` and
//! `JsonSerialization.writeValueAsString(x)` / `writeValueAsPrettyString(x)` do it for the classes of
//! [`super::representations`]: an instance is a JSON object keyed by property names, holding what the Java object's
//! properties hold.
//!
//! Reading starts from what `new X()` holds (its defaults), rejects names the bean does not know
//! (`UnrecognizedPropertyException`, unless the class ignores unknown properties or has an any-setter), coerces
//! scalars the way Jackson's default coercions do, and leaves a primitive at its default for a JSON `null`. Writing
//! lists the properties in Jackson's order and leaves out nulls (`JsonInclude.Include.NON_NULL`).
//!
//! Setter and getter logic upstream has beyond plain fields is reproduced where kcreg's documents reach it:
//! `ClientRepresentation.getAuthorizationServicesEnabled()` (true whenever `authorizationSettings` is set) and
//! `ResourceRepresentation.setUri` (`uri` read into `uris`).

use serde_json::{Map, Number, Value};

use super::registration::{Class, JavaType};
use crate::json;

/// Why a document does not read as a class.
#[derive(Debug, Clone, PartialEq)]
pub enum ReadError {
    /// `UnrecognizedPropertyException`: a name the bean does not know.
    Unrecognized { property: String, class: &'static str },
    /// `MismatchedInputException` and its kin: a value of the wrong shape.
    Mismatch(String),
}

impl std::fmt::Display for ReadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ReadError::Unrecognized { property, class } => {
                write!(f, "Unrecognized field \"{property}\" (class {class}), not marked as ignorable")
            }
            ReadError::Mismatch(message) => f.write_str(message),
        }
    }
}

impl std::error::Error for ReadError {}

/// What `new X()` holds: the defaults its fields are initialised with.
pub fn new_instance(class: &'static Class) -> Map<String, Value> {
    match class.bean.and_then(|b| b.defaults) {
        Some(defaults) => match json::parse(defaults) {
            Ok(Value::Object(map)) => map,
            _ => Map::new(),
        },
        None => Map::new(),
    }
}

/// `readValue(value, class)`.
pub fn read(class: &'static Class, value: &Value) -> Result<Map<String, Value>, ReadError> {
    match value {
        Value::Object(map) => read_object(class, map),
        other => Err(mismatch(&JavaType::Object(class), other)),
    }
}

fn read_object(class: &'static Class, map: &Map<String, Value>) -> Result<Map<String, Value>, ReadError> {
    let Some(bean) = class.bean else {
        // A class described without its bean (a test's): a plain bean of its fields.
        let mut out = Map::new();
        for (name, value) in map {
            let field = class
                .field(name)
                .filter(|f| !f.is_static)
                .ok_or_else(|| ReadError::Unrecognized { property: name.clone(), class: class.name })?;
            let v = read_as(value, &field.ty)?;
            if !v.is_null() {
                out.insert(name.clone(), v);
            }
        }
        return Ok(out);
    };
    let mut instance = new_instance(class);
    for (name, value) in map {
        let Some(property) = bean.deserialized.iter().find(|p| p.name == name) else {
            if bean.known.contains(&name.as_str()) || bean.ignore_unknown {
                continue;
            }
            if bean.any_setter {
                // The any-setter puts the raw value into the map its any-getter writes.
                if let Some(any) = bean.properties.iter().find(|p| matches!(p.ty, JavaType::Map(..))) {
                    let claims = instance.entry(any.name).or_insert_with(|| Value::Object(Map::new()));
                    if let Value::Object(claims) = claims {
                        claims.insert(name.clone(), value.clone());
                    }
                    continue;
                }
            }
            return Err(ReadError::Unrecognized { property: name.clone(), class: class.name });
        };
        let read = read_as(value, &property.ty)?;
        if class.name == RESOURCE_REPRESENTATION && name == "uri" {
            // `setUri`: a non-blank value becomes the only one of `uris`.
            if let Value::String(uri) = &read
                && !uri.trim().is_empty()
            {
                instance.insert("uris".to_owned(), Value::Array(vec![read.clone()]));
            }
            continue;
        }
        if read.is_null() {
            if !property.ty.is_primitive() {
                instance.shift_remove(name);
            }
        } else {
            instance.insert(name.clone(), read);
        }
    }
    Ok(instance)
}

const RESOURCE_REPRESENTATION: &str = "org.keycloak.representations.idm.authorization.ResourceRepresentation";
const CLIENT_REPRESENTATION: &str = "org.keycloak.representations.idm.ClientRepresentation";

fn mismatch(ty: &JavaType, value: &Value) -> ReadError {
    ReadError::Mismatch(format!(
        "Cannot deserialize value of type `{}` from {}",
        ty.java_class_name(),
        json::to_compact_string(value)
    ))
}

/// Jackson's `readValue` of an already parsed JSON value as `ty`: the default coercions (scalars to String, numeric
/// and boolean strings to numbers and booleans, floats truncated to integers, `""` to null), beans read by
/// [`read`]; the result is the value the Java object holds, `null` for Java's null.
pub fn read_as(value: &Value, ty: &JavaType) -> Result<Value, ReadError> {
    let fail = || mismatch(ty, value);
    if value.is_null() {
        return Ok(Value::Null);
    }
    match ty {
        JavaType::Any => Ok(value.clone()),
        JavaType::String => match value {
            Value::String(_) => Ok(value.clone()),
            Value::Number(n) => Ok(Value::String(n.to_string())),
            Value::Bool(b) => Ok(Value::String(b.to_string())),
            _ => Err(fail()),
        },
        JavaType::Integer | JavaType::Long | JavaType::PrimInt | JavaType::PrimLong => {
            let (min, max) = if matches!(ty, JavaType::Integer | JavaType::PrimInt) {
                (i32::MIN as i64, i32::MAX as i64)
            } else {
                (i64::MIN, i64::MAX)
            };
            let n = match value {
                Value::Number(n) => {
                    let t = n.to_string();
                    if t.contains(['.', 'e', 'E']) {
                        Some(t.parse::<f64>().map_err(|_| fail())?.trunc() as i64)
                    } else {
                        Some(t.parse::<i64>().map_err(|_| fail())?)
                    }
                }
                Value::String(s) if s.trim().is_empty() => None,
                Value::String(s) => Some(s.trim().parse::<i64>().map_err(|_| fail())?),
                _ => return Err(fail()),
            };
            match n {
                None => Ok(Value::Null),
                Some(n) if n < min || n > max => Err(fail()),
                Some(n) => Ok(Value::from(n)),
            }
        }
        JavaType::Float | JavaType::Double => {
            let d = match value {
                Value::Number(n) => n.to_string().parse::<f64>().map_err(|_| fail())?,
                Value::String(s) if s.trim().is_empty() => return Ok(Value::Null),
                Value::String(s) => s.trim().parse::<f64>().map_err(|_| fail())?,
                _ => return Err(fail()),
            };
            let text = if matches!(ty, JavaType::Float) {
                // `Float.toString`: the shortest float digits, written the way Java writes them.
                json::java_double_to_string(format!("{}", d as f32).parse::<f64>().unwrap_or(d))
            } else {
                json::java_double_to_string(d)
            };
            Ok(serde_json::from_str::<Number>(&text).map(Value::Number).unwrap_or(Value::Null))
        }
        JavaType::Boolean | JavaType::PrimBoolean => match value {
            Value::Bool(_) => Ok(value.clone()),
            Value::String(s) if s.trim().is_empty() => Ok(Value::Null),
            Value::String(s) if s.trim().eq_ignore_ascii_case("true") => Ok(Value::Bool(true)),
            Value::String(s) if s.trim().eq_ignore_ascii_case("false") => Ok(Value::Bool(false)),
            Value::Number(n) if !n.to_string().contains(['.', 'e', 'E']) => {
                Ok(Value::Bool(!n.to_string().trim_start_matches(['-', '0']).is_empty()))
            }
            _ => Err(fail()),
        },
        JavaType::List(item) | JavaType::Set(item) | JavaType::Array(item) => match value {
            Value::Array(items) => Ok(Value::Array(items.iter().map(|v| read_as(v, item)).collect::<Result<_, _>>()?)),
            _ => Err(fail()),
        },
        JavaType::Map(_, item) => match value {
            Value::Object(map) => {
                let mut out = Map::new();
                for (k, v) in map {
                    out.insert(k.clone(), read_as(v, item)?);
                }
                Ok(Value::Object(out))
            }
            _ => Err(fail()),
        },
        JavaType::Enum(class) => {
            let constants: Vec<&str> = class
                .fields
                .iter()
                .filter(|f| f.is_static && matches!(f.ty, JavaType::Enum(c) if std::ptr::eq(c, *class)))
                .map(|f| f.name)
                .collect();
            match value {
                Value::String(s) if constants.contains(&s.as_str()) => Ok(value.clone()),
                // `FAIL_ON_NUMBERS_FOR_ENUMS` is off: an index picks the constant.
                Value::Number(n) => match n.as_u64().and_then(|i| constants.get(i as usize)) {
                    Some(name) => Ok(Value::String((*name).to_owned())),
                    None => Err(fail()),
                },
                _ => Err(fail()),
            }
        }
        JavaType::Object(class) => read(class, value).map(Value::Object),
    }
}

/// `writeValueAsString(instance)` as a JSON tree: the bean's properties in order, nulls left out, nested values
/// written by their property types; `json::to_pretty_string` / `json::to_compact_string` print it as Jackson does.
pub fn write(class: &'static Class, instance: &Map<String, Value>) -> Value {
    let Some(bean) = class.bean else {
        return Value::Object(Map::new());
    };
    let mut out = Map::new();
    if bean.empty_bean {
        return Value::Object(out);
    }
    for property in bean.properties {
        let mut value = instance.get(property.name).cloned().unwrap_or(Value::Null);
        if class.name == CLIENT_REPRESENTATION
            && property.name == "authorizationServicesEnabled"
            && instance.get("authorizationSettings").is_some_and(|v| !v.is_null())
        {
            value = Value::Bool(true);
        }
        if value.is_null() {
            continue;
        }
        if bean.any_setter && matches!(property.ty, JavaType::Map(..)) {
            // The any-getter: its entries are written as the bean's own.
            if let Value::Object(claims) = value {
                for (k, v) in claims {
                    if !v.is_null() {
                        out.insert(k, v);
                    }
                }
            }
            continue;
        }
        out.insert(property.name.to_owned(), write_as(&property.ty, &value));
    }
    Value::Object(out)
}

fn write_as(ty: &JavaType, value: &Value) -> Value {
    match (ty, value) {
        (JavaType::Object(class), Value::Object(map)) => write(class, map),
        (JavaType::List(item) | JavaType::Set(item) | JavaType::Array(item), Value::Array(items)) => {
            Value::Array(items.iter().map(|v| write_as(item, v)).collect())
        }
        (JavaType::Map(_, item), Value::Object(map)) => {
            // `setSerializationInclusion(NON_NULL)` covers map contents too.
            Value::Object(
                map.iter().filter(|(_, v)| !v.is_null()).map(|(k, v)| (k.clone(), write_as(item, v))).collect(),
            )
        }
        _ => value.clone(),
    }
}

//! kcreg's `org.keycloak.client.registration.cli.ReflectionUtil`: `-s`/`-d` attribute operations applied to a typed
//! representation (a `ClientRepresentation`, an OIDC client document), through Java reflection upstream.
//!
//! Reflection is replaced by a static description of the Java class ([`Class`], its fields and their generic
//! [`JavaType`]s); an instance is a JSON object whose absent fields are Java's nulls. A value reached through a map
//! is untyped, as one parsed with `readValue(value, Map.class)` is upstream (kcreg's representations hold only
//! scalars in their maps, so that is exact for them). The conversions follow upstream's `convertValueToType`, and
//! Jackson's coercions where upstream hands a value to `JsonSerialization.readValue(value, type)`.

use indexmap::IndexMap;
use serde_json::{Map, Number, Value};

use crate::attr::{AttributeKey, AttributeOperation, Component, OperationType};
use crate::error::{CliError, Result};
use crate::json;

/// A Java class with bean fields: its name (`getName()`), declared fields in declaration order, superclass, and the
/// Jackson bean `JsonSerialization`'s mappers make of it (none for an enum or abstract class).
#[derive(Debug)]
pub struct Class {
    pub name: &'static str,
    pub fields: &'static [Field],
    pub superclass: Option<&'static Class>,
    pub bean: Option<&'static Bean>,
}

/// A declared field, its generic type, whether it is static, and the Jackson property it backs (an instance is a
/// JSON object keyed by property names; a field backing none is kept under its own name).
#[derive(Debug)]
pub struct Field {
    pub name: &'static str,
    pub ty: JavaType,
    pub is_static: bool,
    pub json: Option<&'static str>,
}

impl Field {
    /// The key of this field's value in an instance.
    pub fn key(&self) -> &'static str {
        self.json.unwrap_or(self.name)
    }
}

/// A class as a Jackson bean: the properties it writes, in order; the ones it reads (setters and fields, with their
/// types); every name it knows (ignorable ones included); `@JsonIgnoreProperties(ignoreUnknown = true)`; whether it
/// has an any-setter (its any-getter is the property of that name, written flattened); what `new X()` writes
/// (`None` without a no-argument constructor); and whether it has no properties at all (written as `{}`).
#[derive(Debug)]
pub struct Bean {
    pub properties: &'static [Property],
    pub deserialized: &'static [Property],
    pub known: &'static [&'static str],
    pub ignore_unknown: bool,
    pub any_setter: bool,
    pub defaults: Option<&'static str>,
    pub empty_bean: bool,
}

/// A Jackson property: its JSON name and type.
#[derive(Debug)]
pub struct Property {
    pub name: &'static str,
    pub ty: JavaType,
}

/// A field's generic Java type, as far as upstream's reflection distinguishes it.
#[derive(Debug, Clone, Copy)]
pub enum JavaType {
    String,
    Boolean,
    Integer,
    Long,
    Float,
    Double,
    /// `boolean`.
    PrimBoolean,
    /// `int`.
    PrimInt,
    /// `long`.
    PrimLong,
    /// `java.lang.Object`.
    Any,
    /// `List<T>`.
    List(&'static JavaType),
    /// `T[]`.
    Array(&'static JavaType),
    /// `Set<T>`.
    Set(&'static JavaType),
    /// `Map<K, V>`.
    Map(&'static JavaType, &'static JavaType),
    /// A bean class.
    Object(&'static Class),
    /// An enum class.
    Enum(&'static Class),
}

impl JavaType {
    /// `ReflectionUtil.isBasicType`.
    pub fn is_basic(&self) -> bool {
        matches!(
            self,
            JavaType::String
                | JavaType::Boolean
                | JavaType::Integer
                | JavaType::Long
                | JavaType::Float
                | JavaType::Double
                | JavaType::PrimBoolean
                | JavaType::PrimInt
                | JavaType::PrimLong
        )
    }

    /// A primitive: never null, its default when absent.
    pub fn is_primitive(&self) -> bool {
        matches!(self, JavaType::PrimBoolean | JavaType::PrimInt | JavaType::PrimLong)
    }

    pub fn java_class_name(&self) -> String {
        match self {
            JavaType::String => "java.lang.String".into(),
            JavaType::Boolean => "java.lang.Boolean".into(),
            JavaType::Integer => "java.lang.Integer".into(),
            JavaType::Long => "java.lang.Long".into(),
            JavaType::Float => "java.lang.Float".into(),
            JavaType::Double => "java.lang.Double".into(),
            JavaType::PrimBoolean => "boolean".into(),
            JavaType::PrimInt => "int".into(),
            JavaType::PrimLong => "long".into(),
            JavaType::Any => "java.lang.Object".into(),
            JavaType::List(_) => "java.util.List".into(),
            JavaType::Set(_) => "java.util.Set".into(),
            JavaType::Array(item) => format!("[{}", item.array_component_name()),
            JavaType::Map(..) => "java.util.Map".into(),
            JavaType::Object(class) | JavaType::Enum(class) => class.name.into(),
        }
    }

    /// `Class.getName()` of this type as an array's component (`Ljava.lang.String;`).
    fn array_component_name(&self) -> String {
        match self {
            JavaType::PrimBoolean => "Z".into(),
            JavaType::PrimInt => "I".into(),
            JavaType::PrimLong => "J".into(),
            JavaType::Array(_) => self.java_class_name(),
            other => format!("L{};", other.java_class_name()),
        }
    }

    /// `getTypeString(field.getType(), field)` for a field of this type: `string`, `int`, `long`, `float`,
    /// `double`, `boolean`, `array (…)`, `object (…)`, `object`.
    pub fn type_string(&self) -> String {
        match self {
            JavaType::List(_) | JavaType::Array(_) | JavaType::Map(..) => self.arg_type_string(),
            // A raw `Set` is neither a list nor a map.
            JavaType::Set(_) => "object".into(),
            other => other.arg_type_string(),
        }
    }

    /// `getTypeString(type, null)` for a generic type (a type argument, or a field's generic type, as `attrs` prints
    /// the attribute it resolved).
    pub fn arg_type_string(&self) -> String {
        match self {
            JavaType::String => "string".into(),
            JavaType::Integer | JavaType::PrimInt => "int".into(),
            JavaType::Long | JavaType::PrimLong => "long".into(),
            JavaType::Float => "float".into(),
            JavaType::Double => "double".into(),
            JavaType::Boolean | JavaType::PrimBoolean => "boolean".into(),
            JavaType::List(item) | JavaType::Array(item) => format!("array ({})", item.arg_type_string()),
            JavaType::Set(item) => format!("object ({})", item.arg_type_string()),
            JavaType::Map(key, value) => format!("object ({}, {})", key.arg_type_string(), value.arg_type_string()),
            JavaType::Object(_) | JavaType::Enum(_) | JavaType::Any => "object".into(),
        }
    }

    /// The declared fields `getAttrFieldsForType` finds for this type: a class's own, none for a list or map; a
    /// `Set`, `Object` or basic type has none the port describes.
    pub fn attr_fields(&self) -> &'static [Field] {
        match self {
            JavaType::Object(class) | JavaType::Enum(class) => class.fields,
            _ => &[],
        }
    }
}

impl Class {
    /// The field named `name` declared on this class (not its superclasses): `getAttrFieldsForType(type).get(name)`.
    pub fn declared_field(&self, name: &str) -> Option<&'static Field> {
        self.fields.iter().find(|f| f.name == name)
    }

    /// The field named `name` on this class or the nearest superclass declaring it.
    pub fn field(&'static self, name: &str) -> Option<&'static Field> {
        let mut class = Some(self);
        while let Some(c) = class {
            if let Some(f) = c.declared_field(name) {
                return Some(f);
            }
            class = c.superclass;
        }
        None
    }

    /// The instance as Jackson writes it ([`super::jackson::write`]); a class described without its bean (a test's)
    /// as a plain bean: declared fields in order, superclass fields first, nulls left out.
    pub fn to_ordered_json(&'static self, instance: &Map<String, Value>) -> Map<String, Value> {
        if self.bean.is_some() {
            return match super::jackson::write(self, instance) {
                Value::Object(map) => map,
                _ => Map::new(),
            };
        }
        let mut chain = Vec::new();
        let mut class = Some(self);
        while let Some(c) = class {
            chain.push(c);
            class = c.superclass;
        }
        let mut out = Map::new();
        for c in chain.into_iter().rev() {
            for f in c.fields.iter().filter(|f| !f.is_static) {
                if let Some(v) = instance.get(f.key()).filter(|v| !v.is_null()) {
                    let v = match (&f.ty, v) {
                        (JavaType::Object(class), Value::Object(map)) => Value::Object(class.to_ordered_json(map)),
                        _ => v.clone(),
                    };
                    out.insert(f.key().to_owned(), v);
                }
            }
        }
        out
    }

    /// The field named `name` on this class or a superclass, as `setAttributes` looks it up.
    fn lookup(&'static self, name: &str) -> Option<&'static Field> {
        self.field(name)
    }
}

/// What upstream's `nested.getClass()` is while walking a key.
#[derive(Clone, Copy)]
enum Runtime {
    /// A bean of a known class.
    Bean(&'static Class),
    /// An untyped `LinkedHashMap` (a map field's value, or anything inside one).
    Map,
    /// A list reached without an index, or any other non-bean, non-map value: it has no attributes.
    Opaque,
}

fn runtime_of(ty: &JavaType, value: &Value) -> Runtime {
    match (ty, value) {
        (JavaType::Object(class), Value::Object(_)) => Runtime::Bean(class),
        (JavaType::Map(..), Value::Object(_)) => Runtime::Map,
        _ => Runtime::Opaque,
    }
}

/// `ReflectionUtil.setAttributes(client, attrs)` on an instance of `class`.
pub fn set_attributes(
    class: &'static Class,
    client: &mut Map<String, Value>,
    attrs: &[AttributeOperation],
) -> Result<()> {
    for item in attrs {
        set_attribute(class, client, item)?;
    }
    Ok(())
}

fn set_attribute(class: &'static Class, client: &mut Map<String, Value>, item: &AttributeOperation) -> Result<()> {
    let walk = Walk { class, item, attr: item.key().to_string() };
    walk.step(client, Runtime::Bean(class), 0)
}

/// One operation's walk down its key; each step handles one component and recurses into the next.
struct Walk<'a> {
    class: &'static Class,
    item: &'a AttributeOperation,
    attr: String,
}

impl Walk<'_> {
    fn unknown(&self, c: &Component) -> CliError {
        CliError::attribute(&self.attr, format!("Unknown attribute '{}' on class {}", c.name(), self.class.name))
    }

    fn failed(&self, what: &str) -> impl Fn(CliError) -> CliError + '_ {
        let message = format!("{what} {}", self.attr);
        move |e| CliError::attribute(&self.attr, message.clone()).caused_by(e)
    }

    fn raw_value(&self) -> Option<JValue> {
        self.item.value().map(|v| JValue::String(v.to_owned()))
    }

    fn step(&self, nested: &mut Map<String, Value>, runtime: Runtime, i: usize) -> Result<()> {
        let key = self.item.key();
        let cs = key.components();
        let c = &cs[i];
        let last = i == cs.len() - 1;
        let field = match runtime {
            Runtime::Map => None,
            Runtime::Bean(class) => Some(class.lookup(c.name()).ok_or_else(|| self.unknown(c))?),
            Runtime::Opaque => return Err(self.unknown(c)),
        };
        // Where the value lives in the instance: the Jackson property the field backs, or the map key.
        let slot = field.map_or(c.name(), |f| f.key());

        match field.map(|f| f.ty) {
            Some(ty) if ty.is_basic() => {
                if !last {
                    return Err(CliError::attribute(
                        &self.attr,
                        format!("Attribute is of primitive type, and can't be nested further: {c}"),
                    ));
                }
                let val =
                    convert_value_to_type(self.raw_value(), &ty).map_err(self.failed("Failed to set attribute"))?;
                if val.is_null() && ty.is_primitive() {
                    // `field.set(nested, null)` on a primitive field.
                    return Err(CliError::attribute(&self.attr, format!("Failed to set attribute {}", self.attr)));
                }
                set_field(nested, slot, val);
                Ok(())
            }
            Some(JavaType::Array(item_ty)) => {
                // An array is a list to `isListType`, but never a `java.util.List`.
                let array_class = JavaType::Array(item_ty).java_class_name();
                let present = nested.get(slot).is_some_and(|v| !v.is_null());
                if !last {
                    if !present {
                        return Err(null_pointer(&self.attr));
                    }
                    return Err(CliError::runtime(format!(
                        "class {array_class} cannot be cast to class java.util.List ({array_class} and java.util.List are in module java.base of loader 'bootstrap')"
                    )));
                }
                if (c.index() >= 0 || key.is_append()) && present {
                    return Err(CliError::attribute(
                        &self.attr,
                        format!("Failed to get list attribute: {}", self.attr),
                    ));
                }
                Err(CliError::runtime(format!("Failed to instantiate a list type: class {array_class}")))
            }
            Some(JavaType::List(item_ty)) => {
                if !last {
                    let Some(Value::Array(list)) = nested.get_mut(slot) else {
                        return Err(null_pointer(&self.attr));
                    };
                    if c.index() < 0 {
                        // The list itself: it has no attributes, so the next component is unknown.
                        return Err(self.unknown(&cs[i + 1]));
                    }
                    let idx = c.index() as usize;
                    if idx >= list.len() {
                        return Err(out_of_bounds(&self.attr, c));
                    }
                    let next = runtime_of(item_ty, &list[idx]);
                    return match &mut list[idx] {
                        Value::Object(map) => self.step(map, next, i + 1),
                        Value::Null => Err(null_pointer(&self.attr)),
                        _ => Err(self.unknown(&cs[i + 1])),
                    };
                }
                // Upstream converts list items to the type argument when it is a class, else to String.
                let itype: JavaType = match item_ty {
                    JavaType::List(_) | JavaType::Map(..) | JavaType::Set(_) | JavaType::Array(_) => JavaType::String,
                    other => *other,
                };
                if c.index() >= 0 || key.is_append() {
                    if !matches!(nested.get(slot), Some(Value::Array(_))) {
                        nested.insert(slot.to_owned(), Value::Array(Vec::new()));
                    }
                    let Some(Value::Array(target)) = nested.get_mut(slot) else { unreachable!() };
                    if c.index() >= 0 && c.index() as usize >= target.len() {
                        return Err(out_of_bounds(&self.attr, c));
                    }
                    let fail = self.failed("Failed to set list attribute");
                    if key.is_append() {
                        let value = convert_value_to_type(self.raw_value(), &itype).map_err(fail)?;
                        if c.index() >= 0 {
                            target.insert(c.index() as usize, value);
                        } else {
                            target.push(value);
                        }
                    } else if self.item.kind() == OperationType::Set {
                        target[c.index() as usize] = convert_value_to_type(self.raw_value(), &itype).map_err(fail)?;
                    } else {
                        target.remove(c.index() as usize);
                    }
                } else {
                    // The whole list: a new one, filled from the value when setting; deleting leaves it empty.
                    let mut value = Vec::new();
                    if self.item.kind() == OperationType::Set {
                        value = convert_value_to_list(self.item.value().unwrap_or_default(), &itype)?;
                    }
                    nested.insert(slot.to_owned(), Value::Array(value));
                }
                Ok(())
            }
            field_ty => {
                // A bean, map, set or enum field, or a key inside an untyped map.
                if !last {
                    let exists = nested.get(slot).is_some_and(|v| !v.is_null());
                    if !exists {
                        match field_ty {
                            None => return Err(CliError::runtime("Creating nested object trees not supported")),
                            Some(JavaType::Object(class)) => {
                                nested.insert(slot.to_owned(), Value::Object(super::jackson::new_instance(class)));
                            }
                            // `Map.class.newInstance()` fails: an interface cannot be instantiated.
                            Some(_) => {
                                return Err(CliError::attribute(
                                    &self.attr,
                                    format!("Failed to set attribute {}", self.attr),
                                ));
                            }
                        }
                    }
                    let value = nested.get_mut(slot).expect("present");
                    let next = match field_ty {
                        Some(ty) => runtime_of(&ty, value),
                        None if value.is_object() => Runtime::Map,
                        None => Runtime::Opaque,
                    };
                    match value {
                        Value::Object(map) => self.step(map, next, i + 1),
                        // A scalar or list where an object was expected: it has no such attribute.
                        _ => Err(self.unknown(&cs[i + 1])),
                    }
                } else if let Some(ty) = field_ty {
                    let value =
                        convert_value_to_type(self.raw_value(), &ty).map_err(self.failed("Failed to set attribute"))?;
                    set_field(nested, slot, value);
                    Ok(())
                } else {
                    // `map.put(name, value)`: the raw string (null for a delete).
                    let value = self.item.value().map(|v| Value::String(v.to_owned())).unwrap_or(Value::Null);
                    nested.insert(c.name().to_owned(), value);
                    Ok(())
                }
            }
        }
    }
}

fn set_field(nested: &mut Map<String, Value>, name: &str, value: Value) {
    if value.is_null() {
        nested.shift_remove(name);
    } else {
        nested.insert(name.to_owned(), value);
    }
}

fn out_of_bounds(attr: &str, c: &Component) -> CliError {
    CliError::attribute(attr, format!("Array index out of bounds for \"{c}\" in {attr}"))
}

// Upstream dereferences a null list or list item here.
fn null_pointer(attr: &str) -> CliError {
    CliError::attribute(attr, format!("Failed to get attribute in {attr}: null"))
}

/// A Java object as upstream's untyped Jackson parse produces it: what `convertValueToType` switches on.
#[derive(Debug, Clone)]
enum JValue {
    String(String),
    Integer(i32),
    Long(i64),
    BigInteger(String),
    Double(f64),
    Boolean(bool),
    /// A `LinkedHashMap` or `ArrayList`, or a JSON null inside a list.
    Other(Value),
}

impl JValue {
    fn from_untyped(value: &Value) -> JValue {
        match value {
            Value::String(s) => JValue::String(s.clone()),
            Value::Bool(b) => JValue::Boolean(*b),
            Value::Number(n) => {
                let text = n.to_string();
                if text.contains(['.', 'e', 'E']) {
                    JValue::Double(text.parse().unwrap_or(f64::NAN))
                } else if let Ok(i) = text.parse::<i32>() {
                    JValue::Integer(i)
                } else if let Ok(l) = text.parse::<i64>() {
                    JValue::Long(l)
                } else {
                    JValue::BigInteger(text)
                }
            }
            other => JValue::Other(other.clone()),
        }
    }

    fn java_class(&self) -> &'static str {
        match self {
            JValue::String(_) => "java.lang.String",
            JValue::Integer(_) => "java.lang.Integer",
            JValue::Long(_) => "java.lang.Long",
            JValue::BigInteger(_) => "java.math.BigInteger",
            JValue::Double(_) => "java.lang.Double",
            JValue::Boolean(_) => "java.lang.Boolean",
            JValue::Other(Value::Array(_)) => "java.util.ArrayList",
            JValue::Other(_) => "java.util.LinkedHashMap",
        }
    }

    fn to_value(&self) -> Value {
        match self {
            JValue::String(s) => Value::String(s.clone()),
            JValue::Integer(i) => Value::from(*i),
            JValue::Long(l) => Value::from(*l),
            JValue::BigInteger(text) => json::parse(text).unwrap_or(Value::Null),
            JValue::Double(d) => number_from_text(&json::java_double_to_string(*d)),
            JValue::Boolean(b) => Value::Bool(*b),
            JValue::Other(v) => v.clone(),
        }
    }

    /// `String.valueOf(number)`.
    fn number_string(&self) -> Option<String> {
        match self {
            JValue::Integer(i) => Some(i.to_string()),
            JValue::Long(l) => Some(l.to_string()),
            JValue::BigInteger(t) => Some(t.clone()),
            JValue::Double(d) => Some(json::java_double_to_string(*d)),
            _ => None,
        }
    }
}

fn number_from_text(text: &str) -> Value {
    serde_json::from_str::<Number>(text).map(Value::Number).unwrap_or(Value::Null)
}

/// `ReflectionUtil.convertValueToType(value, type)`.
fn convert_value_to_type(value: Option<JValue>, ty: &JavaType) -> Result<Value> {
    let Some(value) = value else {
        return Ok(Value::Null);
    };
    let unable = || {
        let kind = match ty {
            _ if ty.is_primitive() => "",
            JavaType::List(_) | JavaType::Set(_) | JavaType::Map(..) => "interface ",
            _ => "class ",
        };
        CliError::runtime(format!("Unable to handle type [{kind}{}]", ty.java_class_name()))
    };
    match &value {
        JValue::String(s) => match ty {
            JavaType::String => Ok(Value::String(s.clone())),
            JavaType::Boolean => Ok(Value::Bool(s.eq_ignore_ascii_case("true"))),
            JavaType::Integer => java_value_of::<i32>(s).map(Value::from),
            JavaType::Long => java_value_of::<i64>(s).map(Value::from),
            _ => {
                // `JsonSerialization.readValue(value, type)` with the field's raw class: Keycloak's mapper, with
                // Jackson's coercions for a bean; a raw `Map.class` takes the parsed object as it is.
                let parsed: Value =
                    serde_json::from_str(s).map_err(|e| CliError::runtime(e.to_string()).caused_by(e))?;
                match ty {
                    JavaType::Map(..) if parsed.is_object() => Ok(parsed),
                    _ => super::jackson::read_as(&parsed, ty).map_err(|e| CliError::runtime(e.to_string())),
                }
            }
        },
        JValue::Integer(_) | JValue::Long(_) | JValue::BigInteger(_) | JValue::Double(_) => match ty {
            JavaType::Integer => Ok(Value::from(int_value(&value))),
            JavaType::Long => match value {
                JValue::Long(l) => Ok(Value::from(l)),
                _ => Err(class_cast(value.java_class(), "java.lang.Long")),
            },
            JavaType::String => Ok(Value::String(value.number_string().expect("a number"))),
            _ => Err(unable()),
        },
        JValue::Boolean(b) => match ty {
            JavaType::Boolean => Ok(Value::Bool(*b)),
            JavaType::String => Ok(Value::String(b.to_string())),
            _ => Err(unable()),
        },
        JValue::Other(_) => Err(unable()),
    }
}

// `Number.intValue()`.
fn int_value(value: &JValue) -> i32 {
    match value {
        JValue::Integer(i) => *i,
        JValue::Long(l) => *l as i32,
        JValue::Double(d) => *d as i32,
        JValue::BigInteger(t) => {
            // The low 32 bits of the two's complement value.
            let negative = t.starts_with('-');
            let mut low: u32 = 0;
            for b in t.trim_start_matches('-').bytes() {
                low = low.wrapping_mul(10).wrapping_add((b - b'0') as u32);
            }
            if negative { low.wrapping_neg() as i32 } else { low as i32 }
        }
        _ => 0,
    }
}

fn class_cast(from: &str, to: &str) -> CliError {
    CliError::runtime(format!(
        "class {from} cannot be cast to class {to} ({from} and {to} are in module java.base of loader 'bootstrap')"
    ))
}

// `Integer.valueOf(s)` / `Long.valueOf(s)`: optional sign and ASCII digits only.
fn java_value_of<T: std::str::FromStr>(s: &str) -> Result<T> {
    let digits = s.strip_prefix(['+', '-']).unwrap_or(s);
    let fail = || CliError::runtime(format!("For input string: \"{s}\""));
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err(fail());
    }
    s.parse().map_err(|_| fail())
}

/// `ReflectionUtil.convertValueToList(value, itemType)`.
fn convert_value_to_list(value: &str, item_type: &JavaType) -> Result<Vec<Value>> {
    if !value.starts_with('[') {
        return Err(CliError::runtime(format!("List attribute value has to start with '[' - '{value}'")));
    }
    let parsed: Value = serde_json::from_str(value).map_err(|e| {
        if e.is_syntax() || e.is_eof() {
            CliError::runtime(format!("Failed to parse list value: {e}")).caused_by(e)
        } else {
            CliError::runtime(format!("Failed to parse list value: {value}")).caused_by(e)
        }
    })?;
    let Value::Array(items) = parsed else {
        return Err(CliError::runtime(format!("Failed to parse list value: {value}")));
    };
    let mut result = Vec::with_capacity(items.len());
    for item in &items {
        let item = JValue::from_untyped(item);
        if let JValue::Other(Value::Null) = item {
            // `item.getClass()` on a null item.
            return Err(CliError::runtime("Cannot invoke \"Object.getClass()\" because \"item\" is null"));
        }
        if item.java_class() == item_type.java_class_name() {
            result.push(item.to_value());
        } else {
            result.push(convert_value_to_type(Some(item), item_type)?);
        }
    }
    Ok(result)
}

/// `ReflectionUtil.merge(source, dest)`: every non-null field declared on `class` itself (not its superclasses) is
/// copied from `source` to `dest`.
pub fn merge(class: &'static Class, source: &Map<String, Value>, dest: &mut Map<String, Value>) {
    for f in class.fields.iter().filter(|f| !f.is_static) {
        if let Some(v) = source.get(f.key()).filter(|v| !v.is_null()) {
            dest.insert(f.key().to_owned(), v.clone());
        }
    }
}

/// `ReflectionUtil.getAttributeListWithJSonTypes(type, attr)`: the fields declared on the class `attr` leads to,
/// with their type strings; empty when it leads to a basic, list or map field. Upstream's order is its field
/// `HashMap`'s; the port lists declaration order (collection order is not contract).
pub fn get_attribute_list_with_json_types(
    class: &'static Class,
    attr: &AttributeKey,
) -> Result<IndexMap<String, String>> {
    let mut result = IndexMap::new();
    let mut fields = class.fields;
    for c in attr.components() {
        let Some(f) = fields.iter().find(|f| f.name == c.name()) else {
            return Err(CliError::attribute(attr.to_string(), format!("No such attribute: {attr}")));
        };
        match f.ty {
            JavaType::Object(_) | JavaType::Enum(_) | JavaType::Set(_) | JavaType::Any => fields = f.ty.attr_fields(),
            _ => return Ok(result),
        }
    }
    for f in fields {
        result.insert(f.name.to_owned(), f.ty.type_string());
    }
    Ok(result)
}

/// `ReflectionUtil.resolveField(type, attr)`: the field `attr` names, following type arguments (a list's item, a
/// map's value) between components.
pub fn resolve_field(class: &'static Class, attr: &AttributeKey) -> Result<&'static Field> {
    let no_such = || CliError::attribute(attr.to_string(), format!("No such attribute: {attr}"));
    let mut current: Option<&'static Field> = None;
    let mut fields = class.fields;
    for c in attr.components() {
        if let Some(f) = current {
            // The field's generic type, or its last type argument when it has any.
            let ty = match &f.ty {
                JavaType::List(item) | JavaType::Set(item) | JavaType::Map(_, item) => item,
                other => other,
            };
            fields = ty.attr_fields();
        }
        current = Some(fields.iter().find(|f| f.name == c.name()).ok_or_else(no_such)?);
    }
    current.ok_or_else(no_such)
}

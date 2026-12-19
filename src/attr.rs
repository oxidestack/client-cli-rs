//! `org.keycloak.client.cli.common.AttributeKey` and `AttributeOperation`: the `-s name=value` / `-d name` attribute
//! paths (`a.b[2]."quoted.key"`, a trailing `+` to append) and the operations built from them.

use crate::error::{CliError, Result};

/// One `.`-separated part of a key: a name and an optional `[index]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Component {
    name: String,
    index: i32,
}

impl Component {
    fn new(name: &str) -> Result<Self> {
        if let Some(stripped) = name.strip_suffix(']') {
            let Some(pos) = stripped.rfind('[') else {
                return Err(CliError::runtime(format!("Invalid attribute key: {name} (']' not allowed here)")));
            };
            let idx = &stripped[pos + 1..];
            let index = java_parse_int(idx).ok_or_else(|| {
                CliError::runtime(format!("Invalid attribute key: {name} (Invalid array index: '[{idx}]')"))
            })?;
            Ok(Self { name: stripped[..pos].to_owned(), index })
        } else {
            Ok(Self { name: name.to_owned(), index: -1 })
        }
    }

    /// `isArray()`: an index was given (a negative one counts as none, as upstream).
    pub fn is_array(&self) -> bool {
        self.index >= 0
    }

    /// `getIndex()`: `-1` without an index.
    pub fn index(&self) -> i32 {
        self.index
    }

    pub fn name(&self) -> &str {
        &self.name
    }
}

impl std::fmt::Display for Component {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.index != -1 { write!(f, "{}[{}]", self.name, self.index) } else { f.write_str(&self.name) }
    }
}

// `Integer.parseInt`: optional sign, ASCII digits, within i32.
fn java_parse_int(s: &str) -> Option<i32> {
    let digits = s.strip_prefix(['+', '-']).unwrap_or(s);
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse().ok()
}

/// An attribute path.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AttributeKey {
    components: Vec<Component>,
    append: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum State {
    Start,
    Quoted,
    Unquoted,
    End,
}

impl AttributeKey {
    /// `new AttributeKey()`: the empty path.
    pub fn empty() -> Self {
        Self::default()
    }

    /// `new AttributeKey(key)`.
    pub fn parse(key: &str) -> Result<Self> {
        let (key, append) = match key.strip_suffix('+') {
            Some(k) => (k, true),
            None => (key, false),
        };
        Ok(Self { components: parse_components(key)?, append })
    }

    /// `getComponents()`.
    pub fn components(&self) -> &[Component] {
        &self.components
    }

    /// `isAppend()`: the key ended in `+`.
    pub fn is_append(&self) -> bool {
        self.append
    }
}

fn parse_components(key: &str) -> Result<Vec<Component>> {
    if key.is_empty() {
        return Ok(Vec::new());
    }
    // Positions in messages are Java's: 1-based UTF-16 units.
    let invalid = |pos: usize| CliError::runtime(format!("Invalid attribute key: {key} (at position {pos})"));

    let mut cs = Vec::new();
    let mut sb = String::new();
    let mut state = State::Start;
    let mut pos = 0usize;
    for c in key.chars() {
        match state {
            State::Start => {
                if c == '"' {
                    state = State::Quoted;
                } else if c == '.' {
                    return Err(invalid(pos + 1));
                } else {
                    state = State::Unquoted;
                    sb.push(c);
                }
            }
            State::Quoted => {
                if c == '"' {
                    state = State::End;
                } else {
                    sb.push(c);
                }
            }
            State::Unquoted | State::End => {
                if c == '.' {
                    state = State::Start;
                    cs.push(Component::new(&sb)?);
                    sb.clear();
                } else if state == State::End || c == '"' {
                    return Err(invalid(pos + 1));
                } else {
                    sb.push(c);
                }
            }
        }
        pos += c.len_utf16();
    }

    let ok = if !sb.is_empty() {
        if state == State::Unquoted || state == State::End {
            cs.push(Component::new(&sb)?);
            true
        } else {
            false
        }
    } else {
        state == State::End
    };
    if !ok {
        return Err(invalid(pos));
    }
    Ok(cs)
}

impl std::fmt::Display for AttributeKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        for (i, c) in self.components.iter().enumerate() {
            if i > 0 {
                f.write_str(".")?;
            }
            write!(f, "{c}")?;
        }
        Ok(())
    }
}

/// `AttributeOperation.Type`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OperationType {
    Set,
    Delete,
}

/// `AttributeOperation`: set a value at a key, or delete the key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttributeOperation {
    kind: OperationType,
    key: AttributeKey,
    value: Option<String>,
}

impl AttributeOperation {
    /// `new AttributeOperation(SET, key, value)`.
    pub fn set(key: &str, value: impl Into<String>) -> Result<Self> {
        Ok(Self { kind: OperationType::Set, key: AttributeKey::parse(key)?, value: Some(value.into()) })
    }

    /// `new AttributeOperation(DELETE, key)`.
    pub fn delete(key: &str) -> Result<Self> {
        Ok(Self { kind: OperationType::Delete, key: AttributeKey::parse(key)?, value: None })
    }

    /// `getType()`.
    pub fn kind(&self) -> OperationType {
        self.kind
    }

    /// `getKey()`.
    pub fn key(&self) -> &AttributeKey {
        &self.key
    }

    /// `getValue()`: `None` for a delete.
    pub fn value(&self) -> Option<&str> {
        self.value.as_deref()
    }
}

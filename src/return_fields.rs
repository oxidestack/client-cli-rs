//! `org.keycloak.client.cli.util.ReturnFields`: the `--fields` specification (`id,name,attrs(*,-secret)`), a tree of
//! field names to include, with `*` for any field and `-name` for an excluded one.

use indexmap::IndexMap;

use crate::error::{CliError, Result};

/// A parsed `--fields` specification, or one of upstream's three constants.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReturnFields {
    /// `ReturnFields.ALL`: every field at this level, nothing below it.
    All,
    /// `ReturnFields.NONE`: no field.
    None,
    /// `ReturnFields.ALL_RECURSIVELY`: every field at every level.
    AllRecursively,
    /// A parsed specification: field name to its nested specification (`null` upstream when it has none).
    Fields(IndexMap<String, Option<ReturnFields>>),
}

static NONE: ReturnFields = ReturnFields::None;
static ALL: [&str; 1] = ["*"];

#[derive(Clone, Copy, PartialEq, Eq)]
enum TargetState {
    IdentCommaOpen,
    Ident,
    Comma,
    Anything,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum FieldState {
    Start,
    Name,
    End,
}

type Level = (Option<String>, IndexMap<String, Option<ReturnFields>>);

impl ReturnFields {
    /// `new ReturnFields(spec)` with a null spec allowed (it fails as upstream's does).
    pub fn parse_opt(spec: Option<&str>) -> Result<Self> {
        match spec {
            Some(spec) => Self::parse(spec),
            None => Err(CliError::illegal_argument("Fields spec is null or empty!")),
        }
    }

    /// `new ReturnFields(spec)`.
    pub fn parse(spec: &str) -> Result<Self> {
        // Java's `String.trim()` strips every char up to U+0020.
        if spec.trim_matches(|c: char| c <= ' ').is_empty() {
            return Err(CliError::illegal_argument("Fields spec is null or empty!"));
        }
        let error = |i: usize| CliError::runtime(format!("Invalid fields specification at position {i}: {spec}"));

        // The stack of maps being filled. Upstream puts a nested spec into its parent when `(` opens it; here a
        // placeholder keeps that position and the closing `)` fills it. Positions count UTF-16 units, as Java's
        // `char[]` does.
        let mut specs: Vec<Level> = vec![(None, IndexMap::new())];
        let mut token = String::new();
        let mut fld_state = FieldState::Start;
        let mut state = TargetState::Ident;

        let mut i = 0usize;
        for c in spec.chars() {
            if c == ',' {
                if state == TargetState::Ident {
                    return Err(error(i));
                }
                if fld_state == FieldState::Name {
                    specs.last_mut().unwrap().1.insert(std::mem::take(&mut token), None);
                }
                state = TargetState::Ident;
                fld_state = FieldState::Start;
            } else if c == '(' {
                if state != TargetState::IdentCommaOpen && state != TargetState::Anything {
                    return Err(error(i));
                }
                let name = std::mem::take(&mut token);
                specs.last_mut().unwrap().1.insert(name.clone(), Some(ReturnFields::Fields(IndexMap::new())));
                specs.push((Some(name), IndexMap::new()));
                state = TargetState::Ident;
                fld_state = FieldState::Start;
            } else if c == ')' {
                if state != TargetState::Anything {
                    return Err(error(i));
                }
                if fld_state == FieldState::Name {
                    specs.last_mut().unwrap().1.insert(std::mem::take(&mut token), None);
                }
                let (name, map) = specs.pop().unwrap();
                let name = name.expect("a nested spec has a name");
                specs.last_mut().unwrap().1.insert(name, Some(ReturnFields::Fields(map)));

                fld_state = FieldState::End;
                state = if specs.len() > 1 { TargetState::Anything } else { TargetState::Comma };
            } else {
                token.push(c);
                if fld_state == FieldState::Start {
                    fld_state = FieldState::Name;
                    state = if specs.len() > 1 { TargetState::Anything } else { TargetState::IdentCommaOpen };
                }
            }
            i += c.len_utf16();
        }

        if specs.len() > 1 {
            return Err(error(i));
        }
        if !token.is_empty() {
            specs.last_mut().unwrap().1.insert(token, None);
        } else if !(state == TargetState::Anything || state == TargetState::Comma) {
            return Err(error(i));
        }
        Ok(ReturnFields::Fields(specs.pop().unwrap().1))
    }

    /// `child(field)`: the specification for a nested object field; [`ReturnFields::None`] when there is none.
    pub fn child(&self, field: &str) -> &ReturnFields {
        match self {
            ReturnFields::All => &NONE,
            ReturnFields::None | ReturnFields::AllRecursively => self,
            ReturnFields::Fields(fields) => match fields.get(field) {
                Some(Some(child)) => child,
                _ => match fields.get("*") {
                    Some(Some(child)) => child,
                    _ => &NONE,
                },
            },
        }
    }

    /// `included(pathSegments…)`: whether the path, relative to this level, is part of the output.
    pub fn included(&self, path_segments: &[&str]) -> Result<bool> {
        match self {
            ReturnFields::All | ReturnFields::AllRecursively => return Ok(true),
            ReturnFields::None => return Ok(false),
            ReturnFields::Fields(_) => {}
        }
        if path_segments.is_empty() {
            return Err(CliError::illegal_argument("No path specified!"));
        }
        let mut current = Some(self);
        for path in path_segments {
            // `None` is a `null` child upstream (a field given without a nested spec).
            let Some(ReturnFields::Fields(fields)) = current else {
                return Ok(false);
            };
            if fields.contains_key(&format!("-{path}")) {
                return Ok(false);
            }
            if fields.contains_key("*") {
                return Ok(true);
            }
            match fields.get(*path) {
                None => return Ok(false),
                Some(child) => current = child.as_ref(),
            }
        }
        Ok(true)
    }

    /// `excluded(field)`: whether `-field` was given at this level.
    pub fn excluded(&self, field: &str) -> bool {
        match self {
            ReturnFields::Fields(fields) => fields.contains_key(&format!("-{field}")),
            _ => false,
        }
    }

    /// `iterator()`: the field names at this level, in specification order.
    pub fn iter(&self) -> Box<dyn Iterator<Item = &str> + '_> {
        match self {
            ReturnFields::All => Box::new(ALL.iter().copied()),
            ReturnFields::None | ReturnFields::AllRecursively => Box::new(std::iter::empty()),
            ReturnFields::Fields(fields) => Box::new(fields.keys().map(String::as_str)),
        }
    }

    /// `isEmpty()`.
    pub fn is_empty(&self) -> bool {
        match self {
            ReturnFields::All | ReturnFields::AllRecursively => false,
            ReturnFields::None => true,
            ReturnFields::Fields(fields) => fields.is_empty(),
        }
    }

    /// `isAll()`.
    pub fn is_all(&self) -> bool {
        match self {
            ReturnFields::All | ReturnFields::AllRecursively => true,
            ReturnFields::None => false,
            ReturnFields::Fields(fields) => fields.contains_key("*"),
        }
    }

    /// `this == ReturnFields.NONE`.
    pub fn is_none(&self) -> bool {
        matches!(self, ReturnFields::None)
    }
}

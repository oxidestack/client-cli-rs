//! `create`, `get`, `update` and `delete`: upstream's `AbstractRequestCmd` (`processOptions`, `process`) with
//! `CreateCmd`, `GetCmd`, `UpdateCmd`, `DeleteCmd`; and `new-object` (`NewObjectCmd`), which shares its document
//! handling (`CmdStdinContext.parseFileOrStdin`, `mergeAttributes`) and output.

use indexmap::IndexMap;
use serde_json::{Map, Value};

use crate::attr::AttributeOperation;
use crate::cli::ParsedCommand;
use crate::config::ConfigHandler;
use crate::error::{CliError, Result};
use crate::http::{self, Headers, HeadersBody, HeadersBodyStatus};
use crate::json;
use crate::output::print_as_csv;
use crate::reflection::admin::{CmdStdinContext, merge};
use crate::return_fields::ReturnFields;

use super::Context;
use super::session::establish;

/// `ParseUtil.parseKeyVal`.
pub fn parse_key_val(keyval: &str) -> Result<(String, String)> {
    match keyval.find('=') {
        Some(pos) if pos > 0 => Ok((keyval[..pos].to_owned(), keyval[pos + 1..].to_owned())),
        _ => Err(CliError::illegal_argument(format!("Invalid key=value parameter: [{keyval}]"))),
    }
}

/// `IoUtil.readFileOrStdin`.
pub(crate) fn read_file_or_stdin(file: &str, ctx: &mut Context<'_>) -> Result<Vec<u8>> {
    if file == "-" {
        let mut content = Vec::new();
        ctx.stdin.read_to_end(&mut content).map_err(|e| CliError::runtime("Failed to read stream").caused_by(e))?;
        return Ok(content);
    }
    match std::fs::read(file) {
        Ok(content) => Ok(content),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Err(CliError::runtime(format!("File not found: {file}"))),
        Err(e) => Err(CliError::runtime(format!("Failed to read file: {file}")).caused_by(e)),
    }
}

/// Java's `String.trim()`: every char up to U+0020 off both ends.
pub(crate) fn java_trim(s: &str) -> &str {
    s.trim_matches(|c: char| c <= ' ')
}

/// `CmdStdinContext.parseFileOrStdin`: the trimmed document and its JSON tree (`JsonSerialization.readValue`, which
/// ignores what follows the first value).
pub fn parse_file_or_stdin(file: &str, ctx: &mut Context<'_>) -> Result<CmdStdinContext> {
    let bytes = read_file_or_stdin(file, ctx)?;
    let text = String::from_utf8_lossy(&bytes);
    let content = java_trim(&text).to_owned();
    if content.is_empty() {
        return Err(CliError::runtime("Document provided by --file option is empty"));
    }
    let mut values = serde_json::Deserializer::from_str(&content).into_iter::<Value>();
    let result = match values.next() {
        Some(Ok(value)) => value,
        Some(Err(e)) => {
            let message = jackson_parse_message(&content, &e);
            return Err(CliError::runtime(format!("Not a valid JSON document - {message}")).caused_by(e));
        }
        None => return Err(CliError::runtime("Not a valid JSON document")),
    };
    Ok(CmdStdinContext { result: Some(result), content: Some(content) })
}

/// Jackson's `JsonParseException` message for a syntax error in `content`, where the port reproduces it (see
/// [`jackson_unrecognized_token`]); serde's text otherwise.
pub(crate) fn jackson_parse_message(content: &str, e: &serde_json::Error) -> String {
    jackson_unrecognized_token(content)
        .or_else(|| jackson_unexpected_character(content, e))
        .unwrap_or_else(|| e.to_string())
}

/// Jackson's "Unexpected character" message where serde stops at a printable ASCII character that cannot start a
/// value, or a field name.
fn jackson_unexpected_character(content: &str, e: &serde_json::Error) -> Option<String> {
    let message = e.to_string();
    let what = if message.starts_with("key must be a string") {
        "was expecting double-quote to start field name"
    } else if message.starts_with("expected value") {
        "expected a valid value (JSON String, Number, Array, Object or token 'null', 'true' or 'false')"
    } else {
        return None;
    };
    let (line, column) = (e.line(), e.column());
    let ch = *content.lines().nth(line.checked_sub(1)?)?.as_bytes().get(column.checked_sub(1)?)?;
    if !(ch.is_ascii_graphic() || ch == b' ') {
        return None;
    }
    Some(format!(
        "Unexpected character ('{}' (code {ch})): {what}\n at [Source: REDACTED (`StreamReadFeature.INCLUDE_SOURCE_IN_LOCATION` disabled); line: {line}, column: {column}]",
        ch as char
    ))
}

/// Jackson's message for a document that starts with a bare word (`not json`): the word, up to the first char that
/// is not a Java identifier part, and the column after it. Other syntax errors keep serde's text (Jackson's parser
/// messages are not reproduced in general).
fn jackson_unrecognized_token(content: &str) -> Option<String> {
    let first = content.chars().next()?;
    if !(first.is_alphabetic() || first == '_' || first == '$') {
        return None;
    }
    let token: String = content.chars().take_while(|c| c.is_alphanumeric() || *c == '_' || *c == '$').collect();
    if matches!(token.as_str(), "null" | "true" | "false") {
        return None;
    }
    let column = token.encode_utf16().count() + 1;
    Some(format!(
        "Unrecognized token '{token}': was expecting (JSON String, Number, Array, Object or token 'null', 'true' or 'false')\n at [Source: REDACTED (`StreamReadFeature.INCLUDE_SOURCE_IN_LOCATION` disabled); line: 1, column: {column}]"
    ))
}

/// `-s`/`-d` matches as attribute operations, in command line order.
fn attribute_operations(cmd: &ParsedCommand) -> Result<Vec<AttributeOperation>> {
    let mut attrs = Vec::new();
    for (name, value) in &cmd.group {
        if *name == "--delete" {
            attrs.push(AttributeOperation::delete(value)?);
        } else {
            let (key, value) = parse_key_val(value)?;
            attrs.push(AttributeOperation::set(&key, value)?);
        }
    }
    Ok(attrs)
}

/// `GlobalOptionsCmdHelper.extractLastComponentOfUri`.
pub fn extract_last_component_of_uri(resource_url: &str) -> String {
    let chars: Vec<char> = resource_url.chars().collect();
    let len = chars.len() as isize;
    let end_pos = if resource_url.ends_with('/') { len - 2 } else { len - 1 };
    // `lastIndexOf("/", endPos)`
    let mut pos = -1;
    let mut i = end_pos.min(len - 1);
    while i >= 0 {
        if chars[i as usize] == '/' {
            pos = i;
            break;
        }
        i -= 1;
    }
    let pos = if pos == -1 { 0 } else { pos };
    let (start, end) = ((pos + 1) as usize, (end_pos + 1).max(0) as usize);
    if start >= end { String::new() } else { chars[start..end].iter().collect() }
}

/// `GlobalOptionsCmdHelper.extractTypeNameFromUri`.
fn extract_type_name_from_uri(resource_url: &str) -> String {
    let mut type_name = extract_last_component_of_uri(resource_url);
    if type_name.ends_with('s') {
        type_name.pop();
    }
    type_name
}

/// `FilterUtil.copyFilteredObject`.
pub fn copy_filtered_object(node: &Value, fields: &ReturnFields) -> Result<Value> {
    Ok(match node {
        Value::Array(items) => {
            Value::Array(items.iter().map(|item| copy_filtered_object(item, fields)).collect::<Result<_>>()?)
        }
        Value::Object(map) => {
            let mut out = Map::new();
            for (name, value) in map {
                if fields.included(&[name])? {
                    out.insert(name.clone(), copy_filtered_object(value, fields.child(name))?);
                }
            }
            Value::Object(out)
        }
        other => other.clone(),
    })
}

/// Upstream's `AccessibleBufferOutputStream` around standard output: remembers the last byte written through it.
struct Tracked<'a, 'b> {
    ctx: &'a mut Context<'b>,
    last: Option<u8>,
}

impl Tracked<'_, '_> {
    fn write(&mut self, bytes: &[u8]) {
        let _ = self.ctx.out.write_all(bytes);
        if let Some(&b) = bytes.last() {
            self.last = Some(b);
        }
    }

    /// The end of `process`: a newline on standard error when the output did not end with one.
    fn finish(self) {
        if let Some(b) = self.last
            && b != b'\r'
            && b != b'\n'
        {
            let _ = writeln!(self.ctx.err);
        }
    }
}

/// The verb of a request command.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Verb {
    Post,
    Get,
    Put,
    Delete,
}

impl Verb {
    fn of(command: &str) -> Verb {
        match command {
            "create" => Verb::Post,
            "update" => Verb::Put,
            "delete" => Verb::Delete,
            _ => Verb::Get,
        }
    }

    fn name(self) -> &'static str {
        match self {
            Verb::Post => "post",
            Verb::Get => "get",
            Verb::Put => "put",
            Verb::Delete => "delete",
        }
    }
}

/// The options of an `AbstractRequestCmd` after `processOptions`.
pub struct Request {
    verb: Verb,
    file: Option<String>,
    body: Option<String>,
    fields: Option<String>,
    print_headers: bool,
    return_id: bool,
    output_result: bool,
    compressed: bool,
    unquoted: bool,
    merge_mode: bool,
    offset: Option<i32>,
    limit: Option<i32>,
    csv: bool,
    pub uri: String,
    attrs: Vec<AttributeOperation>,
    headers: Headers,
    filter: IndexMap<String, String>,
}

impl Request {
    /// `AbstractRequestCmd.processOptions` after `BaseAuthOptionsCmd.processOptions`. `uri` is the positional
    /// parameter, or what `GetRolesCmd.processOptions` put there.
    pub fn process_options(command: &str, cmd: &ParsedCommand, uri: Option<String>) -> Result<Request> {
        let verb = Verb::of(command);
        let attrs = attribute_operations(cmd)?;
        let mut headers = Headers::new();
        for header in cmd.list("--header") {
            let (name, value) = parse_key_val(header)?;
            headers.add(&name, &value);
        }
        let mut filter = IndexMap::new();
        for arg in cmd.list("--query") {
            let (name, value) = parse_key_val(arg)?;
            filter.insert(name, value);
        }
        let Some(uri) = uri else {
            return Err(CliError::illegal_argument("Resource URI not specified"));
        };
        let get = verb == Verb::Get;
        let output_result = get || cmd.flag("--output");
        let return_id = cmd.flag("--id");
        if output_result && return_id {
            return Err(CliError::illegal_argument("Options -o and -i are mutually exclusive"));
        }
        let format = cmd.str("--format").unwrap_or("json");
        let csv = match format.to_uppercase().as_str() {
            "JSON" => false,
            "CSV" => true,
            _ => return Err(CliError::illegal_argument(format!("Unsupported output format: {format}"))),
        };
        let mut merge_mode = cmd.flag("--merge");
        let no_merge = cmd.flag("--no-merge");
        if merge_mode && no_merge {
            return Err(CliError::illegal_argument("Options --merge and --no-merge are mutually exclusive"));
        }
        let file = cmd.str("--file").map(str::to_owned);
        let body = cmd.str("--body").map(str::to_owned);
        if body.is_some() && file.is_some() {
            return Err(CliError::illegal_argument("Options --body and --file are mutually exclusive"));
        }
        if file.is_none() && !attrs.is_empty() && !no_merge {
            merge_mode = true;
        }
        Ok(Request {
            verb,
            file,
            body,
            fields: cmd.str("--fields").map(str::to_owned),
            print_headers: cmd.flag("--print-headers"),
            return_id,
            output_result,
            compressed: cmd.flag("--compressed"),
            unquoted: cmd.flag("--noquotes"),
            merge_mode,
            offset: if get { cmd.int("--offset") } else { None },
            limit: if get { cmd.int("--limit") } else { None },
            csv,
            uri,
            attrs,
            headers,
            filter,
        })
    }

    /// `AbstractRequestCmd.process`.
    pub fn process(
        mut self,
        cmd: &ParsedCommand,
        ctx: &mut Context<'_>,
        handler: &mut dyn ConfigHandler,
    ) -> Result<()> {
        // Content-Type set explicitly to something other than JSON: the file is sent as is.
        let raw_type = self.headers.get("content-type").is_some_and(|h| h.value != "application/json");
        let mut content: Option<Vec<u8>> = None;
        let mut doc = CmdStdinContext::default();
        if let Some(file) = &self.file {
            if raw_type {
                content = Some(read_file_or_stdin(file, ctx)?);
            } else {
                doc = parse_file_or_stdin(file, ctx)?;
            }
        } else if let Some(body) = &self.body {
            content = Some(body.clone().into_bytes());
        }

        let target = establish(cmd, ctx, handler)?;
        if let Some(auth) = &target.auth {
            self.headers.add_if_missing("Authorization", auth);
        }
        let mut resource_url = http::compose_resource_url(&target.admin_root, &target.realm, &self.uri);
        let type_name = extract_type_name_from_uri(&resource_url);
        if !self.filter.is_empty() {
            resource_url = http::add_query_params_to_uri(&resource_url, &self.filter);
        }
        self.headers.add_if_missing("Accept", "application/json");

        if self.verb == Verb::Put && self.merge_mode {
            let response = send("get", &resource_url, &HeadersBody::new(self.headers.clone()))?;
            http::check_success(&resource_url, &response)?;
            let mut remote = match serde_json::from_slice::<Value>(&response.body) {
                Ok(Value::Object(map)) => map,
                Ok(other) => {
                    return Err(CliError::runtime(format!(
                        "HTTP request error: Cannot deserialize value of type `com.fasterxml.jackson.databind.node.ObjectNode` from {}",
                        json_kind(&other)
                    )));
                }
                Err(e) => return Err(CliError::runtime(format!("HTTP request error: {e}")).caused_by(e)),
            };
            if let Some(local) = &doc.result {
                merge(local, &mut remote)?;
            }
            let remote = Value::Object(remote);
            doc = CmdStdinContext { content: Some(json::to_compact_string(&remote)), result: Some(remote) };
        }

        if !self.attrs.is_empty() {
            if content.is_some() {
                return Err(CliError::runtime("Can't set attributes on content of type other than application/json"));
            }
            doc = doc.merge_attributes(Map::new(), &self.attrs)?;
        }
        if content.is_none() {
            content = doc.content.map(String::into_bytes);
        }
        let return_fields = match &self.fields {
            Some(fields) => Some(ReturnFields::parse(fields)?),
            None => None,
        };
        if content.is_some() {
            self.headers.add_if_missing("Content-Type", "application/json");
        }
        let mut query = IndexMap::new();
        if let Some(offset) = self.offset {
            query.insert("first".to_owned(), offset.to_string());
        }
        if let Some(limit) = self.limit {
            query.insert("max".to_owned(), limit.to_string());
        }
        if !query.is_empty() {
            resource_url = http::add_query_params_to_uri(&resource_url, &query);
        }

        let request = HeadersBody { headers: self.headers.clone(), body: content };
        let mut response = send(self.verb.name(), &resource_url, &request)?;

        if self.print_headers {
            let _ = writeln!(ctx.out, "{}", response.status);
            for header in response.headers.iter() {
                let _ = writeln!(ctx.out, "{}: {}", header.name, header.value);
            }
        }
        http::check_success(&resource_url, &response)?;
        if self.print_headers {
            let _ = writeln!(ctx.out);
        }

        let id = response.headers.get("Location").map(|h| extract_last_component_of_uri(&h.value));
        if let Some(id) = &id {
            if self.return_id {
                let _ = writeln!(ctx.out, "{id}");
            } else if !self.output_result {
                let _ = writeln!(ctx.err, "Created new {type_name} with id '{id}'");
            }
        }

        let mut out = Tracked { ctx, last: None };
        if self.output_result {
            if matches!(self.verb, Verb::Post | Verb::Put)
                && (response.status_code() == 204 || id.is_some())
                && self.uri != "clients-initial-access"
            {
                let mut headers = Headers::new();
                if let Some(auth) = &target.auth {
                    headers.add("Authorization", auth);
                }
                let fetch_url = match &id {
                    Some(id) => format!("{resource_url}/{id}"),
                    None => resource_url.clone(),
                };
                response = send("get", &fetch_url, &HeadersBody::new(headers))?;
            }
            let json_response = response
                .headers
                .get("Content-Type")
                .is_some_and(|h| h.value.split(';').next().unwrap_or("").trim() == "application/json");
            if json_response && !self.compressed {
                let root = serde_json::from_slice::<Value>(&response.body)
                    .map_err(|e| CliError::runtime(format!("Error processing results: {e}")).caused_by(e))?;
                let root = match &return_fields {
                    Some(fields) => copy_filtered_object(&root, fields)
                        .map_err(|e| CliError::runtime(format!("Error processing results: {}", e.message())))?,
                    None => root,
                };
                if !self.csv {
                    out.write(json::to_pretty_string(&root).as_bytes());
                } else {
                    let ctx = &mut *out.ctx;
                    print_as_csv(&root, return_fields.as_ref(), self.unquoted, &mut |line| {
                        let _ = writeln!(ctx.out, "{line}");
                    });
                }
            } else {
                if self.csv || return_fields.is_some() {
                    let why = if self.compressed { "compressed" } else { "not json" };
                    let _ = writeln!(
                        out.ctx.err,
                        "Cannot create CSV nor filter returned fields because the response is {why}"
                    );
                    return Ok(());
                }
                out.write(&response.body);
            }
        }
        out.finish();
        Ok(())
    }
}

/// What Jackson names a node that is not an object.
fn json_kind(value: &Value) -> &'static str {
    match value {
        Value::Array(_) => "Array value (token `JsonToken.START_ARRAY`)",
        Value::String(_) => "String value",
        Value::Number(_) => "Number value",
        Value::Bool(_) => "Boolean value",
        _ => "Null value",
    }
}

/// `HttpUtil.doRequest`, its `IOException` reported as `AbstractRequestCmd` does.
fn send(method: &str, url: &str, request: &HeadersBody) -> Result<HeadersBodyStatus> {
    http::do_request(method, url, request)
        .map_err(|e| CliError::runtime(format!("HTTP request error: {}", e.0)).caused_by(e))
}

/// `NewObjectCmd.process`.
pub fn new_object(cmd: &ParsedCommand, ctx: &mut Context<'_>) -> Result<()> {
    let mut attrs = Vec::new();
    for value in cmd.list("--set") {
        let (key, value) = parse_key_val(value)?;
        attrs.push(AttributeOperation::set(&key, value)?);
    }
    let mut doc = CmdStdinContext::default();
    if let Some(file) = cmd.str("--file") {
        doc = parse_file_or_stdin(file, ctx)?;
    }
    if !attrs.is_empty() {
        doc = doc.merge_attributes(Map::new(), &attrs)?;
    }
    let body = doc.content.unwrap_or_default();
    if cmd.flag("--compressed") {
        // Copied to System.out directly, not through the tracking stream: no newline on standard error.
        let _ = ctx.out.write_all(body.as_bytes());
        return Ok(());
    }
    let mut out = Tracked { ctx, last: None };
    match json::parse(&body) {
        Ok(root) => out.write(json::to_pretty_string(&root).as_bytes()),
        Err(_) => out.write(body.as_bytes()),
    }
    out.finish();
    Ok(())
}

//! kcreg's operations on the client registration endpoints: `create`, `get`, `update`, `delete` (upstream's
//! `CreateCmd`, `GetCmd`, `UpdateCmd`, `DeleteCmd`) and `update-token` (`UpdateTokenCmd`, through the admin REST
//! API), with `CmdStdinContext` (`parseFileOrStdin`, `mergeAttributes`) and the registration access tokens kept per
//! client in the config's `clients` map.

use serde_json::{Map, Value};

use crate::attr::AttributeOperation;
use crate::cli::ParsedCommand;
use crate::command::{auth_handler, auth_options, ensure_auth_info, print_out};
use crate::config::{ConfigData, ConfigHandler};
use crate::config_util::{credentials_available, registration_token, set_registration_token};
use crate::error::{CliError, Result};
use crate::http::{self, APPLICATION_JSON, APPLICATION_XML, urlencode};
use crate::json;
use crate::kcadm::request::{jackson_parse_message, java_trim, parse_key_val, read_file_or_stdin};
use crate::login::{AuthOptions, Io};
use crate::reflection::jackson::{self, ReadError};
use crate::reflection::registration::{Class, set_attributes};
use crate::reflection::representations::{ADAPTER_CONFIG, CLIENT_REPRESENTATION, OIDC_CLIENT_REPRESENTATION};

use super::{CMD, Context, EndpointType};

/// `CmdStdinContext.CLIENT_OPTION_WARN`.
const CLIENT_OPTION_WARN: &str = "You're using what looks like an OPTION as CLIENT: ";

/// `CmdStdinContext`: the document to send, its endpoint type, and the representation it reads as.
#[derive(Debug, Default)]
struct StdinContext {
    reg_type: Option<EndpointType>,
    client: Option<Map<String, Value>>,
    oidc_client: Option<Map<String, Value>>,
    content: Option<String>,
}

impl StdinContext {
    /// `getRegistrationAccessToken()`.
    fn registration_access_token(&self) -> Option<String> {
        let token = if let Some(client) = &self.client {
            client.get("registrationAccessToken")
        } else if let Some(oidc) = &self.oidc_client {
            oidc.get("registration_access_token")
        } else {
            None
        };
        token.and_then(Value::as_str).map(str::to_owned)
    }
}

/// `CmdStdinContext.parseFileOrStdin(file, type)`.
fn parse_file_or_stdin(file: &str, reg_type: Option<EndpointType>, ctx: &mut Context<'_>) -> Result<StdinContext> {
    let bytes = read_file_or_stdin(file, ctx)?;
    let text = String::from_utf8_lossy(&bytes);
    let content = java_trim(&text).to_owned();
    let mut client = None;
    let mut oidc_client = None;
    let reg_type = match reg_type {
        Some(t) => t,
        None if content.starts_with('<') => EndpointType::Saml2,
        None if content.starts_with('{') => {
            // Guess from the content: a ClientRepresentation, else an OIDC client.
            let parsed = first_json_value(&content).map_err(|message| {
                CliError::runtime(format!("Failed to read the input document as JSON: {message}"))
            })?;
            if let Ok(c) = jackson::read(&CLIENT_REPRESENTATION, &parsed) {
                client = Some(c);
                EndpointType::Default
            } else if let Ok(c) = jackson::read(&OIDC_CLIENT_REPRESENTATION, &parsed) {
                oidc_client = Some(c);
                EndpointType::Oidc
            } else {
                return Err(CliError::runtime(
                    "Unable to determine input document type. Use -e TYPE to specify the registration endpoint to use",
                ));
            }
        }
        None if content.is_empty() => return Err(CliError::runtime("Document provided by --file option is empty")),
        None => {
            return Err(CliError::runtime(
                "Unable to determine input document type. Use -e TYPE to specify the registration endpoint to use",
            ));
        }
    };
    // Check the content can be read as the endpoint's representation.
    let class: Option<&'static Class> = match reg_type {
        EndpointType::Default if client.is_none() => Some(&CLIENT_REPRESENTATION),
        EndpointType::Oidc if oidc_client.is_none() => Some(&OIDC_CLIENT_REPRESENTATION),
        _ => None,
    };
    if let Some(class) = class {
        let parsed = first_json_value(&content)
            .map_err(|message| CliError::runtime(format!("Not a valid JSON document - {message}")))?;
        let read = jackson::read(class, &parsed).map_err(|e| match e {
            ReadError::Unrecognized { property, .. } => CliError::runtime(format!(
                "Attribute '{property}' not supported on document type '{}'",
                reg_type.name()
            )),
            ReadError::Mismatch(_) => CliError::runtime("Not a valid JSON document"),
        })?;
        if reg_type == EndpointType::Default {
            client = Some(read);
        } else {
            oidc_client = Some(read);
        }
    }
    Ok(StdinContext { reg_type: Some(reg_type), client, oidc_client, content: Some(content) })
}

/// `JsonSerialization.readValue(text, X.class)` up to the tree: the first JSON value of `text` (what follows it is
/// ignored); `Err` carries Jackson's `JsonParseException` message. An empty document is Jackson's "no content", which
/// is not a parse error: it reads as `null`, which no class accepts.
fn first_json_value(text: &str) -> std::result::Result<Value, String> {
    let mut values = serde_json::Deserializer::from_str(text).into_iter::<Value>();
    match values.next() {
        Some(Ok(value)) => Ok(value),
        Some(Err(e)) => Err(jackson_parse_message(text, &e)),
        None => Ok(Value::Null),
    }
}

/// `CmdStdinContext.mergeAttributes(ctx, attrs)`.
fn merge_attributes(mut sctx: StdinContext, attrs: &[AttributeOperation]) -> Result<StdinContext> {
    let reg_type = sctx.reg_type.expect("endpoint type set");
    if sctx.content.is_none() {
        match reg_type {
            EndpointType::Default => sctx.client = Some(jackson::new_instance(&CLIENT_REPRESENTATION)),
            EndpointType::Oidc => sctx.oidc_client = Some(jackson::new_instance(&OIDC_CLIENT_REPRESENTATION)),
            _ => {}
        }
    }
    let (class, rep): (&'static Class, &mut Map<String, Value>) = match (&mut sctx.client, &mut sctx.oidc_client) {
        (Some(client), _) => (&CLIENT_REPRESENTATION, client),
        (None, Some(oidc)) => (&OIDC_CLIENT_REPRESENTATION, oidc),
        (None, None) => {
            return Err(CliError::runtime(format!(
                "Setting attributes is not supported for type: {}",
                reg_type.name()
            )));
        }
    };
    if let Err(e) = set_attributes(class, rep, attrs) {
        if let Some(name) = e.attribute_name() {
            let message = format!("Failed to set attribute '{name}' on document type '{}'", reg_type.name());
            return Err(CliError::runtime(message).caused_by(e));
        }
        return Err(e);
    }
    sctx.content = Some(json::to_compact_string(&jackson::write(class, rep)));
    Ok(sctx)
}

/// What the commands share: the config handler and the parsed options.
struct Session<'c> {
    cmd: &'c ParsedCommand,
    options: AuthOptions,
    handler: Box<dyn ConfigHandler>,
}

impl<'c> Session<'c> {
    fn new(cmd: &'c ParsedCommand, ctx: &Context<'_>) -> Result<Self> {
        Ok(Session { cmd, options: auth_options(cmd), handler: auth_handler(cmd, ctx)? })
    }

    /// `loadConfig()` then `copyWithServerInfo(config)`.
    fn load(&mut self) -> Result<ConfigData> {
        let config = self.handler.load_config()?;
        self.options.copy_with_server_info(&config, CMD)
    }

    fn setup_truststore(&self, config: &ConfigData, ctx: &mut Context<'_>) -> Result<()> {
        let mut io = Io { prompt: ctx.prompt, env: ctx.env, err: ctx.err };
        self.options.setup_truststore(config, &mut io)
    }

    /// The `Authorization` header: `token` when there is one, else `ensureAuthInfo` and, when credentials are
    /// available, `ensureToken`. Returns the config the request goes to.
    fn authorize(
        &mut self,
        config: ConfigData,
        token: Option<String>,
        ctx: &mut Context<'_>,
    ) -> Result<(ConfigData, Option<String>)> {
        if let Some(token) = token {
            return Ok((config, Some(format!("Bearer {token}"))));
        }
        let config = ensure_auth_info(CMD, &self.options, config, ctx, self.handler.as_mut())?;
        let mut config = self.options.copy_with_server_info(&config, CMD)?;
        let auth = if credentials_available(&config) {
            Some(format!("Bearer {}", crate::auth::ensure_token(&mut config, CMD, self.handler.as_mut())?))
        } else {
            None
        };
        Ok((config, auth))
    }

    /// `setRegistrationToken(cfg.ensureRealmConfigData(server, realm), clientId, token)`, saved.
    fn save_registration_token(
        &mut self,
        server: &str,
        realm: &str,
        client_id: Option<&str>,
        token: Option<&str>,
    ) -> Result<()> {
        let client_id = client_id.unwrap_or("null").to_owned();
        self.handler.save_merge_config(&mut |cfg: &mut ConfigData| {
            set_registration_token(cfg.ensure_realm_config_data(server, realm), &client_id, token);
        })
    }

    fn token_option(&self) -> Option<String> {
        self.cmd.str("--token").map(str::to_owned)
    }
}

/// The session realm's config: `config.sessionRealmConfigData()` on a copy.
fn session_data(config: &ConfigData) -> Result<crate::config::RealmConfigData> {
    let mut copy = config.deepcopy();
    Ok(copy.session_realm_config_data()?.clone())
}

fn server_and_realm(config: &ConfigData) -> (String, String) {
    (config.server_url.clone().unwrap_or_else(|| "null".into()), config.realm.clone().unwrap_or_else(|| "null".into()))
}

fn registrations_url(server: &str, realm: &str, endpoint: &str) -> String {
    format!("{server}/realms/{realm}/clients-registrations/{endpoint}")
}

fn string_field(instance: &Map<String, Value>, name: &str) -> Option<String> {
    instance.get(name).and_then(Value::as_str).map(str::to_owned)
}

/// A response body read as `class` (`JsonSerialization.readValue(response, X.class)`).
fn read_response(class: &'static Class, body: &[u8], failure: &str) -> Result<Map<String, Value>> {
    let text = String::from_utf8_lossy(body);
    let parsed = first_json_value(&text).map_err(|m| CliError::runtime(format!("{failure} - {m}")))?;
    jackson::read(class, &parsed).map_err(|e| match e {
        ReadError::Unrecognized { .. } if failure.starts_with("Failed to process HTTP response") => {
            CliError::runtime(format!("{failure} - {e}"))
        }
        _ => CliError::runtime(failure.to_owned()).caused_by(e),
    })
}

/// `-s` values as attribute operations (`parseKeyVal`).
fn set_operations(cmd: &ParsedCommand) -> Result<Vec<AttributeOperation>> {
    cmd.list("--set")
        .iter()
        .map(|set| {
            let (key, value) = parse_key_val(set)?;
            AttributeOperation::set(&key, value)
        })
        .collect()
}

fn endpoint_option(cmd: &ParsedCommand) -> Result<Option<EndpointType>> {
    cmd.str("--endpoint").map(EndpointType::of).transpose()
}

fn pretty_or_compact(value: &Value, compressed: bool) -> String {
    if compressed { json::to_compact_string(value) } else { json::to_pretty_string(value) }
}

/// `CreateCmd.process`.
pub(super) fn create(cmd: &ParsedCommand, ctx: &mut Context<'_>) -> Result<()> {
    let mut session = Session::new(cmd, ctx)?;
    let attrs = set_operations(cmd)?;
    let file = cmd.str("--file");
    let return_client_id = cmd.flag("--clientId");
    let output_client = cmd.flag("--output");
    let compressed = cmd.flag("--compressed");
    let reg_type = endpoint_option(cmd)?;
    if file.is_none() && attrs.is_empty() {
        return Err(CliError::illegal_argument("No file nor attribute values specified"));
    }
    if output_client && return_client_id {
        return Err(CliError::illegal_argument("Options -o and -i are mutually exclusive"));
    }
    let mut external_token = session.token_option();
    if external_token.as_deref() == Some("-") {
        external_token = Some((ctx.prompt)("Initial Access Token")?);
        session.options.external_token = external_token.clone();
    }
    let mut sctx = StdinContext::default();
    if let Some(file) = file {
        sctx = parse_file_or_stdin(file, reg_type, ctx)?;
    }
    match (sctx.reg_type, reg_type) {
        (None, _) => sctx.reg_type = Some(reg_type.unwrap_or(EndpointType::Default)),
        (Some(detected), Some(requested)) if detected != requested => {
            return Err(CliError::runtime(format!(
                "Requested endpoint type not compatible with detected configuration format: {}",
                detected.constant()
            )));
        }
        _ => {}
    }
    if !attrs.is_empty() {
        sctx = merge_attributes(sctx, &attrs)?;
    }
    let endpoint = sctx.reg_type.expect("set above");
    let content_type = match endpoint {
        EndpointType::Default | EndpointType::Oidc => APPLICATION_JSON,
        EndpointType::Saml2 => APPLICATION_XML,
        other => return Err(CliError::runtime(format!("Unsupported endpoint type: {}", other.constant()))),
    };
    let config = session.load()?;
    if external_token.is_none() {
        // The initial access token from the config.
        external_token = session_data(&config)?.initial_token;
    }
    session.setup_truststore(&config, ctx)?;
    let (config, auth) = session.authorize(config, external_token, ctx)?;
    let (server, realm) = server_and_realm(&config);
    let body = http::do_post(
        &registrations_url(&server, &realm, endpoint.endpoint()),
        content_type,
        APPLICATION_JSON,
        sctx.content.as_deref(),
        auth.as_deref(),
    )?;
    let class: &'static Class = match endpoint {
        EndpointType::Default | EndpointType::Saml2 => &CLIENT_REPRESENTATION,
        EndpointType::Oidc => &OIDC_CLIENT_REPRESENTATION,
        _ => {
            print_out(ctx, &format!("Response from server: {}", String::from_utf8_lossy(&body)));
            return Ok(());
        }
    };
    let client = read_response(class, &body, "Failed to process HTTP response")?;
    let (id_key, token_key) = if std::ptr::eq(class, &CLIENT_REPRESENTATION) {
        ("clientId", "registrationAccessToken")
    } else {
        ("client_id", "registration_access_token")
    };
    let client_id = string_field(&client, id_key);
    if return_client_id {
        print_out(ctx, client_id.as_deref().unwrap_or("null"));
    } else if output_client {
        print_out(ctx, &pretty_or_compact(&jackson::write(class, &client), compressed));
    } else {
        let _ = writeln!(ctx.err, "Registered new client with client_id '{}'", client_id.as_deref().unwrap_or("null"));
    }
    session.save_registration_token(&server, &realm, client_id.as_deref(), string_field(&client, token_key).as_deref())
}

/// The CLIENT positional, or upstream's error when it is missing.
fn client_positional(cmd: &ParsedCommand, missing: &str) -> Result<String> {
    cmd.positionals.first().cloned().ok_or_else(|| CliError::illegal_argument(missing))
}

/// `warnfErr` (`warnfOut` for `update-token`) of `CLIENT_OPTION_WARN` for a client id that looks like an option.
fn warn_option_like(client_id: &str, warn_out: bool, ctx: &mut Context<'_>) {
    if client_id.starts_with('-') {
        let line = format!("WARN: {CLIENT_OPTION_WARN}{client_id}");
        let _ = if warn_out { writeln!(ctx.out, "{line}") } else { writeln!(ctx.err, "{line}") };
    }
}

/// `GetCmd.process`.
pub(super) fn get(cmd: &ParsedCommand, ctx: &mut Context<'_>) -> Result<()> {
    let mut session = Session::new(cmd, ctx)?;
    let compressed = cmd.flag("--compressed");
    let client_id = client_positional(cmd, "CLIENT not specified")?;
    let reg_type = match cmd.str("--endpoint") {
        Some(e) => EndpointType::of(e)?,
        None => EndpointType::Default,
    };
    warn_option_like(&client_id, false, ctx);
    let config = session.load()?;
    let mut external_token = session.token_option();
    if external_token.is_none() {
        external_token = registration_token(&session_data(&config)?, &client_id);
    }
    session.setup_truststore(&config, ctx)?;
    let (config, auth) = session.authorize(config, external_token, ctx)?;
    let (server, realm) = server_and_realm(&config);
    let body = http::do_get(
        &format!("{}/{}", registrations_url(&server, &realm, reg_type.endpoint()), urlencode(&client_id)),
        APPLICATION_JSON,
        auth.as_deref(),
    )?;
    let mut text = String::from_utf8_lossy(&body).into_owned();
    let result = match reg_type {
        EndpointType::Default | EndpointType::Oidc => {
            let (class, id_key, token_key): (&'static Class, _, _) = if reg_type == EndpointType::Default {
                (&CLIENT_REPRESENTATION, "clientId", "registrationAccessToken")
            } else {
                (&OIDC_CLIENT_REPRESENTATION, "client_id", "registration_access_token")
            };
            let client = read_response(class, &body, "Failed to process HTTP response")?;
            session.save_registration_token(
                &server,
                &realm,
                string_field(&client, id_key).as_deref(),
                string_field(&client, token_key).as_deref(),
            )?;
            Some(jackson::write(class, &client))
        }
        EndpointType::Install => {
            let adapter = read_response(&ADAPTER_CONFIG, &body, "Failed to process HTTP response")?;
            Some(jackson::write(&ADAPTER_CONFIG, &adapter))
        }
        EndpointType::Saml2 => None,
    };
    if let (false, Some(result)) = (compressed, &result) {
        text = json::to_pretty_string(result);
    }
    print_out(ctx, &text);
    Ok(())
}

/// `UpdateCmd.process`.
pub(super) fn update(cmd: &ParsedCommand, ctx: &mut Context<'_>) -> Result<()> {
    let mut session = Session::new(cmd, ctx)?;
    let mut attrs = Vec::new();
    for (name, value) in &cmd.group {
        if *name == "--delete" {
            attrs.push(AttributeOperation::delete(value)?);
        } else {
            let (key, value) = parse_key_val(value)?;
            attrs.push(AttributeOperation::set(&key, value)?);
        }
    }
    let file = cmd.str("--file");
    let mut merge_mode = cmd.flag("--merge");
    let output_client = cmd.flag("--output");
    let compressed = cmd.flag("--compressed");
    let mut reg_type = endpoint_option(cmd)?;
    let client_id = client_positional(cmd, "CLIENT_ID not specified")?;
    warn_option_like(&client_id, false, ctx);
    if file.is_none() && attrs.is_empty() {
        return Err(CliError::illegal_argument("No file nor attribute values specified"));
    }
    if file.is_none() && !attrs.is_empty() {
        merge_mode = true;
    }
    let mut sctx = StdinContext::default();
    if let Some(file) = file {
        sctx = parse_file_or_stdin(file, reg_type, ctx)?;
        reg_type = sctx.reg_type;
    }
    let reg_type = match reg_type {
        None => {
            sctx.reg_type = Some(EndpointType::Default);
            EndpointType::Default
        }
        Some(t @ (EndpointType::Default | EndpointType::Oidc)) => t,
        Some(t) => return Err(CliError::runtime(format!("Update not supported for endpoint type: {}", t.endpoint()))),
    };
    // The config is read only after the input, so that piping `get` into `update` works.
    let config = session.load()?;
    let (server, realm) = server_and_realm(&config);
    let mut external_token = session.token_option();
    if external_token.is_none() {
        // From --set, deliberately muted by -d registrationAccessToken, or from the document.
        match attrs.iter().find(|op| op.key().to_string() == "registrationAccessToken") {
            Some(op) => external_token = op.value().map(str::to_owned),
            None => external_token = sctx.registration_access_token(),
        }
    }
    if external_token.is_none() {
        external_token = registration_token(&session_data(&config)?, &client_id);
    }
    session.setup_truststore(&config, ctx)?;
    let (_, mut auth) = session.authorize(config, external_token, ctx)?;
    let url = format!("{}/{}", registrations_url(&server, &realm, reg_type.endpoint()), urlencode(&client_id));
    let (class, token_key): (&'static Class, _) = if reg_type == EndpointType::Default {
        (&CLIENT_REPRESENTATION, "registrationAccessToken")
    } else {
        (&OIDC_CLIENT_REPRESENTATION, "registration_access_token")
    };
    if merge_mode {
        let body = http::do_get(&url, APPLICATION_JSON, auth.as_deref())?;
        let json_text = String::from_utf8_lossy(&body).into_owned();
        let parsed =
            first_json_value(&json_text).map_err(|m| CliError::runtime(format!("Not a valid JSON document. {m}")))?;
        let mut remote =
            jackson::read(class, &parsed).map_err(|e| CliError::runtime("Not a valid JSON document").caused_by(e))?;
        // The registration access token of this read: optimistic locking for the update.
        if let Some(token) = string_field(&remote, token_key) {
            auth = Some(format!("Bearer {token}"));
            session.save_registration_token(&server, &realm, Some(&client_id), Some(&token))?;
        }
        // The local document over the remote one; the content stays the remote text unless attributes follow.
        let local = sctx.client.as_ref().or(sctx.oidc_client.as_ref());
        if let Some(local) = local {
            crate::reflection::registration::merge(class, local, &mut remote);
        }
        sctx = StdinContext {
            reg_type: Some(reg_type),
            client: (reg_type == EndpointType::Default).then(|| remote.clone()),
            oidc_client: (reg_type == EndpointType::Oidc).then_some(remote),
            content: Some(json_text),
        };
    }
    if !attrs.is_empty() {
        sctx = merge_attributes(sctx, &attrs)?;
    }
    let body = http::do_put(&url, APPLICATION_JSON, APPLICATION_JSON, sctx.content.as_deref(), auth.as_deref())?;
    let client = read_response(class, &body, "Failed to process HTTP response")?;
    if output_client {
        print_out(ctx, &pretty_or_compact(&jackson::write(class, &client), compressed));
    }
    session.save_registration_token(&server, &realm, Some(&client_id), string_field(&client, token_key).as_deref())
}

/// `DeleteCmd.process`.
pub(super) fn delete(cmd: &ParsedCommand, ctx: &mut Context<'_>) -> Result<()> {
    let mut session = Session::new(cmd, ctx)?;
    let client_id = client_positional(cmd, "CLIENT not specified")?;
    warn_option_like(&client_id, false, ctx);
    let config = session.load()?;
    let mut external_token = session.token_option();
    if external_token.is_none() {
        external_token = registration_token(&session_data(&config)?, &client_id);
    }
    session.setup_truststore(&config, ctx)?;
    let (config, auth) = session.authorize(config, external_token, ctx)?;
    let (server, realm) = server_and_realm(&config);
    http::do_delete(
        &format!("{}/{}", registrations_url(&server, &realm, "default"), urlencode(&client_id)),
        auth.as_deref(),
    )?;
    session.handler.save_merge_config(&mut |cfg: &mut ConfigData| {
        cfg.ensure_realm_config_data(&server, &realm).clients.shift_remove(&client_id);
    })
}

/// `UpdateTokenCmd.process`: a new registration access token through the admin API.
pub(super) fn update_token(cmd: &ParsedCommand, ctx: &mut Context<'_>) -> Result<()> {
    let mut session = Session::new(cmd, ctx)?;
    let client_id = client_positional(cmd, "CLIENT not specified")?;
    warn_option_like(&client_id, true, ctx);
    let config = session.load()?;
    session.setup_truststore(&config, ctx)?;
    let config = ensure_auth_info(CMD, &session.options, config, ctx, session.handler.as_mut())?;
    let mut config = config;
    let token = crate::auth::ensure_token(&mut config, CMD, session.handler.as_mut())?;
    let auth = format!("Bearer {token}");
    let (server, realm) = server_and_realm(&config);
    let body = http::do_get(&format!("{server}/admin/realms/{realm}/clients"), APPLICATION_JSON, Some(&auth))?;
    let failure = || CliError::runtime("Failed to process response from server");
    let clients = match first_json_value(&String::from_utf8_lossy(&body)) {
        Ok(Value::Array(items)) => items,
        _ => return Err(failure()),
    };
    let mut cid = None;
    for item in &clients {
        let client = jackson::read(&CLIENT_REPRESENTATION, item).map_err(|e| failure().caused_by(e))?;
        if string_field(&client, "clientId").as_deref() == Some(client_id.as_str()) {
            cid = Some(string_field(&client, "id").unwrap_or_else(|| "null".into()));
            break;
        }
    }
    let Some(cid) = cid else {
        return Err(CliError::runtime(format!("No client found for: {client_id}")));
    };
    let body = http::do_post(
        &format!("{server}/admin/realms/{realm}/clients/{cid}/registration-access-token"),
        APPLICATION_JSON,
        APPLICATION_JSON,
        None,
        Some(&auth),
    )?;
    let client = read_response(&CLIENT_REPRESENTATION, &body, "Failed to process response from server")?;
    let new_token = string_field(&client, "registrationAccessToken");
    if cmd.flag("--no-config") {
        print_out(ctx, new_token.as_deref().unwrap_or("null"));
        return Ok(());
    }
    session.save_registration_token(&server, &realm, string_field(&client, "clientId").as_deref(), new_token.as_deref())
}

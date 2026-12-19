//! What kcadm and kcreg share above the parser: upstream's `Globals.main` (parse, run the last command, report errors
//! as `ShortErrorMessageHandler` / `ExecutionExceptionHandler` do), and the `org.keycloak.client.cli.common` command
//! bases both tools' commands extend: `BaseGlobalOptionsCmd`, `BaseAuthOptionsCmd`, `BaseConfigCredentialsCmd`,
//! `BaseConfigTruststoreCmd`.

use std::io::{Read, Write};
use std::path::Path;

use crate::cli::{self, CommandSpec, ErrorReport, Parse, ParsedCommand};
use crate::config::{ConfigData, ConfigHandler, FileConfigHandler, InMemoryConfigHandler};
use crate::config_util::{CLIENT_CREDENTIALS, DEFAULT_CLIENT, PASSWORD, check_server_info};
use crate::error::{CliError, ErrorKind, Result};
use crate::login::{AuthOptions, Io};

/// What a run needs from its process: the two output streams, the environment, the console and `user.home`.
pub struct Context<'a> {
    pub out: &'a mut dyn Write,
    pub err: &'a mut dyn Write,
    /// `System.in` (`--file -`).
    pub stdin: &'a mut dyn Read,
    /// `System.getenv`.
    pub env: &'a dyn Fn(&str) -> Option<String>,
    /// `IoUtils.readPasswordFromConsole(kind)`.
    pub prompt: &'a mut dyn FnMut(&str) -> Result<String>,
    /// `DEFAULT_CONFIG_FILE_PATH`.
    pub default_config_file: String,
    /// `System.console() != null` (decides picocli's ANSI colours).
    pub console: bool,
}

/// The outcome of one invocation: the exit code, and what picocli parsed (none when parsing failed).
pub struct Execution {
    pub exit_code: i32,
    pub parse: Option<Parse>,
}

/// `Globals.main`: parses `args` against `spec`, runs the last command of the chain with `run` (`Ok` carries the exit
/// code) and reports errors as `ShortErrorMessageHandler` / `ExecutionExceptionHandler` do.
pub fn execute(
    spec: &CommandSpec,
    args: &[String],
    ctx: &mut Context<'_>,
    run: impl FnOnce(&Parse, &ParsedCommand, &mut Context<'_>) -> Result<i32>,
) -> Execution {
    let ansi = cli::ansi_enabled(ctx.env, ctx.console);
    let parse = match cli::parse(spec, args, ctx.env) {
        Ok(parse) => parse,
        Err(e) => {
            let exit_code = ErrorReport {
                message: &e.message,
                suggestions: e.suggestions.as_deref(),
                command: &e.command,
                command_name: e.command_name,
                invalid_input: true,
                ansi,
            }
            .write(ctx.err);
            return Execution { exit_code, parse: None };
        }
    };
    let leaf = parse.root.leaf();
    let exit_code = match run(&parse, leaf, ctx) {
        Ok(code) => code,
        Err(e) => {
            let code = ErrorReport {
                message: e.message(),
                suggestions: None,
                command: &leaf.qualified_name,
                command_name: leaf.name,
                invalid_input: *e.kind() == ErrorKind::IllegalArgument,
                ansi,
            }
            .write(ctx.err);
            if parse.dump_trace {
                // Upstream prints the Java stack trace; the port prints the cause chain.
                let mut cause = std::error::Error::source(&e);
                while let Some(c) = cause {
                    let _ = writeln!(ctx.err, "Caused by: {c}");
                    cause = c.source();
                }
            }
            code
        }
    };
    let _ = ctx.out.flush();
    let _ = ctx.err.flush();
    Execution { exit_code, parse: Some(parse) }
}

/// `printOut`: the text and a line end.
pub fn print_out(ctx: &mut Context<'_>, text: &str) {
    let _ = writeln!(ctx.out, "{text}");
}

/// `BaseAuthOptionsCmd.nothingToDo()`.
pub fn base_auth_nothing(cmd: &ParsedCommand) -> bool {
    [
        "--token",
        "--server",
        "--realm",
        "--client",
        "--secret",
        "--user",
        "--password",
        "--keystore",
        "--storepass",
        "--keypass",
        "--alias",
        "--truststore",
        "--trustpass",
        "--config",
    ]
    .iter()
    .all(|name| cmd.str(name).is_none())
}

/// `checkUnsupportedOptions(names…)`: the first of `names` given on the command line is an error.
pub fn check_unsupported_options(cmd: &ParsedCommand, names: &[&str]) -> Result<()> {
    for name in names {
        if cmd.str(name).is_some() || cmd.flag(name) {
            return Err(CliError::illegal_argument(format!("Unsupported option: {name}")));
        }
    }
    Ok(())
}

/// `BaseAuthOptionsCmd.processOptions`: the config file (`--config` or the default) or, with `--no-config`, an
/// in-memory config holding the options.
pub fn auth_handler(cmd: &ParsedCommand, ctx: &Context<'_>) -> Result<Box<dyn ConfigHandler>> {
    let config = cmd.str("--config");
    let no_config = cmd.flag("--no-config");
    if config.is_some() && no_config {
        return Err(CliError::illegal_argument("Options --config and --no-config are mutually exclusive"));
    }
    if !no_config {
        return Ok(Box::new(FileConfigHandler::new(config.unwrap_or(&ctx.default_config_file))));
    }
    // initConfigData
    let mut data = ConfigData::default();
    let options = auth_options(cmd);
    data.server_url = options.server.clone();
    data.realm = options.realm.clone();
    data.truststore = options.trust_store.clone();
    data.external_token = options.external_token.clone();
    let session = data.session_realm_config_data()?;
    if options.client_id.is_some() {
        session.client_id = options.client_id.clone();
    }
    if options.secret.is_some() {
        session.secret = options.secret.clone();
    }
    let grant = if options.user.is_none() { CLIENT_CREDENTIALS } else { PASSWORD };
    session.grant_type_for_authentication = Some(grant.to_owned());
    Ok(Box::new(InMemoryConfigHandler::new(data)))
}

/// The `BaseAuthOptionsCmd` fields of a parsed command (`externalToken` is each tool's `--token`).
pub fn auth_options(cmd: &ParsedCommand) -> AuthOptions {
    let s = |name: &str| cmd.str(name).map(str::to_owned);
    AuthOptions {
        server: s("--server"),
        realm: s("--realm"),
        client_id: s("--client"),
        user: s("--user"),
        password: s("--password"),
        secret: s("--secret"),
        keystore: s("--keystore"),
        store_pass: s("--storepass"),
        key_pass: s("--keypass"),
        alias: s("--alias"),
        trust_store: s("--truststore"),
        trust_pass: s("--trustpass"),
        insecure: cmd.flag("--insecure"),
        external_token: s("--token"),
    }
}

/// `BaseConfigCredentialsCmd.process`: the login of `tool` (`kcadm.sh`, `kcreg.sh`) into the config `handler`.
pub fn config_credentials_login(
    cmd: &ParsedCommand,
    tool: &str,
    handler: &mut dyn ConfigHandler,
    ctx: &mut Context<'_>,
) -> Result<()> {
    let mut options = auth_options(cmd);
    let mut io = Io { prompt: ctx.prompt, env: ctx.env, err: ctx.err };
    options.login(handler, tool, &mut io)
}

/// `BaseConfigTruststoreCmd.process`.
pub fn config_truststore(cmd: &ParsedCommand, ctx: &mut Context<'_>) -> Result<()> {
    let mut handler = auth_handler(cmd, ctx)?;
    let store = cmd.positionals.first().cloned();
    let trust_pass = cmd.str("--trustpass").map(str::to_owned);
    let pass = if !cmd.flag("--delete") {
        let Some(store) = &store else {
            return Err(CliError::illegal_argument("No truststore specified"));
        };
        if !Path::new(store).is_file() {
            return Err(CliError::runtime(format!("Truststore file not found: {store}")));
        }
        if trust_pass.as_deref() == Some("-") { Some((ctx.prompt)("truststore password")?) } else { trust_pass }
    } else {
        if store.is_some() {
            return Err(CliError::illegal_argument(
                "Option --delete is mutually exclusive with specifying a TRUSTSTORE",
            ));
        }
        if trust_pass.is_some() {
            return Err(CliError::illegal_argument("Options --trustpass and --delete are mutually exclusive"));
        }
        None
    };
    handler.save_merge_config(&mut |config: &mut ConfigData| {
        config.truststore = store.clone();
        config.trustpass = pass.clone();
    })
}

/// `requiresLogin`: credentials on the command line and no `--token`.
pub fn requires_login(options: &AuthOptions) -> bool {
    options.external_token.is_none()
        && (options.user.is_some()
            || options.password.is_some()
            || options.secret.is_some()
            || options.keystore.is_some()
            || options.key_pass.is_some()
            || options.store_pass.is_some()
            || options.alias.is_some())
}

/// `ensureAuthInfo`: with credentials on the command line, a login into an in-memory copy of the config (nothing is
/// saved to the file); otherwise the server check and the config as stored.
pub fn ensure_auth_info(
    tool: &str,
    options: &AuthOptions,
    mut config: ConfigData,
    ctx: &mut Context<'_>,
    handler: &mut dyn ConfigHandler,
) -> Result<ConfigData> {
    if !requires_login(options) {
        check_server_info(&config, tool)?;
        return handler.load_config();
    }
    // applyDefaultOptionValues
    let mut login = options.clone();
    login.client_id.get_or_insert_with(|| DEFAULT_CLIENT.to_owned());
    init_config_data(&mut config, &login)?;
    let mut memory = InMemoryConfigHandler::new(config.clone());
    login.init(&config);
    let mut io = Io { prompt: ctx.prompt, env: ctx.env, err: ctx.err };
    login.login(&mut memory, tool, &mut io)?;
    memory.load_config()
}

/// `initConfigData`.
pub fn init_config_data(data: &mut ConfigData, options: &AuthOptions) -> Result<()> {
    if options.server.is_some() {
        data.server_url = options.server.clone();
    }
    if options.realm.is_some() {
        data.realm = options.realm.clone();
    }
    if options.trust_store.is_some() {
        data.truststore = options.trust_store.clone();
    }
    if options.external_token.is_some() {
        data.external_token = options.external_token.clone();
    }
    let session = data.session_realm_config_data()?;
    if options.client_id.is_some() {
        session.client_id = options.client_id.clone();
    }
    if options.secret.is_some() {
        session.secret = options.secret.clone();
    }
    let grant = if options.user.is_none() { CLIENT_CREDENTIALS } else { PASSWORD };
    session.grant_type_for_authentication = Some(grant.to_owned());
    Ok(())
}

//! `kcreg.sh`: upstream's `KcRegMain` and `org.keycloak.client.registration.cli.commands` command framework: the
//! picocli command tree (with `EndpointTypeConverter`), every command's `--help` text, `BaseGlobalOptionsCmd.run`
//! (help, nothing to do, unsupported options), `help`, the `config` commands (`credentials`, `truststore`,
//! `initial-token`, `registration-token`), `attrs`, and the operations `create`, `get`, `update`, `delete` and
//! `update-token` (`ops`).

mod endpoint;
mod ops;
mod spec;

use crate::attr::AttributeKey;
use crate::cli::{Parse, ParsedCommand};
use crate::command::{auth_handler, base_auth_nothing, check_unsupported_options, print_out};
use crate::config::{ConfigData, ConfigHandler, FileConfigHandler};
use crate::error::{CliError, Result};
use crate::reflection::registration::{Class, JavaType, get_attribute_list_with_json_types, resolve_field};
use crate::reflection::representations::{CLIENT_REPRESENTATION, OIDC_CLIENT_REPRESENTATION};

pub use crate::command::{Context, Execution};
pub use endpoint::EndpointType;
pub use spec::command_spec;

/// `KcRegMain.CMD` on Unix.
pub const CMD: &str = "kcreg.sh";

/// `CmdStdinContext.TOKEN_OPTION_WARN`.
const TOKEN_OPTION_WARN: &str = "You're using what looks like an OPTION as TOKEN: ";

/// `KcRegMain.DEFAULT_CONFIG_FILE_PATH`: `<user.home>/.keycloak/kcreg.config`.
pub fn default_config_file(user_home: &str) -> String {
    format!("{user_home}/.keycloak/kcreg.config")
}

/// `KcRegMain.main`: parses `args`, runs the last command of the chain and reports errors.
pub fn execute(args: &[String], ctx: &mut Context<'_>) -> Execution {
    crate::command::execute(&command_spec(), args, ctx, run)
}

/// The help text of a command (`help()` / `usage()`), the default config path filled in.
pub fn help_text(path: &[&str], default_config_file: &str) -> String {
    let text = match path {
        [] => include_str!("help/kcreg.txt"),
        ["config"] => include_str!("help/config.txt"),
        ["config", "credentials"] => include_str!("help/config-credentials.txt"),
        ["config", "truststore"] => include_str!("help/config-truststore.txt"),
        ["config", "initial-token"] => include_str!("help/config-initial-token.txt"),
        ["config", "registration-token"] => include_str!("help/config-registration-token.txt"),
        ["create"] => include_str!("help/create.txt"),
        ["get"] => include_str!("help/get.txt"),
        ["update"] => include_str!("help/update.txt"),
        ["delete"] => include_str!("help/delete.txt"),
        ["attrs"] => include_str!("help/attrs.txt"),
        ["update-token"] => include_str!("help/update-token.txt"),
        _ => unreachable!("no help for {path:?}"),
    };
    text.replace("{DEFAULT_CONFIG}", default_config_file)
}

/// Runs the parsed command; `Ok` carries the exit code.
fn run(parse: &Parse, leaf: &ParsedCommand, ctx: &mut Context<'_>) -> Result<i32> {
    let path = parse.root.path();
    if path == ["help"] {
        let text = help_command(&leaf.positionals, &ctx.default_config_file)?;
        print_out(ctx, &text);
        return Ok(0);
    }
    // BaseGlobalOptionsCmd.run: printHelpIfNeeded.
    if parse.help {
        let text = help_text(&path, &ctx.default_config_file);
        print_out(ctx, &text);
        return Ok(0);
    }
    if nothing_to_do(&path, leaf) {
        let text = help_text(&path, &ctx.default_config_file);
        print_out(ctx, &text);
        return Ok(2);
    }
    check_unsupported(&path, leaf)?;
    match path.as_slice() {
        ["config", "credentials"] => {
            let mut handler = auth_handler(leaf, ctx)?;
            crate::command::config_credentials_login(leaf, CMD, handler.as_mut(), ctx)
        }
        ["config", "truststore"] => crate::command::config_truststore(leaf, ctx),
        ["config", "initial-token"] => config_initial_token(leaf, ctx),
        ["config", "registration-token"] => config_registration_token(leaf, ctx),
        ["attrs"] => attrs(leaf, ctx),
        ["create"] => ops::create(leaf, ctx),
        ["get"] => ops::get(leaf, ctx),
        ["update"] => ops::update(leaf, ctx),
        ["delete"] => ops::delete(leaf, ctx),
        ["update-token"] => ops::update_token(leaf, ctx),
        _ => unreachable!("commands without a body are always 'nothing to do'"),
    }
    .map(|()| 0)
}

/// `HelpCmd.run`.
fn help_command(args: &[String], default_config_file: &str) -> Result<String> {
    let Some(first) = args.first() else { return Ok(help_text(&[], default_config_file)) };
    let path: &[&str] = match first.as_str() {
        "config" => match args.get(1).map(String::as_str) {
            Some("credentials") => &["config", "credentials"],
            Some("initial-token") => &["config", "initial-token"],
            Some("registration-token") => &["config", "registration-token"],
            Some("truststore") => &["config", "truststore"],
            _ => &["config"],
        },
        "create" => &["create"],
        "get" => &["get"],
        "update" => &["update"],
        "delete" => &["delete"],
        "attrs" => &["attrs"],
        "update-token" => &["update-token"],
        other => return Err(CliError::illegal_argument(format!("Unknown command: {other}"))),
    };
    Ok(help_text(path, default_config_file))
}

/// Each command's `nothingToDo()`.
fn nothing_to_do(path: &[&str], cmd: &ParsedCommand) -> bool {
    let none = |names: &[&str]| names.iter().all(|n| cmd.str(n).is_none() && cmd.list(n).is_empty());
    let base = base_auth_nothing(cmd);
    match path {
        [] | ["config"] => true,
        ["config", "credentials"] => base,
        ["config", "truststore"] => base && cmd.positionals.is_empty() && !cmd.flag("--delete"),
        ["config", "initial-token"] => {
            base && cmd.positionals.is_empty() && !cmd.flag("--delete") && !cmd.flag("--keep-domain")
        }
        ["config", "registration-token"] => base && cmd.positionals.is_empty() && !cmd.flag("--delete"),
        ["create"] => base && none(&["--endpoint", "--file", "--set"]),
        ["get"] => base && none(&["--endpoint"]) && cmd.positionals.is_empty(),
        ["update"] => base && none(&["--endpoint", "--file"]) && cmd.group.is_empty() && cmd.positionals.is_empty(),
        ["delete"] | ["update-token"] => base && cmd.positionals.is_empty(),
        _ => false,
    }
}

/// `checkUnsupportedOptions(getUnsupportedOptions())`, which runs before `processOptions`.
fn check_unsupported(path: &[&str], cmd: &ParsedCommand) -> Result<()> {
    let names: &[&str] = match path {
        ["config", "credentials"] => &["--no-config"],
        ["config", "truststore"] => &[
            "--server",
            "--realm",
            "--client",
            "--user",
            "--password",
            "--secret",
            "--truststore",
            "--keystore",
            "--keypass",
            "--alias",
            "--no-config",
        ],
        // Upstream pairs "--trustpass" with the keyPass field, so --trustpass itself is never refused.
        ["config", "initial-token"] => &[
            "--client",
            "--user",
            "--password",
            "--secret",
            "--keystore",
            "--storepass",
            "--keypass",
            "--alias",
            "--truststore",
            "--no-config",
        ],
        _ => &[],
    };
    check_unsupported_options(cmd, names)
}

/// The token positional, read from the console when it is missing and `--delete` is not given.
fn token_or_prompt(cmd: &ParsedCommand, kind: &str, ctx: &mut Context<'_>) -> Result<Option<String>> {
    match cmd.positionals.first() {
        Some(token) => Ok(Some(token.clone())),
        None if cmd.flag("--delete") => Ok(None),
        None => Ok(Some((ctx.prompt)(kind)?)),
    }
}

/// `ConfigInitialTokenCmd.process`.
fn config_initial_token(cmd: &ParsedCommand, ctx: &mut Context<'_>) -> Result<()> {
    // processOptions: --config / --no-config (--no-config was refused above, so this is the file).
    auth_handler(cmd, ctx)?;
    let mut handler = FileConfigHandler::new(cmd.str("--config").unwrap_or(&ctx.default_config_file));
    let Some(realm) = cmd.str("--realm").map(str::to_owned) else {
        return Err(CliError::illegal_argument("Realm not specified"));
    };
    if let Some(token) = cmd.positionals.first().filter(|t| t.starts_with('-')) {
        // warnfOut
        let _ = writeln!(ctx.out, "WARN: {TOKEN_OPTION_WARN}{token}");
    }
    let delete = cmd.flag("--delete");
    let keep_domain = cmd.flag("--keep-domain");
    let token = token_or_prompt(cmd, "Initial Access Token", ctx)?;
    let server = cmd.str("--server").map(str::to_owned);
    if server.is_none() && !delete {
        // ensureRealmConfigData(null, realm) puts a null key into the endpoints map, which Jackson then refuses to
        // write: the file is created, left as it was, and the save fails.
        handler.ensure_file()?;
        return Err(CliError::runtime(format!("Failed to save {}", handler.config_file().display())));
    }
    handler.save_merge_config(&mut |config: &mut ConfigData| {
        if !keep_domain && !delete {
            config.server_url = server.clone();
            config.realm = Some(realm.clone());
        }
        match (&server, &token) {
            // --delete: getRealmConfigData(server, realm), which finds nothing for a null server.
            (Some(server), _) if delete => {
                if let Some(rdata) = config.realm_config_data_mut(server, &realm) {
                    rdata.initial_token = None;
                }
            }
            (Some(server), Some(token)) => {
                config.ensure_realm_config_data(server, &realm).initial_token = Some(token.clone());
            }
            _ => {}
        }
    })
}

/// `ConfigRegistrationTokenCmd.process`.
fn config_registration_token(cmd: &ParsedCommand, ctx: &mut Context<'_>) -> Result<()> {
    let mut handler = auth_handler(cmd, ctx)?;
    let required = |name: &str| {
        cmd.str(name)
            .map(str::to_owned)
            .ok_or_else(|| CliError::illegal_argument(format!("Required option not specified: {name}")))
    };
    let server = required("--server")?;
    let realm = required("--realm")?;
    let client = required("--client")?;
    check_unsupported_options(
        cmd,
        &[
            "--user",
            "--password",
            "--secret",
            "--keystore",
            "--storepass",
            "--keypass",
            "--alias",
            "--truststore",
            "--no-config",
        ],
    )?;
    let token = token_or_prompt(cmd, "Registration Access Token", ctx)?;
    handler.save_merge_config(&mut |config: &mut ConfigData| match &token {
        None => {
            if let Some(rdata) = config.realm_config_data_mut(&server, &realm) {
                rdata.clients.shift_remove(&client);
            }
        }
        Some(token) => {
            config.ensure_realm_config_data(&server, &realm).clients.insert(client.clone(), token.clone());
        }
    })
}

/// `AttrsCmd.process`: the attributes of the endpoint's representation, or the type of one attribute.
fn attrs(cmd: &ParsedCommand, ctx: &mut Context<'_>) -> Result<()> {
    let reg_type = match cmd.str("--endpoint") {
        Some(name) => EndpointType::of(name)?,
        None => EndpointType::Default,
    };
    let class: &'static Class = match reg_type {
        EndpointType::Default => &CLIENT_REPRESENTATION,
        EndpointType::Oidc => &OIDC_CLIENT_REPRESENTATION,
        other => return Err(CliError::illegal_argument(format!("Endpoint not supported: {}", other.constant()))),
    };
    let attr = cmd.positionals.first();
    let key = match attr {
        Some(a) => AttributeKey::parse(a)?,
        None => AttributeKey::empty(),
    };
    // resolveField: an empty key resolves to no field.
    let field = if key.components().is_empty() { None } else { Some(resolve_field(class, &key)?) };
    let mut text = String::new();
    match field {
        None => {
            text.push_str(&format!("Attributes for {} format:\n", reg_type.endpoint()));
            for (name, ty) in get_attribute_list_with_json_types(class, &key)? {
                text.push_str(&format!("  {name:<40} {ty}\n"));
            }
        }
        Some(f) => {
            text.push_str(&format!("{:<40} {}", attr.map(String::as_str).unwrap_or_default(), f.ty.arg_type_string()));
            // A list's or map's value type that is a class (not a basic or generic type) is listed.
            match f.ty {
                JavaType::List(item) | JavaType::Map(_, item)
                    if matches!(item, JavaType::Object(_) | JavaType::Enum(_) | JavaType::Any) =>
                {
                    text.push_str(", where value is:\n");
                    for field in item.attr_fields() {
                        text.push_str(&format!("    {:<36} {}\n", field.name, field.ty.type_string()));
                    }
                }
                _ => text.push('\n'),
            }
        }
    }
    let _ = ctx.out.write_all(text.as_bytes());
    Ok(())
}

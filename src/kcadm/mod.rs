//! `kcadm.sh`: upstream's `KcAdmMain` and `org.keycloak.client.admin.cli.commands` command framework: the picocli
//! command tree, every command's `--help` text, `BaseGlobalOptionsCmd.run` (help, nothing to do, unsupported
//! options), the error handlers and exit codes, `help`, and the `config` commands (`credentials` with `--status`,
//! `truststore`), and the resource commands (`create`, `get`, `update`, `delete`, the role commands,
//! `set-password`, `new-object`) in the `request` and `roles` modules.

pub(crate) mod request;
mod roles;
mod session;
mod spec;

use crate::cli::{Parse, ParsedCommand};
use crate::command::{auth_handler, base_auth_nothing, check_unsupported_options, print_out};
use crate::config_util::credentials_available;
use crate::config_util::current_time_millis;
use crate::error::{CliError, Result};

pub use crate::command::{Context, Execution, auth_options};
pub use spec::command_spec;

/// `KcAdmMain.CMD` on Unix.
pub const CMD: &str = "kcadm.sh";

/// `KcAdmMain.DEFAULT_CONFIG_FILE_PATH`: `<user.home>/.keycloak/kcadm.config`.
pub fn default_config_file(user_home: &str) -> String {
    format!("{user_home}/.keycloak/kcadm.config")
}

/// `KcAdmMain.main`: parses `args`, runs the last command of the chain and reports errors.
pub fn execute(args: &[String], ctx: &mut Context<'_>) -> Execution {
    crate::command::execute(&command_spec(), args, ctx, run)
}

/// The help text of a command (`help()`), the default config path filled in.
pub fn help_text(path: &[&str], default_config_file: &str) -> String {
    let text = match path {
        [] => include_str!("help/kcadm.txt"),
        ["config"] => include_str!("help/config.txt"),
        ["config", "credentials"] => include_str!("help/config-credentials.txt"),
        ["config", "truststore"] => include_str!("help/config-truststore.txt"),
        ["create"] => include_str!("help/create.txt"),
        ["get"] => include_str!("help/get.txt"),
        ["update"] => include_str!("help/update.txt"),
        ["delete"] => include_str!("help/delete.txt"),
        ["get-roles"] => include_str!("help/get-roles.txt"),
        ["add-roles"] => include_str!("help/add-roles.txt"),
        ["remove-roles"] => include_str!("help/remove-roles.txt"),
        ["set-password"] => include_str!("help/set-password.txt"),
        ["new-object"] => include_str!("help/new-object.txt"),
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
        ["config", "credentials"] => config_credentials(leaf, ctx),
        ["config", "truststore"] => crate::command::config_truststore(leaf, ctx),
        ["new-object"] => request::new_object(leaf, ctx),
        ["create" | "get" | "update" | "delete"] => {
            let mut handler = auth_handler(leaf, ctx)?;
            let command = path[0];
            let req = request::Request::process_options(command, leaf, leaf.positionals.first().cloned())?;
            req.process(leaf, ctx, handler.as_mut())
        }
        ["get-roles"] => {
            // GetRolesCmd.processOptions: its checks, then AbstractRequestCmd's with the placeholder URI.
            roles::get_roles_check(leaf)?;
            let mut handler = auth_handler(leaf, ctx)?;
            let uri = leaf.positionals.first().cloned().unwrap_or_else(|| "uri".to_owned());
            let mut req = request::Request::process_options("get", leaf, Some(uri))?;
            req.uri = roles::get_roles_uri(leaf, ctx, handler.as_mut())?;
            req.process(leaf, ctx, handler.as_mut())
        }
        ["add-roles" | "remove-roles"] => {
            let mut handler = auth_handler(leaf, ctx)?;
            roles::change_roles(path[0] == "add-roles", leaf, ctx, handler.as_mut())
        }
        ["set-password"] => {
            let mut handler = auth_handler(leaf, ctx)?;
            roles::set_password(leaf, ctx, handler.as_mut())
        }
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
            Some("truststore") => &["config", "truststore"],
            _ => &["config"],
        },
        "create" => &["create"],
        "get" => &["get"],
        "update" => &["update"],
        "delete" => &["delete"],
        "get-roles" => &["get-roles"],
        "add-roles" => &["add-roles"],
        "remove-roles" => &["remove-roles"],
        "set-password" => &["set-password"],
        "new-object" => &["new-object"],
        other => return Err(CliError::illegal_argument(format!("Unknown command: {other}"))),
    };
    Ok(help_text(path, default_config_file))
}

/// Each command's `nothingToDo()`.
fn nothing_to_do(path: &[&str], cmd: &ParsedCommand) -> bool {
    let none = |names: &[&str]| names.iter().all(|n| cmd.str(n).is_none() && cmd.list(n).is_empty());
    match path {
        [] | ["config"] => true,
        ["config", "credentials"] => base_auth_nothing(cmd) && !cmd.flag("--status"),
        ["config", "truststore"] => base_auth_nothing(cmd) && cmd.positionals.is_empty() && !cmd.flag("--delete"),
        ["create"] | ["get"] | ["update"] | ["delete"] => {
            base_auth_nothing(cmd)
                && none(&["--file", "--body", "--fields", "--query", "--header"])
                && cmd.positionals.is_empty()
                && cmd.group.is_empty()
        }
        ["get-roles"] => false,
        ["add-roles"] | ["remove-roles"] => {
            base_auth_nothing(cmd) && none(&["--uusername", "--uid", "--cclientid", "--roleid", "--rolename"])
        }
        ["set-password"] => base_auth_nothing(cmd) && none(&["--username", "--userid", "--new-password"]),
        ["new-object"] => none(&["--file", "--set"]),
        _ => false,
    }
}

/// `checkUnsupportedOptions(getUnsupportedOptions())`.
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
        _ => &[],
    };
    check_unsupported_options(cmd, names)
}

/// `ConfigCredentialsCmd.process`: `--status`, or `BaseConfigCredentialsCmd.process` (the login).
fn config_credentials(cmd: &ParsedCommand, ctx: &mut Context<'_>) -> Result<()> {
    let mut handler = auth_handler(cmd, ctx)?;
    if cmd.flag("--status") {
        let config = handler.load_config()?;
        let now = current_time_millis();
        let session = match (&config.server_url, &config.realm) {
            (Some(server), Some(realm)) => config.realm_config_data(server, realm),
            _ => None,
        };
        let expires_at = session.and_then(|s| s.expires_at);
        match expires_at {
            Some(expires_at) if credentials_available(&config) && now + crate::auth::AUTH_BUFFER_TIME < expires_at => {
                let line = format!(
                    "Logged in (server: {}, realm: {}, expired: false, timeToExpiry: {}s from now)",
                    config.server_url.as_deref().unwrap_or("null"),
                    config.realm.as_deref().unwrap_or("null"),
                    (expires_at - now) / 1000
                );
                print_out(ctx, &line);
            }
            _ => print_out(ctx, "You are not logged in"),
        }
        return Ok(());
    }
    crate::command::config_credentials_login(cmd, CMD, handler.as_mut(), ctx)
}

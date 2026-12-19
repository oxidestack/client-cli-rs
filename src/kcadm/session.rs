//! What every resource command does before its first request: upstream's sequence in `AbstractRequestCmd.process`
//! (and the role and password commands): `loadConfig`, `copyWithServerInfo`, `setupTruststore`, `ensureAuthInfo`
//! (a transient login when credentials are given on the command line), `ensureToken`, and the target realm and
//! admin root (`AbstractAuthOptionsCmd`, `GlobalOptionsCmdHelper.composeAdminRoot`).

use crate::cli::ParsedCommand;
use crate::command::ensure_auth_info;
use crate::config::ConfigHandler;
use crate::config_util::credentials_available;
use crate::error::Result;
use crate::http::normalize;
use crate::login::Io;

use super::{CMD, Context, auth_options};

/// The server a command talks to and how.
pub struct Target {
    /// `Bearer <token>`, or none when no credentials are available.
    pub auth: Option<String>,
    /// `getTargetRealm(config)`: `--target-realm` or the session realm (Java's `null` printed as `null`).
    pub realm: String,
    /// `--admin-root`, or `<server>/admin`.
    pub admin_root: String,
}

/// The sequence up to the token: `loadConfig` … `ensureToken`.
pub fn establish(cmd: &ParsedCommand, ctx: &mut Context<'_>, handler: &mut dyn ConfigHandler) -> Result<Target> {
    let options = auth_options(cmd);
    let config = handler.load_config()?;
    let config = options.copy_with_server_info(&config, CMD)?;
    {
        let mut io = Io { prompt: ctx.prompt, env: ctx.env, err: ctx.err };
        options.setup_truststore(&config, &mut io)?;
    }
    let config = ensure_auth_info(CMD, &options, config, ctx, handler)?;
    let mut config = options.copy_with_server_info(&config, CMD)?;
    let auth = if credentials_available(&config) {
        Some(format!("Bearer {}", crate::auth::ensure_token(&mut config, CMD, handler)?))
    } else {
        None
    };
    let server = config.server_url.clone().unwrap_or_default();
    let realm = cmd
        .str("--target-realm")
        .map(str::to_owned)
        .or_else(|| config.realm.clone())
        .unwrap_or_else(|| "null".to_owned());
    let admin_root =
        cmd.str("--admin-root").map(str::to_owned).unwrap_or_else(|| format!("{}admin", normalize(&server)));
    Ok(Target { auth, realm, admin_root })
}

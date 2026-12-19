//! `config credentials`: upstream's `BaseConfigCredentialsCmd.process` (with `BaseAuthOptionsCmd.setupTruststore`
//! and `copyWithServerInfo`) as a library call. The picocli command around it (option parsing, help, `--status`)
//! is the command framework's.
//!
//! Interaction is passed in: `prompt` is `IoUtils.readPasswordFromConsole(what)`, `env` is `System.getenv`, and
//! `err` receives what upstream prints with `printErr`.

use std::io::Write;
use std::path::Path;

use crate::auth::{get_auth_tokens, get_auth_tokens_by_jwt, get_auth_tokens_by_secret, get_signed_request_token};
use crate::config::{ConfigData, ConfigHandler};
use crate::config_util::{
    CLIENT_CREDENTIALS, DEFAULT_CLIENT, PASSWORD, check_server_info, current_time_millis, save_tokens,
};
use crate::error::{CliError, Result};
use crate::http;

/// The authentication options (`BaseAuthOptionsCmd`'s fields) a login uses.
#[derive(Debug, Clone, Default)]
pub struct AuthOptions {
    pub server: Option<String>,
    pub realm: Option<String>,
    pub client_id: Option<String>,
    pub user: Option<String>,
    pub password: Option<String>,
    pub secret: Option<String>,
    pub keystore: Option<String>,
    pub store_pass: Option<String>,
    pub key_pass: Option<String>,
    pub alias: Option<String>,
    pub trust_store: Option<String>,
    pub trust_pass: Option<String>,
    pub insecure: bool,
    pub external_token: Option<String>,
}

/// What a login needs from its surroundings.
pub struct Io<'a> {
    /// `IoUtils.readPasswordFromConsole(what)`.
    pub prompt: &'a mut dyn FnMut(&str) -> Result<String>,
    /// `System.getenv(name)`.
    pub env: &'a dyn Fn(&str) -> Option<String>,
    /// Upstream's `printErr` lines.
    pub err: &'a mut dyn Write,
}

/// The default `sigLifetime` of a signed JWT, in seconds.
pub const SIG_LIFETIME: i64 = 600;

impl AuthOptions {
    /// `BaseConfigCredentialsCmd.init(configData)`: server, realm, truststore and client id default to the config's.
    pub fn init(&mut self, config: &ConfigData) {
        if self.server.is_none() {
            self.server = config.server_url.clone();
        }
        if self.realm.is_none() {
            self.realm = config.realm.clone();
        }
        if self.trust_store.is_none() {
            self.trust_store = config.truststore.clone();
        }
        let (Some(server), Some(realm)) = (&self.server, &self.realm) else { return };
        let Some(data) = config.realm_config_data(server, realm) else { return };
        if self.client_id.is_none() {
            self.client_id = data.client_id.clone();
        }
    }

    /// `copyWithServerInfo`.
    pub fn copy_with_server_info(&self, config: &ConfigData, cmd: &str) -> Result<ConfigData> {
        let mut result = config.deepcopy();
        if let Some(server) = &self.server {
            result.server_url = Some(server.clone());
        }
        if let Some(realm) = &self.realm {
            result.realm = Some(realm.clone());
        }
        if let Some(token) = &self.external_token {
            result.external_token = Some(token.clone());
        }
        check_server_info(&result, cmd)?;
        Ok(result)
    }

    /// `setupTruststore`: for an `https:` server, the truststore from the options or the config, its password from
    /// the options, the config, `KC_CLI_TRUSTSTORE_PASSWORD` or a prompt; then `--insecure`.
    pub fn setup_truststore(&self, config: &ConfigData, io: &mut Io<'_>) -> Result<()> {
        if !config.server_url.as_deref().unwrap_or("").starts_with("https:") {
            return Ok(());
        }
        let truststore = self.trust_store.clone().or_else(|| config.truststore.clone());
        if let Some(truststore) = truststore {
            let pass = match self.trust_pass.clone().or_else(|| config.trustpass.clone()) {
                Some(pass) => pass,
                None => match (io.env)("KC_CLI_TRUSTSTORE_PASSWORD") {
                    Some(pass) => pass,
                    None => (io.prompt)("truststore password")?,
                },
            };
            http::set_truststore(Path::new(&truststore), Some(&pass))
                .map_err(|e| CliError::runtime(format!("Failed to load truststore: {truststore}")).caused_by(e))?;
        }
        if self.insecure {
            http::set_skip_certificate_validation();
        }
        Ok(())
    }

    /// `BaseConfigCredentialsCmd.process`: logs in and stores the session through `handler`; with neither a user, a
    /// secret nor a keystore it only makes `server`/`realm` current.
    pub fn login(&mut self, handler: &mut dyn ConfigHandler, cmd: &str, io: &mut Io<'_>) -> Result<()> {
        let Some(server) = self.server.clone() else {
            return Err(CliError::illegal_argument("Required option not specified: --server"));
        };
        if !is_java_url(&server) {
            return Err(CliError::runtime(format!("Invalid server endpoint url: {server}")));
        }
        let Some(realm) = self.realm.clone() else {
            return Err(CliError::illegal_argument("Required option not specified: --realm"));
        };

        let mut signed_request_token = None;
        let client_set = self.client_id.is_some();
        // applyDefaultOptionValues
        let client_id = self.client_id.get_or_insert_with(|| DEFAULT_CLIENT.to_owned()).clone();

        let mut grant_type = None;
        let print = |err: &mut dyn Write, line: String| {
            let _ = writeln!(err, "{line}");
        };
        if let Some(user) = &self.user {
            grant_type = Some(PASSWORD);
            print(io.err, format!("Logging into {server} as user {user} of realm {realm}"));
            if self.password.is_none() {
                self.password = (io.env)("KC_CLI_PASSWORD");
            }
            if self.password.is_none() {
                self.password = Some((io.prompt)("password")?);
            }
            if self.secret.as_deref() == Some("-") && self.keystore.is_none() {
                self.secret = Some((io.prompt)("client secret")?);
            }
        } else if self.keystore.is_some() || self.secret.is_some() || client_set {
            grant_type = Some(CLIENT_CREDENTIALS);
            print(io.err, format!("Logging into {server} as service-account-{client_id} of realm {realm}"));
            if self.keystore.is_none() && self.secret.is_none() {
                self.secret = (io.env)("KC_CLI_CLIENT_SECRET");
                if self.secret.is_none() {
                    self.secret = Some((io.prompt)("client secret")?);
                }
            }
        }

        if let Some(keystore) = self.keystore.clone() {
            if self.secret.is_some() {
                return Err(CliError::illegal_argument("Can't use both --keystore and --secret"));
            }
            if !Path::new(&keystore).is_file() {
                return Err(CliError::runtime(format!("No such keystore file: {keystore}")));
            }
            if self.store_pass.is_none() {
                self.store_pass = (io.env)("KC_CLI_STORE_PASSWORD");
            }
            if self.key_pass.is_none() {
                self.key_pass = (io.env)("KC_CLI_KEY_PASSWORD");
            }
            if self.store_pass.is_none() {
                self.store_pass = Some((io.prompt)("keystore password")?);
                if self.key_pass.is_none() {
                    self.key_pass = Some((io.prompt)("key password")?);
                }
            }
            let store_pass = self.store_pass.clone().unwrap_or_default();
            let key_pass = self.key_pass.get_or_insert_with(|| store_pass.clone()).clone();
            let alias = self.alias.get_or_insert_with(|| client_id.clone()).clone();
            let realm_info_url = format!("{server}/realms/{realm}");
            signed_request_token = Some(get_signed_request_token(
                &keystore,
                &store_pass,
                &key_pass,
                &alias,
                SIG_LIFETIME,
                &client_id,
                &realm_info_url,
            )?);
        }

        if self.user.is_none() && self.secret.is_none() && self.keystore.is_none() {
            return handler.save_merge_config(&mut |config: &mut ConfigData| {
                config.server_url = Some(server.clone());
                config.realm = Some(realm.clone());
            });
        }

        let loaded = handler.load_config()?;
        self.setup_truststore(&self.copy_with_server_info(&loaded, cmd)?, io)?;

        let user = self.user.as_deref();
        let password = self.password.as_deref();
        let tokens = match (&signed_request_token, &self.secret) {
            (Some(jwt), _) => get_auth_tokens_by_jwt(&server, &realm, user, password, &client_id, jwt)?,
            (None, Some(secret)) => get_auth_tokens_by_secret(&server, &realm, user, password, &client_id, secret)?,
            // A user without a client secret or key: user is set here, and so is its password.
            (None, None) => {
                get_auth_tokens(&server, &realm, user.unwrap_or_default(), password.unwrap_or_default(), &client_id)?
            }
        };
        let sig_expires_at = signed_request_token.as_ref().map(|_| current_time_millis() + SIG_LIFETIME * 1000);
        save_tokens(
            handler,
            &tokens,
            &server,
            &realm,
            &client_id,
            signed_request_token.as_deref(),
            sig_expires_at,
            self.secret.as_deref(),
            grant_type,
        )
    }
}

/// `new URL(server)` succeeds: a scheme the JDK has a protocol handler for.
fn is_java_url(value: &str) -> bool {
    let Some((scheme, _)) = value.split_once(':') else { return false };
    matches!(scheme.to_ascii_lowercase().as_str(), "http" | "https" | "ftp" | "file" | "jar" | "mailto" | "jrt")
}

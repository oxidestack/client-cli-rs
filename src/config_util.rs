//! Upstream's `org.keycloak.client.cli.util.ConfigUtil`. Upstream keeps the current `ConfigHandler` in a static; the
//! port passes it to the functions that need it.

use crate::auth::AccessTokenResponse;
use crate::config::{ConfigData, ConfigHandler, RealmConfigData};
use crate::error::{CliError, Result};

/// `DEFAULT_CLIENT`.
pub const DEFAULT_CLIENT: &str = "admin-cli";

/// `OAuth2Constants.CLIENT_CREDENTIALS`.
pub const CLIENT_CREDENTIALS: &str = "client_credentials";
/// `OAuth2Constants.PASSWORD`.
pub const PASSWORD: &str = "password";

/// `getRegistrationToken`: an empty stored token is none.
pub fn registration_token(data: &RealmConfigData, client_id: &str) -> Option<String> {
    data.clients.get(client_id).filter(|t| !t.is_empty()).cloned()
}

/// `setRegistrationToken`: none is stored as an empty string (which `merge` turns into a removal).
pub fn set_registration_token(data: &mut RealmConfigData, client_id: &str, token: Option<&str>) {
    data.clients.insert(client_id.to_owned(), token.unwrap_or("").to_owned());
}

/// Java's `System.currentTimeMillis()`.
pub fn current_time_millis() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis() as i64).unwrap_or(0)
}

/// `saveTokens`: makes `endpoint`/`realm` current and stores the tokens and how they were obtained.
#[allow(clippy::too_many_arguments)]
pub fn save_tokens(
    handler: &mut dyn ConfigHandler,
    tokens: &AccessTokenResponse,
    endpoint: &str,
    realm: &str,
    client_id: &str,
    sign_key: Option<&str>,
    sig_expires_at: Option<i64>,
    secret: Option<&str>,
    grant_type_for_authentication: Option<&str>,
) -> Result<()> {
    handler.save_merge_config(&mut |config: &mut ConfigData| {
        config.server_url = Some(endpoint.to_owned());
        config.realm = Some(realm.to_owned());

        let realm_config = config.ensure_realm_config_data(endpoint, realm);
        realm_config.token = tokens.access_token.clone();
        realm_config.refresh_token = tokens.refresh_token.clone();
        realm_config.signing_token = sign_key.map(str::to_owned);
        realm_config.secret = secret.map(str::to_owned);
        realm_config.expires_at = Some(current_time_millis() + tokens.expires_in * 1000);
        if realm_config.refresh_token.is_some() {
            realm_config.refresh_expires_at = Some(if tokens.refresh_expires_in == 0 {
                i64::MAX
            } else {
                current_time_millis() + tokens.refresh_expires_in * 1000
            });
        }
        realm_config.sig_expires_at = sig_expires_at;
        realm_config.client_id = Some(client_id.to_owned());
        realm_config.grant_type_for_authentication = grant_type_for_authentication.map(str::to_owned);
    })
}

/// `checkServerInfo`.
pub fn check_server_info(config: &ConfigData, cmd: &str) -> Result<()> {
    if config.server_url.is_none() {
        return Err(CliError::runtime(format!("No server specified. Use --server, or '{cmd} config credentials'.")));
    }
    if config.realm.is_none() && config.external_token.is_none() {
        return Err(CliError::runtime(format!(
            "No realm or token specified. Use --realm, --token, or '{cmd} config credentials'."
        )));
    }
    Ok(())
}

/// `credentialsAvailable`: a token was given, or the current session can be refreshed (a refresh token, or an access
/// token obtained with `client_credentials`, which is simply requested again).
pub fn credentials_available(config: &ConfigData) -> bool {
    if config.server_url.is_none() {
        return false;
    }
    if config.external_token.is_some() {
        return true;
    }
    let (Some(server), Some(realm)) = (&config.server_url, &config.realm) else {
        return false;
    };
    // `sessionRealmConfigData()` creates a missing session; an empty one has no tokens either way.
    let Some(session) = config.realm_config_data(server, realm) else {
        return false;
    };
    session.refresh_token.is_some()
        || (session.token.is_some() && session.grant_type_for_authentication.as_deref() == Some(CLIENT_CREDENTIALS))
}

/// `getEffectiveClientId`.
pub fn effective_client_id(config: &ConfigData) -> String {
    let session = match (&config.server_url, &config.realm) {
        (Some(server), Some(realm)) => config.realm_config_data(server, realm),
        _ => None,
    };
    session.and_then(|s| s.client_id.clone()).unwrap_or_else(|| DEFAULT_CLIENT.to_owned())
}

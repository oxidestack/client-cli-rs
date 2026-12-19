//! Upstream's `org.keycloak.client.cli.util.AuthUtil`: the token endpoint grants (password, client credentials with
//! a secret or a signed JWT), the signed JWT itself, and `ensureToken`, which refreshes an access token about to
//! expire and stores the new tokens.
//!
//! Request bodies are built as upstream builds them: user names, passwords and client ids URL-encoded, the refresh
//! token, the grant type and the client assertion appended as they are.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::Deserialize;

use crate::config::{ConfigData, ConfigHandler};
use crate::config_util::{check_server_info, current_time_millis};
use crate::error::{CliError, Result};
use crate::http::{APPLICATION_FORM_URL_ENCODED, APPLICATION_JSON, do_post, urlencode};
use crate::keystore::KeyStore;

/// `AUTH_BUFFER_TIME`: a token with less than this many milliseconds left counts as expired.
pub const AUTH_BUFFER_TIME: i64 = 5000;

/// The fields of `AccessTokenResponse` the tools read.
#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
pub struct AccessTokenResponse {
    #[serde(default)]
    pub access_token: Option<String>,
    #[serde(default)]
    pub expires_in: i64,
    #[serde(default)]
    pub refresh_expires_in: i64,
    #[serde(default)]
    pub refresh_token: Option<String>,
    #[serde(default)]
    pub token_type: Option<String>,
    #[serde(default)]
    pub id_token: Option<String>,
    #[serde(default)]
    pub session_state: Option<String>,
    #[serde(default)]
    pub scope: Option<String>,
}

fn read_tokens(body: &[u8]) -> Result<AccessTokenResponse> {
    serde_json::from_slice(body).map_err(|e| CliError::runtime("Error receiving response: ").caused_by(e))
}

fn token_url(server: &str, realm: &str) -> String {
    format!("{server}/realms/{realm}/protocol/openid-connect/token")
}

/// `BasicAuthHelper.RFC6749.createHeader`: both parts form-encoded, then Basic.
pub fn basic_auth_rfc6749(username: &str, password: &str) -> String {
    let pair = format!("{}:{}", urlencode(username), urlencode(password));
    format!("Basic {}", base64::engine::general_purpose::STANDARD.encode(pair))
}

/// `ensureToken`: the token to send. A given `--token` as is; otherwise the session's access token, refreshed first
/// when it expires within [`AUTH_BUFFER_TIME`] (with the refresh token, or by repeating the session's grant).
pub fn ensure_token(config: &mut ConfigData, cmd: &str, handler: &mut dyn ConfigHandler) -> Result<String> {
    if let Some(token) = &config.external_token {
        return Ok(token.clone());
    }
    check_server_info(config, cmd)?;

    let realm_config = config.session_realm_config_data()?.clone();
    let now = current_time_millis();

    if realm_config.expires_at.unwrap_or(0) - now >= AUTH_BUFFER_TIME {
        return Ok(realm_config.token.clone().unwrap_or_default());
    }
    let expired = || CliError::runtime(format!("Session has expired. Login again with '{cmd} config credentials'"));
    if realm_config.refresh_expires_at.is_some_and(|at| at - now < AUTH_BUFFER_TIME) {
        return Err(expired());
    }
    if realm_config.sig_expires_at.is_some_and(|at| at - now < AUTH_BUFFER_TIME) {
        return Err(expired());
    }

    let mut refresh = || -> Result<String> {
        let mut authorization = None;
        let mut body = match &realm_config.refresh_token {
            Some(refresh_token) => format!("grant_type=refresh_token&refresh_token={refresh_token}"),
            None => format!("grant_type={}", realm_config.grant_type_for_authentication.as_deref().unwrap_or("null")),
        };
        let client_id = realm_config.client_id.clone().unwrap_or_default();
        body.push_str(&format!("&client_id={}", urlencode(&client_id)));
        if let Some(signing_token) = &realm_config.signing_token {
            body.push_str("&client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer");
            body.push_str(&format!("&client_assertion={signing_token}"));
        } else if let Some(secret) = &realm_config.secret {
            authorization = Some(basic_auth_rfc6749(&client_id, secret));
        }

        let url = token_url(realm_config.server_url().unwrap_or(""), realm_config.realm().unwrap_or(""));
        let result =
            do_post(&url, APPLICATION_FORM_URL_ENCODED, APPLICATION_JSON, Some(&body), authorization.as_deref())?;
        let token = read_tokens(&result)?;

        handler.save_merge_config(&mut |cfg: &mut ConfigData| {
            let Ok(realm_data) = cfg.session_realm_config_data() else { return };
            realm_data.token = token.access_token.clone();
            realm_data.refresh_token = token.refresh_token.clone();
            realm_data.expires_at = Some(current_time_millis() + token.expires_in * 1000);
            if token.refresh_token.is_some() {
                realm_data.refresh_expires_at = Some(current_time_millis() + token.refresh_expires_in * 1000);
            }
        })?;
        Ok(token.access_token.clone().unwrap_or_default())
    };
    refresh().map_err(|e| CliError::runtime(format!("Failed to refresh access token - {}", e.message())).caused_by(e))
}

/// `getAuthTokens`: the password grant for a public client.
pub fn get_auth_tokens(
    server: &str,
    realm: &str,
    user: &str,
    password: &str,
    client_id: &str,
) -> Result<AccessTokenResponse> {
    let body = format!(
        "grant_type=password&username={}&password={}&client_id={}",
        urlencode(user),
        urlencode(password),
        urlencode(client_id)
    );
    let result = do_post(&token_url(server, realm), APPLICATION_FORM_URL_ENCODED, APPLICATION_JSON, Some(&body), None)?;
    read_tokens(&result)
}

/// `getAuthTokensByJWT`: the password grant (with `user`) or client credentials, the client authenticated by a
/// signed JWT.
pub fn get_auth_tokens_by_jwt(
    server: &str,
    realm: &str,
    user: Option<&str>,
    password: Option<&str>,
    client_id: &str,
    signed_request_token: &str,
) -> Result<AccessTokenResponse> {
    let mut body = format!(
        "client_id={}&client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer&client_assertion={signed_request_token}",
        urlencode(client_id)
    );
    match user {
        Some(user) => {
            let password = password.ok_or_else(|| CliError::runtime("No password specified"))?;
            body.push_str(&format!(
                "&grant_type=password&username={}&password={}",
                urlencode(user),
                urlencode(password)
            ));
        }
        None => body.push_str("&grant_type=client_credentials"),
    }
    let result = do_post(&token_url(server, realm), APPLICATION_FORM_URL_ENCODED, APPLICATION_JSON, Some(&body), None)?;
    read_tokens(&result)
}

/// `getAuthTokensBySecret`: the password grant (with `user`) or client credentials, the client authenticated by its
/// secret (HTTP Basic).
pub fn get_auth_tokens_by_secret(
    server: &str,
    realm: &str,
    user: Option<&str>,
    password: Option<&str>,
    client_id: &str,
    secret: &str,
) -> Result<AccessTokenResponse> {
    let body = match user {
        Some(user) => {
            let password = password.ok_or_else(|| CliError::runtime("No password specified"))?;
            format!(
                "client_id={}&grant_type=password&username={}&password={}",
                urlencode(client_id),
                urlencode(user),
                urlencode(password)
            )
        }
        None => "grant_type=client_credentials".to_owned(),
    };
    let authorization = basic_auth_rfc6749(client_id, secret);
    let result = do_post(
        &token_url(server, realm),
        APPLICATION_FORM_URL_ENCODED,
        APPLICATION_JSON,
        Some(&body),
        Some(&authorization),
    )?;
    read_tokens(&result)
}

/// `getSignedRequestToken`: a JWT (`jti`, `iss` and `sub` the client id, `aud` the realm URL, valid `sigLifetime`
/// seconds) signed RS256 with the keystore's key `alias`.
pub fn get_signed_request_token(
    keystore: &str,
    store_pass: &str,
    key_pass: &str,
    alias: &str,
    sig_lifetime: i64,
    client_id: &str,
    realm_info_url: &str,
) -> Result<String> {
    let key = load_private_key(keystore, store_pass, key_pass, alias)?;

    let now = current_time_millis() / 1000;
    // JsonWebToken's properties in Jackson's order; null ones left out.
    let mut claims = serde_json::Map::new();
    claims.insert("exp".into(), (now + sig_lifetime).into());
    claims.insert("nbf".into(), now.into());
    claims.insert("iat".into(), now.into());
    claims.insert("jti".into(), generate_secure_id()?.into());
    claims.insert("iss".into(), client_id.into());
    claims.insert("aud".into(), realm_info_url.into());
    claims.insert("sub".into(), client_id.into());
    let payload = crate::json::to_compact_string(&serde_json::Value::Object(claims));

    // JWSBuilder without a type or key id: the header names the algorithm only.
    let signing_input = format!("{}.{}", URL_SAFE_NO_PAD.encode(r#"{"alg":"RS256"}"#), URL_SAFE_NO_PAD.encode(payload));
    let signature = key.sign(signing_input.as_bytes())?;
    Ok(format!("{signing_input}.{}", URL_SAFE_NO_PAD.encode(signature)))
}

/// `SecretGenerator.generateSecureID`: 16 random bytes printed as a UUID.
fn generate_secure_id() -> Result<String> {
    let mut bytes = [0u8; 16];
    ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut bytes)
        .map_err(|_| CliError::runtime("Failed to generate a random id"))?;
    Ok(uuid::Uuid::from_bytes(bytes).to_string())
}

/// An RSA private key from a keystore.
pub struct SigningKey(ring::signature::RsaKeyPair);

impl SigningKey {
    /// RSASSA-PKCS1-v1_5 with SHA-256.
    pub fn sign(&self, message: &[u8]) -> Result<Vec<u8>> {
        let mut signature = vec![0; self.0.public().modulus_len()];
        self.0
            .sign(&ring::signature::RSA_PKCS1_SHA256, &ring::rand::SystemRandom::new(), message, &mut signature)
            .map_err(|_| CliError::runtime("Failed to sign the request token"))?;
        Ok(signature)
    }
}

/// `KeystoreUtil.loadKeyPairFromKeystore`: every failure is `Failed to load private key: <reason>`.
pub fn load_private_key(keystore: &str, store_pass: &str, key_pass: &str, alias: &str) -> Result<SigningKey> {
    let failed = |e: CliError| CliError::runtime(format!("Failed to load private key: {}", e.message())).caused_by(e);
    let bytes = std::fs::read(keystore)
        .map_err(|e| failed(CliError::runtime(format!("{keystore} (No such file or directory)")).caused_by(e)))?;
    let store = KeyStore::load(&bytes, store_pass).map_err(failed)?;
    let Some(der) = store.private_key(alias, key_pass).map_err(failed)? else {
        return Err(failed(CliError::runtime(format!("Couldn't load key with alias '{alias}' from keystore"))));
    };
    if store.certificate(alias).is_none() {
        return Err(failed(CliError::runtime(format!("Couldn't load public key with alias '{alias}' from keystore"))));
    }
    ring::signature::RsaKeyPair::from_pkcs8(&der)
        .map(SigningKey)
        .map_err(|e| failed(CliError::runtime(format!("Unsupported private key: {e}"))))
}

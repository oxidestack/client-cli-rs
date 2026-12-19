//! `config credentials` and token refresh against the oracle's recorded answers.
//!
//! `tests/fixtures/kcadm/record.sh` ran the oracle's `kcadm.sh` (quay.io/keycloak/keycloak:26.5.3) for each login
//! below and kept the config file it wrote and what it printed (`record.out`); `tests/fixtures/http/*.http` are the
//! oracle's token endpoint and admin API answers for the same requests. Each test sends the port's request to a
//! replay of those answers and compares the port's config file with the oracle kcadm's, token values, expiry times
//! and the server URL blanked.

mod common;

use std::cell::RefCell;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use client_cli::auth::{self, ensure_token};
use client_cli::config::{ConfigHandler, FileConfigHandler};
use client_cli::login::{AuthOptions, Io};
use common::{kcadm_section, normalize_config, replay};

const KEYSTORE_P12: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/keystore/jwt1121.p12");
const KEYSTORE_JKS: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/keystore/jwt1121.jks");

struct Outcome {
    result: client_cli::error::Result<()>,
    file: String,
    err: String,
}

fn login(mut options: AuthOptions, answers: Vec<&'static str>) -> (Outcome, replay::Replay) {
    let replay = replay::serve(answers);
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("kcadm.config");
    options.server = Some(replay.url.clone());
    let mut handler = FileConfigHandler::new(&path);
    let mut err = Vec::new();
    let mut prompt = |what: &str| panic!("prompted for {what}");
    let env = |_: &str| None;
    let result = options.login(&mut handler, "kcadm.sh", &mut Io { prompt: &mut prompt, env: &env, err: &mut err });
    let file = std::fs::read_to_string(&path).unwrap_or_default();
    (Outcome { result, file, err: String::from_utf8(err).unwrap() }, replay)
}

fn opts(realm: &str) -> AuthOptions {
    AuthOptions { realm: Some(realm.into()), ..AuthOptions::default() }
}

fn oracle_stderr(name: &str, server: &str) -> String {
    kcadm_section(&format!("{name}.stderr")).replace("http://localhost:8080", server)
}

#[test]
fn password_login_writes_the_oracle_file() {
    let options = AuthOptions { user: Some("admin".into()), password: Some("admin".into()), ..opts("master") };
    let (out, replay) = login(options, vec!["token-password"]);
    out.result.unwrap();
    assert_eq!(
        normalize_config(&out.file, &replay.url),
        normalize_config(&kcadm_section("login-password.file"), "http://localhost:8080")
    );
    assert_eq!(out.err.trim_end(), oracle_stderr("login-password", &replay.url));
    let requests = replay.requests.lock().unwrap();
    assert_eq!(requests[0].path, "/realms/master/protocol/openid-connect/token");
    assert_eq!(requests[0].body, "grant_type=password&username=admin&password=admin&client_id=admin-cli");
    assert_eq!(requests[0].header("content-type"), Some("application/x-www-form-urlencoded"));
    assert_eq!(requests[0].header("accept"), Some("application/json"));
    assert_eq!(requests[0].header("authorization"), None);
}

#[test]
fn client_secret_login_writes_the_oracle_file() {
    let options =
        AuthOptions { client_id: Some("svc1121".into()), secret: Some("svcsecret1121".into()), ..opts("master") };
    let (out, replay) = login(options, vec!["token-client-credentials"]);
    out.result.unwrap();
    assert_eq!(
        normalize_config(&out.file, &replay.url),
        normalize_config(&kcadm_section("login-secret.file"), "http://localhost:8080")
    );
    assert_eq!(out.err.trim_end(), oracle_stderr("login-secret", &replay.url));
    let requests = replay.requests.lock().unwrap();
    assert_eq!(requests[0].body, "grant_type=client_credentials");
    assert_eq!(requests[0].header("authorization"), Some("Basic c3ZjMTEyMTpzdmNzZWNyZXQxMTIx"));
}

fn decode_part(part: &str) -> serde_json::Value {
    serde_json::from_slice(&URL_SAFE_NO_PAD.decode(part).unwrap()).unwrap()
}

/// The signed JWT the port sends has the oracle's header and claims (same names, order and lifetime).
fn check_client_assertion(body: &str, server: &str) {
    let assertion = body.split('&').find_map(|p| p.strip_prefix("client_assertion=")).unwrap();
    let parts: Vec<_> = assertion.split('.').collect();
    let oracle_token = kcadm_section("login-jwt.file");
    let oracle: serde_json::Value = serde_json::from_str(&oracle_token).unwrap();
    let oracle = oracle["endpoints"]["http://localhost:8080"]["master"]["signingToken"].as_str().unwrap().to_owned();
    let oracle_parts: Vec<_> = oracle.split('.').collect();
    assert_eq!(decode_part(parts[0]), decode_part(oracle_parts[0]));
    let (ours, theirs) = (decode_part(parts[1]), decode_part(oracle_parts[1]));
    let keys = |v: &serde_json::Value| v.as_object().unwrap().keys().cloned().collect::<Vec<_>>();
    assert_eq!(keys(&ours), keys(&theirs));
    assert_eq!(ours["exp"].as_i64().unwrap() - ours["iat"].as_i64().unwrap(), 600);
    assert_eq!(ours["nbf"], ours["iat"]);
    assert_eq!(ours["iss"], "jwt1121");
    assert_eq!(ours["sub"], "jwt1121");
    assert_eq!(ours["aud"], format!("{server}/realms/master"));
    assert_eq!(ours["jti"].as_str().unwrap().len(), 36);
    assert_eq!(URL_SAFE_NO_PAD.decode(parts[2]).unwrap().len(), 256, "RS256 with the 2048-bit key");
}

#[test]
fn signed_jwt_login_from_pkcs12_writes_the_oracle_file() {
    let options = AuthOptions {
        client_id: Some("jwt1121".into()),
        keystore: Some(KEYSTORE_P12.into()),
        store_pass: Some("storepass1121".into()),
        ..opts("master")
    };
    let (out, replay) = login(options, vec!["token-client-credentials"]);
    out.result.unwrap();
    assert_eq!(
        normalize_config(&out.file, &replay.url),
        normalize_config(&kcadm_section("login-jwt.file"), "http://localhost:8080")
    );
    assert_eq!(out.err.trim_end(), oracle_stderr("login-jwt", &replay.url));
    let requests = replay.requests.lock().unwrap();
    let body = &requests[0].body;
    assert!(body.starts_with(
        "client_id=jwt1121&client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer&client_assertion="
    ));
    assert!(body.ends_with("&grant_type=client_credentials"));
    assert_eq!(requests[0].header("authorization"), None);
    check_client_assertion(body, &replay.url);
    // The stored signing token is the one sent.
    let file: serde_json::Value = serde_json::from_str(&out.file).unwrap();
    let stored = file["endpoints"][&replay.url]["master"]["signingToken"].as_str().unwrap();
    assert!(body.contains(stored));
}

#[test]
fn signed_jwt_login_from_jks_writes_the_oracle_file() {
    let options = AuthOptions {
        client_id: Some("jwt1121".into()),
        keystore: Some(KEYSTORE_JKS.into()),
        store_pass: Some("storepass1121".into()),
        key_pass: Some("keypass1121".into()),
        alias: Some("jwt1121".into()),
        ..opts("master")
    };
    let (out, replay) = login(options, vec!["token-client-credentials"]);
    out.result.unwrap();
    assert_eq!(
        normalize_config(&out.file, &replay.url),
        normalize_config(&kcadm_section("login-jwt-jks.file"), "http://localhost:8080")
    );
    check_client_assertion(&replay.requests.lock().unwrap()[0].body, &replay.url);
}

#[test]
fn the_jks_and_pkcs12_keys_are_the_same_key() {
    let p12 = auth::load_private_key(KEYSTORE_P12, "storepass1121", "storepass1121", "jwt1121").unwrap();
    let jks = auth::load_private_key(KEYSTORE_JKS, "storepass1121", "keypass1121", "jwt1121").unwrap();
    // RSASSA-PKCS1-v1_5 is deterministic.
    assert_eq!(p12.sign(b"x").unwrap(), jks.sign(b"x").unwrap());
}

#[test]
fn keystore_errors() {
    let message = |r: client_cli::error::Result<auth::SigningKey>| r.err().unwrap().message().to_owned();
    assert_eq!(
        message(auth::load_private_key(KEYSTORE_P12, "storepass1121", "storepass1121", "nosuch")),
        "Failed to load private key: Couldn't load key with alias 'nosuch' from keystore"
    );
    assert_eq!(
        message(auth::load_private_key(KEYSTORE_P12, "wrong", "wrong", "jwt1121")),
        "Failed to load private key: keystore password was incorrect"
    );
    assert_eq!(
        message(auth::load_private_key(KEYSTORE_JKS, "wrong", "wrong", "jwt1121")),
        "Failed to load private key: Keystore was tampered with, or password was incorrect"
    );
}

/// The oracle's error lines for failed logins: the token endpoint's `error_description [error]`.
#[test]
fn failed_login_texts_are_the_oracle_kcadm_texts() {
    let cases: [(&str, AuthOptions, &str); 3] = [
        (
            "login-bad-password",
            AuthOptions { user: Some("admin".into()), password: Some("wrong".into()), ..opts("master") },
            "token-bad-password",
        ),
        (
            "login-bad-secret",
            AuthOptions { client_id: Some("svc1121".into()), secret: Some("wrong".into()), ..opts("master") },
            "token-bad-secret",
        ),
        (
            "login-bad-realm",
            AuthOptions { user: Some("admin".into()), password: Some("admin".into()), ..opts("nosuch1121") },
            "token-bad-realm",
        ),
    ];
    for (name, options, answer) in cases {
        let (out, replay) = login(options, vec![answer]);
        let error = out.result.unwrap_err();
        let expected = oracle_stderr(name, &replay.url);
        assert_eq!(format!("{}{}\n", out.err, error.message()), format!("{expected}\n"), "{name}");
        assert_eq!(kcadm_section(&format!("{name}.exit")), "1");
        assert!(out.file.is_empty(), "{name}: nothing stored");
    }
}

/// `ensureToken` on a session whose access token has expired: the oracle's file before, the port's refresh against
/// the oracle's answer, the oracle's file after.
fn refresh(case: &str, answer: &'static str) -> (client_cli::error::Result<String>, String, String, replay::Replay) {
    let replay = replay::serve(vec![answer]);
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("kcadm.config");
    let before = kcadm_section(&format!("refresh-{case}-before.file")).replace("http://localhost:8080", &replay.url);
    // A refresh token the oracle recorded expires; keep the session alive for the test.
    let before = before.replace("\"refreshExpiresAt\" : 17", "\"refreshExpiresAt\" : 97");
    let before = before.replace("\"sigExpiresAt\" : 17", "\"sigExpiresAt\" : 97");
    std::fs::write(&path, &before).unwrap();
    let mut handler = FileConfigHandler::new(&path);
    let mut config = handler.load_config().unwrap();
    let result = ensure_token(&mut config, "kcadm.sh", &mut handler);
    let after = std::fs::read_to_string(&path).unwrap();
    (result, before, after, replay)
}

#[test]
fn refresh_with_a_refresh_token_updates_the_file_as_the_oracle() {
    let (result, _, after, replay) = refresh("p", "token-refresh");
    let token = result.unwrap();
    assert_eq!(
        normalize_config(&after, &replay.url),
        normalize_config(&kcadm_section("refresh-p-after.file"), "http://localhost:8080")
    );
    let file: serde_json::Value = serde_json::from_str(&after).unwrap();
    let session = &file["endpoints"][&replay.url]["master"];
    assert_eq!(session["token"], token.as_str());
    let now = client_cli::config_util::current_time_millis();
    let expires = session["expiresAt"].as_i64().unwrap();
    assert!((now + 50_000..=now + 60_000).contains(&expires), "expiresAt is now + expires_in");
    assert!(session["refreshExpiresAt"].as_i64().unwrap() > now + 1_000_000);
    let requests = replay.requests.lock().unwrap();
    let before: serde_json::Value = serde_json::from_str(&kcadm_section("refresh-p-before.file")).unwrap();
    let refresh_token = before["endpoints"]["http://localhost:8080"]["master"]["refreshToken"].as_str().unwrap();
    assert_eq!(requests[0].body, format!("grant_type=refresh_token&refresh_token={refresh_token}&client_id=admin-cli"));
}

#[test]
fn refresh_without_a_refresh_token_repeats_the_client_credentials_grant() {
    let (result, _, after, replay) = refresh("c", "token-client-credentials");
    result.unwrap();
    assert_eq!(
        normalize_config(&after, &replay.url),
        normalize_config(&kcadm_section("refresh-c-after.file"), "http://localhost:8080")
    );
    let requests = replay.requests.lock().unwrap();
    assert_eq!(requests[0].body, "grant_type=client_credentials&client_id=svc1121");
    assert_eq!(requests[0].header("authorization"), Some("Basic c3ZjMTEyMTpzdmNzZWNyZXQxMTIx"));
}

#[test]
fn refresh_with_a_used_signed_jwt_fails_as_the_oracle_and_keeps_the_file() {
    let (result, before, after, replay) = refresh("j", "token-jwt-reused");
    assert_eq!(result.unwrap_err().message(), kcadm_section("refresh-j.stderr").trim_end());
    assert_eq!(after, before);
    let body = &replay.requests.lock().unwrap()[0].body;
    assert!(body.starts_with("grant_type=client_credentials&client_id=jwt1121&client_assertion_type="));
}

#[test]
fn refresh_with_a_bad_refresh_token_fails_as_the_oracle() {
    let (result, _, _, _) = refresh("p", "token-bad-refresh");
    assert_eq!(result.unwrap_err().message(), kcadm_section("refresh-failed.stderr").trim_end());
}

#[test]
fn an_expired_session_asks_for_a_new_login() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("kcadm.config");
    let text = kcadm_section("login-password.file");
    let re = |t: &str, key: &str| {
        let start = t.find(&format!("\"{key}\" : ")).unwrap() + key.len() + 5;
        let end = start + t[start..].find(|c: char| !c.is_ascii_digit()).unwrap();
        format!("{}0{}", &t[..start], &t[end..])
    };
    std::fs::write(&path, re(&re(&text, "expiresAt"), "refreshExpiresAt")).unwrap();
    let mut handler = FileConfigHandler::new(&path);
    let mut config = handler.load_config().unwrap();
    let error = ensure_token(&mut config, "kcadm.sh", &mut handler).unwrap_err();
    assert_eq!(error.message(), kcadm_section("session-expired.stderr").trim_end());
}

#[test]
fn a_valid_token_is_used_as_is_and_a_given_token_wins() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("kcadm.config");
    let text = kcadm_section("login-password.file").replace("\"expiresAt\" : 17", "\"expiresAt\" : 97");
    std::fs::write(&path, &text).unwrap();
    let handler = RefCell::new(FileConfigHandler::new(&path));
    let mut config = handler.borrow().load_config().unwrap();
    let token = ensure_token(&mut config, "kcadm.sh", &mut *handler.borrow_mut()).unwrap();
    assert!(token.starts_with("eyJ"));
    config.external_token = Some("given".into());
    assert_eq!(ensure_token(&mut config, "kcadm.sh", &mut *handler.borrow_mut()).unwrap(), "given");
    assert_eq!(std::fs::read_to_string(&path).unwrap(), text);
}

#[test]
fn server_and_realm_only_make_them_current() {
    let (out, replay) = login(opts("master"), vec![]);
    out.result.unwrap();
    assert_eq!(out.file, kcadm_section("login-server-realm.file").replace("http://localhost:8080", &replay.url));
    assert!(out.err.is_empty());
}

#[test]
fn missing_options_are_invalid_input() {
    let mut handler = client_cli::config::InMemoryConfigHandler::default();
    let mut prompt = |_: &str| unreachable!();
    let env = |_: &str| None;
    let mut err = Vec::new();
    let mut io = Io { prompt: &mut prompt, env: &env, err: &mut err };
    let e = AuthOptions::default().login(&mut handler, "kcadm.sh", &mut io).unwrap_err();
    assert_eq!(e.message(), "Required option not specified: --server");
    assert_eq!(e.kind(), &client_cli::error::ErrorKind::IllegalArgument);
    let e = AuthOptions { server: Some("localhost:8080".into()), ..AuthOptions::default() }
        .login(&mut handler, "kcadm.sh", &mut io)
        .unwrap_err();
    assert_eq!(e.message(), "Invalid server endpoint url: localhost:8080");
    let e = AuthOptions { server: Some("http://localhost:8080".into()), ..AuthOptions::default() }
        .login(&mut handler, "kcadm.sh", &mut io)
        .unwrap_err();
    assert_eq!(e.message(), "Required option not specified: --realm");
    let e = AuthOptions {
        server: Some("http://localhost:8080".into()),
        client_id: Some("c".into()),
        secret: Some("s".into()),
        keystore: Some(KEYSTORE_P12.into()),
        ..opts("master")
    }
    .login(&mut handler, "kcadm.sh", &mut io)
    .unwrap_err();
    assert_eq!(e.message(), "Can't use both --keystore and --secret");
}

#[test]
fn passwords_come_from_the_environment_then_the_prompt() {
    let replay = replay::serve(vec!["token-password"]);
    let mut handler = client_cli::config::InMemoryConfigHandler::default();
    let mut asked = Vec::new();
    let mut prompt = |what: &str| {
        asked.push(what.to_owned());
        Ok("admin".to_owned())
    };
    let env = |name: &str| (name == "KC_CLI_NOTHING").then(String::new);
    let mut err = Vec::new();
    let mut options = AuthOptions { server: Some(replay.url.clone()), user: Some("admin".into()), ..opts("master") };
    options.login(&mut handler, "kcadm.sh", &mut Io { prompt: &mut prompt, env: &env, err: &mut err }).unwrap();
    assert_eq!(asked, ["password"]);

    let replay = replay::serve(vec!["token-password"]);
    let mut prompt = |what: &str| panic!("prompted for {what}");
    let env = |name: &str| (name == "KC_CLI_PASSWORD").then(|| "admin".to_owned());
    let mut options = AuthOptions { server: Some(replay.url.clone()), user: Some("admin".into()), ..opts("master") };
    options.login(&mut handler, "kcadm.sh", &mut Io { prompt: &mut prompt, env: &env, err: &mut err }).unwrap();
    assert!(replay.requests.lock().unwrap()[0].body.contains("&password=admin&"));
}

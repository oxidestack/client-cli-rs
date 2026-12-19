//! The port's logins against a running oracle, compared with the oracle kcadm's files in
//! `tests/fixtures/kcadm/record.out`. Runs only when `CLIENT_CLI_ORACLE_URL` names an oracle prepared by
//! `tests/fixtures/kcadm/record.sh` (clients `svc1121`, `jwt1121` with the fixture keystore's certificate, user
//! `limited1121`); CI starts no container, so there it passes without doing anything.
//!
//! ```text
//! docker run -d --name keycloak-rs-oracle-1121 -p 28121:8080 -e KC_BOOTSTRAP_ADMIN_USERNAME=admin \
//!   -e KC_BOOTSTRAP_ADMIN_PASSWORD=admin quay.io/keycloak/keycloak:26.5.3 start-dev
//! (prepare it with record.sh, then)
//! CLIENT_CLI_ORACLE_URL=http://localhost:28121 cargo test --test login_live -- --nocapture
//! ```

mod common;

use client_cli::auth::ensure_token;
use client_cli::config::{ConfigHandler, FileConfigHandler};
use client_cli::http::{self, Headers, HeadersBody};
use client_cli::login::{AuthOptions, Io};
use common::{kcadm_section, normalize_config};

const KEYSTORE_P12: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/keystore/jwt1121.p12");
const KEYSTORE_JKS: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/keystore/jwt1121.jks");

fn oracle() -> Option<String> {
    let url = std::env::var("CLIENT_CLI_ORACLE_URL").ok();
    if url.is_none() {
        eprintln!("CLIENT_CLI_ORACLE_URL not set: live oracle checks skipped");
    }
    url
}

fn login(server: &str, mut options: AuthOptions, path: &std::path::Path) -> (client_cli::error::Result<()>, String) {
    options.server = Some(server.to_owned());
    options.realm.get_or_insert_with(|| "master".into());
    let mut handler = FileConfigHandler::new(path);
    let mut err = Vec::new();
    let mut prompt = |what: &str| panic!("prompted for {what}");
    let env = |_: &str| None;
    let result = options.login(&mut handler, "kcadm.sh", &mut Io { prompt: &mut prompt, env: &env, err: &mut err });
    (result, String::from_utf8(err).unwrap())
}

#[test]
fn live_logins_refresh_and_errors() {
    let Some(server) = oracle() else { return };
    let dir = tempfile::tempdir().unwrap();
    let logins: [(&str, AuthOptions); 4] = [
        (
            "login-password",
            AuthOptions { user: Some("admin".into()), password: Some("admin".into()), ..Default::default() },
        ),
        (
            "login-secret",
            AuthOptions {
                client_id: Some("svc1121".into()),
                secret: Some("svcsecret1121".into()),
                ..Default::default()
            },
        ),
        (
            "login-jwt",
            AuthOptions {
                client_id: Some("jwt1121".into()),
                keystore: Some(KEYSTORE_P12.into()),
                store_pass: Some("storepass1121".into()),
                ..Default::default()
            },
        ),
        (
            "login-jwt-jks",
            AuthOptions {
                client_id: Some("jwt1121".into()),
                keystore: Some(KEYSTORE_JKS.into()),
                store_pass: Some("storepass1121".into()),
                key_pass: Some("keypass1121".into()),
                alias: Some("jwt1121".into()),
                ..Default::default()
            },
        ),
    ];
    for (name, options) in logins {
        let path = dir.path().join(format!("{name}.config"));
        let (result, err) = login(&server, options, &path);
        result.unwrap_or_else(|e| panic!("{name}: {e}"));
        let file = std::fs::read_to_string(&path).unwrap();
        assert_eq!(
            normalize_config(&file, &server),
            normalize_config(&kcadm_section(&format!("{name}.file")), "http://localhost:8080"),
            "{name}"
        );
        assert_eq!(err.trim_end(), kcadm_section(&format!("{name}.stderr")).replace("http://localhost:8080", &server));
        eprintln!("{name}: config file equal to the oracle kcadm's");
    }

    // Refresh: the password session with its access token expired.
    let path = dir.path().join("login-password.config");
    let text = std::fs::read_to_string(&path).unwrap();
    let start = text.find("\"expiresAt\" : ").unwrap() + 14;
    let end = start + text[start..].find(|c: char| !c.is_ascii_digit()).unwrap();
    std::fs::write(&path, format!("{}0{}", &text[..start], &text[end..])).unwrap();
    let mut handler = FileConfigHandler::new(&path);
    let mut config = handler.load_config().unwrap();
    let token = ensure_token(&mut config, "kcadm.sh", &mut handler).unwrap();
    let after = std::fs::read_to_string(&path).unwrap();
    assert_ne!(after, text);
    assert!(after.contains(&token));
    assert_eq!(
        normalize_config(&after, &server),
        normalize_config(&kcadm_section("refresh-p-after.file"), "http://localhost:8080")
    );
    let realm = http::do_get_json(&format!("{server}/admin/realms/master"), Some(&format!("Bearer {token}"))).unwrap();
    assert_eq!(realm["realm"], "master");
    eprintln!("refresh: file updated as the oracle kcadm's, new token accepted");

    // Error texts.
    for (name, options) in [
        (
            "login-bad-password",
            AuthOptions { user: Some("admin".into()), password: Some("wrong".into()), ..Default::default() },
        ),
        (
            "login-bad-secret",
            AuthOptions { client_id: Some("svc1121".into()), secret: Some("wrong".into()), ..Default::default() },
        ),
        (
            "login-bad-realm",
            AuthOptions {
                realm: Some("nosuch1121".into()),
                user: Some("admin".into()),
                password: Some("admin".into()),
                ..Default::default()
            },
        ),
    ] {
        let (result, err) = login(&server, options, &dir.path().join("bad.config"));
        let expected = kcadm_section(&format!("{name}.stderr")).replace("http://localhost:8080", &server);
        assert_eq!(format!("{err}{}", result.unwrap_err().message()), expected.trim_end(), "{name}");
    }
    let limited = dir.path().join("limited.config");
    login(
        &server,
        AuthOptions { user: Some("limited1121".into()), password: Some("limited1121".into()), ..Default::default() },
        &limited,
    )
    .0
    .unwrap();
    let mut handler = FileConfigHandler::new(&limited);
    let limited_token = ensure_token(&mut handler.load_config().unwrap(), "kcadm.sh", &mut handler).unwrap();
    for (name, path, auth) in [
        ("get-401", "/admin/realms".to_owned(), "Bearer bogus".to_owned()),
        ("get-403", "/admin/realms/master/users".to_owned(), format!("Bearer {limited_token}")),
        ("get-404", "/admin/realms/nosuch1121".to_owned(), format!("Bearer {token}")),
        ("get-404-sub", "/admin/realms/master/clients/nosuch1121".to_owned(), format!("Bearer {token}")),
    ] {
        let url = format!("{server}{path}");
        let mut headers = Headers::new();
        headers.add("Authorization", &auth);
        headers.add("Accept", "application/json");
        let response = http::do_request("get", &url, &HeadersBody::new(headers)).unwrap();
        let error = http::check_success(&url, &response).unwrap_err();
        let expected = kcadm_section(&format!("{name}.stderr")).replace("http://localhost:8080", &server);
        assert_eq!(error.message(), expected.trim_end(), "{name}");
        eprintln!("{name}: {}", error.message());
    }
}

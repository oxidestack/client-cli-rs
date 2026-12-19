//! The error texts of admin API requests: `HttpUtil.checkSuccess` on the oracle's 401, 403
//! and 404 answers gives what the oracle's `kcadm.sh get` printed (`tests/fixtures/kcadm/record.out`).

mod common;

use client_cli::http::{self, Headers, HeadersBody, HeadersBodyStatus};
use common::{kcadm_section, replay};

fn get(path: &str, answer: &'static str) -> (client_cli::error::CliError, String) {
    let replay = replay::serve(vec![answer]);
    let url = format!("{}{path}", replay.url);
    let mut headers = Headers::new();
    headers.add("Authorization", "Bearer x");
    headers.add("Accept", "application/json");
    let response = http::do_request("get", &url, &HeadersBody::new(headers)).unwrap();
    let error = http::check_success(&url, &response).unwrap_err();
    (error, replay.url)
}

#[test]
fn unauthorized() {
    let (error, _) = get("/admin/realms", "admin-401");
    assert_eq!(error.message(), kcadm_section("get-401.stderr").trim_end());
    assert_eq!(error.status_code(), Some(401));
    assert_eq!(kcadm_section("get-401.exit"), "1");
}

#[test]
fn forbidden() {
    let (error, _) = get("/admin/realms/master/users", "admin-403");
    assert_eq!(error.message(), kcadm_section("get-403.stderr").trim_end());
    assert_eq!(error.status_code(), Some(403));
}

#[test]
fn not_found_names_the_url() {
    let (error, server) = get("/admin/realms/nosuch1121", "admin-404");
    let expected = kcadm_section("get-404.stderr").replace("http://localhost:8080", &server);
    assert_eq!(error.message(), expected.trim_end());
    // The HttpResponseException stays the cause.
    let cause = std::error::Error::source(&error).unwrap();
    assert_eq!(cause.to_string(), "null [Realm not found.]");
}

fn status(code: &str, content_type: Option<&str>, body: &str) -> HeadersBodyStatus {
    let mut headers = Headers::new();
    if let Some(ct) = content_type {
        headers.add("Content-Type", ct);
    }
    HeadersBodyStatus { status: format!("HTTP/1.1 {code}"), headers, body: body.as_bytes().to_vec() }
}

/// `HeadersBodyStatus.checkSuccess`: `errorMessage` first, then `error_description [error]`, then the status.
#[test]
fn check_success_message_precedence() {
    let message = |s: HeadersBodyStatus| s.check_success().unwrap_err().message().to_owned();
    assert_eq!(message(status("400 Bad Request", None, r#"{"errorMessage":"m","error":"e"}"#)), "m");
    assert_eq!(message(status("400 Bad Request", None, r#"{"error":"e","error_description":"d"}"#)), "d [e]");
    assert_eq!(message(status("400 Bad Request", None, r#"{"error":"e"}"#)), "null [e]");
    assert_eq!(message(status("409 Conflict", None, r#"{"other":"x"}"#)), "HTTP error - 409 Conflict");
    assert_eq!(
        message(status("500 Internal Server Error", None, "not json")),
        "HTTP error - 500 Internal Server Error"
    );
    assert!(status("204 No Content", None, "").check_success().is_ok());
}

#[test]
fn body_charset() {
    let latin1 = HeadersBodyStatus { status: "HTTP/1.1 200 OK".into(), headers: Headers::new(), body: vec![0xe9] };
    assert_eq!(latin1.read_body_string(), "\u{e9}");
    let mut headers = Headers::new();
    headers.add("Content-Type", "application/json; charset=UTF-8");
    let utf8 = HeadersBodyStatus { status: "HTTP/1.1 200 OK".into(), headers, body: "\u{e9}".as_bytes().to_vec() };
    assert_eq!(utf8.read_body_string(), "\u{e9}");
}

#[test]
fn url_helpers() {
    assert_eq!(http::urlencode("a b+c/é*~.-_"), "a+b%2Bc%2F%C3%A9*%7E.-_");
    assert_eq!(http::compose_resource_url("http://h/admin", "r", "users"), "http://h/admin/realms/r/users");
    assert_eq!(http::compose_resource_url("http://h/admin/", "r", "realms/x"), "http://h/admin/realms/x");
    assert_eq!(http::compose_resource_url("http://h/admin", "r", "serverinfo"), "http://h/admin/serverinfo");
    assert_eq!(http::compose_resource_url("http://h/admin", "r", "https://o/x"), "https://o/x");
    assert_eq!(http::add_query_params_to_uri_pairs("u", &["a", "1 2", "b", "&"]).unwrap(), "u?a=1+2&b=%26");
    assert_eq!(http::add_query_params_to_uri_pairs("u?x=1", &["a", "b"]).unwrap(), "u?x=1&a=b");
    assert_eq!(
        http::add_query_params_to_uri_pairs("u", &["a"]).unwrap_err().message(),
        "Value missing for query parameter: a"
    );
    assert_eq!(http::extract_id_from_location("http://h/users/abc").as_deref(), Some("abc"));
    assert_eq!(http::singularize("users"), "user");
}

#[test]
fn missing_truststore_file() {
    let error = http::set_truststore(std::path::Path::new("/nonexistent/ts.jks"), Some("x")).unwrap_err();
    assert_eq!(error.message(), "Truststore file not found: /nonexistent/ts.jks");
}

#[test]
fn a_keystore_serves_as_truststore() {
    // The key entry's certificate is trusted, as JSSE's trust manager takes it from a key store.
    let p12 = std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/keystore/jwt1121.p12")).unwrap();
    let jks = std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/keystore/jwt1121.jks")).unwrap();
    let from_p12 = client_cli::keystore::KeyStore::load(&p12, "storepass1121").unwrap().trusted_certificates();
    let from_jks = client_cli::keystore::KeyStore::load(&jks, "storepass1121").unwrap().trusted_certificates();
    assert_eq!(from_p12.len(), 1);
    assert_eq!(from_p12, from_jks);
}

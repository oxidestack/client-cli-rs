//! Process scenarios of kcreg's operations (`create`, `get`, `update`, `delete`, `update-token`): the steps of
//! `tests/fixtures/kcreg-ops/steps.tsv` run by the shared runner of `tests/common/ops.rs` (modes: replay by default;
//! `KCREG_OPS_RECORD=<oracle url>` with `KCREG_OPS_SCRIPT=<oracle kcreg.sh>`; `KCREG_OPS_LIVE=<oracle url>`).
//!
//! Most steps register clients in master with the admin's token (authenticated registration); the `reg1145` realm,
//! made fresh by the preparation, takes registrations with an initial access token (`${IAT}`, kept in `vars.json`).

mod common;

use std::collections::BTreeMap;

use client_cli::http;
use common::ops::{Suite, admin_auth, long_master_tokens};

/// The realm the preparation creates for initial-access-token registrations.
const REALM: &str = "reg1145";

/// Removes what a failed run left (the realm, master clients named `reg1145-…`), creates the realm, lets
/// anonymous registrations in from any host, and issues an initial access token.
fn prepare(url: &str) -> BTreeMap<String, String> {
    let auth = admin_auth(url);
    long_master_tokens(url, &auth);
    let _ = http::do_delete(&format!("{url}/admin/realms/{REALM}"), Some(&auth));
    let clients = http::do_get(&format!("{url}/admin/realms/master/clients"), http::APPLICATION_JSON, Some(&auth))
        .expect("master clients");
    let clients: serde_json::Value = serde_json::from_slice(&clients).unwrap();
    for client in clients.as_array().unwrap() {
        let client_id = client["clientId"].as_str().unwrap_or_default();
        let name = client["name"].as_str().unwrap_or_default();
        if client_id.starts_with("reg1145-") || name.starts_with("reg1145-") || client_id == "reg1145-saml" {
            let id = client["id"].as_str().unwrap();
            http::do_delete(&format!("{url}/admin/realms/master/clients/{id}"), Some(&auth)).expect("delete client");
        }
    }
    http::do_post(
        &format!("{url}/admin/realms"),
        http::APPLICATION_JSON,
        http::APPLICATION_JSON,
        Some(&format!(r#"{{"realm":"{REALM}","enabled":true}}"#)),
        Some(&auth),
    )
    .expect("realm");
    // The default "Trusted Hosts" policy refuses anonymous registrations from hosts it does not know.
    let components = http::do_get(
        &format!("{url}/admin/realms/{REALM}/components?type=org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy"),
        http::APPLICATION_JSON,
        Some(&auth),
    )
    .expect("policies");
    let components: serde_json::Value = serde_json::from_slice(&components).unwrap();
    for c in components.as_array().unwrap() {
        if c["providerId"] == "trusted-hosts" {
            let id = c["id"].as_str().unwrap();
            http::do_delete(&format!("{url}/admin/realms/{REALM}/components/{id}"), Some(&auth)).expect("policy");
        }
    }
    let iat = http::do_post(
        &format!("{url}/admin/realms/{REALM}/clients-initial-access"),
        http::APPLICATION_JSON,
        http::APPLICATION_JSON,
        Some(r#"{"count":10,"expiration":0}"#),
        Some(&auth),
    )
    .expect("initial access token");
    let iat: serde_json::Value = serde_json::from_slice(&iat).unwrap();
    BTreeMap::from([("IAT".to_owned(), iat["token"].as_str().unwrap().to_owned())])
}

#[test]
fn kcreg_operations_match_the_oracle() {
    Suite {
        dir: concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/kcreg-ops"),
        binary: env!("CARGO_BIN_EXE_kcreg"),
        prefix: "KCREG_OPS",
        prepare,
    }
    .run();
}

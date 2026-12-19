//! The configuration file against files the oracle's tools wrote: the port reads each one
//! and writes it back byte for byte, and builds the same file from the same updates.
//!
//! Fixtures under `tests/fixtures/config/` were written by `quay.io/keycloak/keycloak:26.5.3`'s
//! `/opt/keycloak/bin/kcadm.sh` and `kcreg.sh` against a 26.5.3 server on 2026-11-14:
//!
//! - `kcadm-password.config`: `config credentials --server http://localhost:8080 --realm master --user admin
//!   --password admin` on a fresh file.
//! - `kcadm-clientcreds.config`: `config credentials … --client svc0578 --secret svcsecret0578` on a fresh file.
//! - `kcadm-multi.config`: the password file, then client credentials on master, a password login to realm
//!   `other0578` at `http://127.0.0.1:8080`, a password login to master again, and `config truststore --trustpass
//!   changeit /tmp/ts.p12`.
//! - `kcadm-truststore.config`: `config truststore --trustpass changeit /tmp/ts.p12` on a fresh file.
//! - `kcreg-initial-token.config`: kcreg `config initial-token --server http://localhost:8080 --realm master <token>`.
//! - `kcreg-registration-tokens.config`: kcreg `config registration-token --server http://localhost:8080 --realm
//!   master --client someclient regtoken0578`, then `--client another regtoken0578b`.

use std::fs;
use std::path::{Path, PathBuf};

use client_cli::config::{ConfigData, ConfigHandler, FileConfigHandler, InMemoryConfigHandler};

const FIXTURES: &[&str] = &[
    "kcadm-password.config",
    "kcadm-clientcreds.config",
    "kcadm-multi.config",
    "kcadm-truststore.config",
    "kcreg-initial-token.config",
    "kcreg-registration-tokens.config",
];

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/config").join(name)
}

#[test]
fn oracle_files_round_trip_byte_identically() {
    for name in FIXTURES {
        let original = fs::read(fixture(name)).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(name);
        fs::write(&path, &original).unwrap();

        let mut handler = FileConfigHandler::new(&path);
        let loaded = handler.load_config().unwrap();
        assert_eq!(loaded.to_pretty_json().as_bytes(), &original[..], "{name}: load + serialize");

        handler.save_merge_config(&mut |_| {}).unwrap();
        assert_eq!(fs::read(&path).unwrap(), original, "{name}: saveMergeConfig without changes");
    }
}

#[test]
fn oracle_file_contents_are_read() {
    let data = FileConfigHandler::new(fixture("kcadm-multi.config")).load_config().unwrap();
    assert_eq!(data.server_url.as_deref(), Some("http://localhost:8080"));
    assert_eq!(data.realm.as_deref(), Some("master"));
    assert_eq!(data.truststore.as_deref(), Some("/tmp/ts.p12"));
    assert_eq!(data.trustpass.as_deref(), Some("changeit"));
    let other = data.realm_config_data("http://127.0.0.1:8080", "other0578").unwrap();
    assert_eq!(other.server_url(), Some("http://127.0.0.1:8080"));
    assert_eq!(other.realm(), Some("other0578"));
    assert_eq!(other.client_id.as_deref(), Some("admin-cli"));
    assert_eq!(other.grant_type_for_authentication.as_deref(), Some("password"));
    assert_eq!(other.expires_at, Some(1794618461476));
    assert_eq!(other.refresh_expires_at, Some(1794619961476));

    let cc = FileConfigHandler::new(fixture("kcadm-clientcreds.config")).load_config().unwrap();
    let master = cc.realm_config_data("http://localhost:8080", "master").unwrap();
    assert_eq!(master.secret.as_deref(), Some("svcsecret0578"));
    assert_eq!(master.grant_type_for_authentication.as_deref(), Some("client_credentials"));
    assert_eq!(master.refresh_token, None);
}

// `config truststore` on a missing file: ConfigTruststoreCmd's update sets truststore and trustpass.
#[test]
fn truststore_on_a_new_file_writes_what_the_oracle_wrote() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("sub/kcadm.config");
    let mut handler = FileConfigHandler::new(&path);
    handler
        .save_merge_config(&mut |config| {
            config.truststore = Some("/tmp/ts.p12".into());
            config.trustpass = Some("changeit".into());
        })
        .unwrap();
    assert_eq!(fs::read(&path).unwrap(), fs::read(fixture("kcadm-truststore.config")).unwrap());

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        assert_eq!(fs::metadata(path.parent().unwrap()).unwrap().permissions().mode() & 0o777, 0o700);
    }
}

// kcreg `config registration-token` twice on a missing file: each stores one client's token in the realm's
// `clients`, in the order given.
#[test]
fn registration_tokens_on_a_new_file_write_what_the_oracle_wrote() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("kcreg.config");
    let mut handler = FileConfigHandler::new(&path);
    for (client, token) in [("someclient", "regtoken0578"), ("another", "regtoken0578b")] {
        handler
            .save_merge_config(&mut |config| {
                let realm = config.ensure_realm_config_data("http://localhost:8080", "master");
                realm.clients.insert(client.into(), token.into());
            })
            .unwrap();
    }
    assert_eq!(fs::read(&path).unwrap(), fs::read(fixture("kcreg-registration-tokens.config")).unwrap());
}

// ConfigData.merge replaces the session for the source's current server and realm; RealmConfigData.merge removes a
// client whose token is "".
#[test]
fn merge_takes_the_source_session_and_drops_emptied_clients() {
    let mut target =
        ConfigData::from_json(&fs::read_to_string(fixture("kcreg-registration-tokens.config")).unwrap()).unwrap();
    let mut source = target.deepcopy();
    source.server_url = Some("http://localhost:8080".into());
    source.realm = Some("master".into());
    {
        let realm = source.session_realm_config_data().unwrap();
        realm.token = Some("t".into());
        realm.clients.clear();
        realm.clients.insert("someclient".into(), String::new());
    }
    target.merge(&source);
    let master = target.realm_config_data("http://localhost:8080", "master").unwrap();
    assert_eq!(master.token.as_deref(), Some("t"));
    assert_eq!(master.clients.keys().collect::<Vec<_>>(), ["another"]);
}

#[test]
fn missing_or_empty_file_is_an_empty_config() {
    let dir = tempfile::tempdir().unwrap();
    let missing = FileConfigHandler::new(dir.path().join("none")).load_config().unwrap();
    assert_eq!(missing, ConfigData::default());
    let empty = dir.path().join("empty");
    fs::write(&empty, "").unwrap();
    assert_eq!(FileConfigHandler::new(&empty).load_config().unwrap(), ConfigData::default());
    assert_eq!(ConfigData::default().to_pretty_json(), "{\n  \"endpoints\" : { }\n}");
}

#[test]
fn a_broken_file_fails_to_load_with_upstreams_message() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("kcadm.config");
    fs::write(&path, "{ nope").unwrap();
    let err = FileConfigHandler::new(&path).load_config().unwrap_err();
    assert_eq!(err.message(), format!("Failed to load {}", path.display()));
}

#[test]
fn in_memory_handler_keeps_updates() {
    let mut handler = InMemoryConfigHandler::new(ConfigData::default());
    handler.save_merge_config(&mut |c| c.realm = Some("r".into())).unwrap();
    assert_eq!(handler.load_config().unwrap().realm.as_deref(), Some("r"));
}

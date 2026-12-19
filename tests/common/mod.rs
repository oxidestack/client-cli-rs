//! Shared by the test targets: the sections of `tests/fixtures/jackson/probe.out`, what upstream's classes printed
//! for `tests/fixtures/jackson/Probe.java` in the oracle image (`@@ <name>` starts a section).

#![allow(dead_code)]

pub fn probe_section(name: &str) -> String {
    let text = include_str!("../fixtures/jackson/probe.out");
    let start = text.find(&format!("@@ {name}\n")).unwrap_or_else(|| panic!("no section {name}")) + name.len() + 4;
    let end = text[start..].find("\n@@ ").map(|e| start + e).unwrap();
    text[start..end].to_string()
}

pub mod exchange;
pub mod ops;
pub mod replay;

/// A section of `tests/fixtures/kcadm/record.out`, what the oracle's `kcadm.sh` printed and wrote for
/// `tests/fixtures/kcadm/record.sh` (`@@ <name>` starts a section; the trailing newline the script adds is dropped).
pub fn kcadm_section(name: &str) -> String {
    let text = include_str!("../fixtures/kcadm/record.out");
    let start = text.find(&format!("@@ {name}\n")).unwrap_or_else(|| panic!("no section {name}")) + name.len() + 4;
    let end = text[start..].find("\n@@ ").map(|e| start + e).unwrap();
    text[start..end].to_string()
}

/// A config file with what differs between two logins blanked: token values, expiry times, and the server URL
/// (the oracle's kcadm ran at `http://localhost:8080`).
pub fn normalize_config(text: &str, server: &str) -> String {
    let mut value: serde_json::Value = serde_json::from_str(text).expect("config file is JSON");
    fn walk(value: &mut serde_json::Value) {
        if let serde_json::Value::Object(map) = value {
            for (key, v) in map.iter_mut() {
                match key.as_str() {
                    "token" | "refreshToken" | "signingToken" => *v = "<token>".into(),
                    "expiresAt" | "refreshExpiresAt" | "sigExpiresAt" => *v = 0.into(),
                    _ => walk(v),
                }
            }
        }
    }
    walk(&mut value);
    serde_json::to_string_pretty(&value).unwrap().replace(server, "http://localhost:8080")
}

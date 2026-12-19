//! `config credentials` logins through the port's `kcadm` binary against recorded oracle answers
//! (`tests/fixtures/http/*.http`), compared with what the oracle's `kcadm.sh` printed against a live oracle
//! (`tests/fixtures/kcadm-cli/live.out`, from `live.sh`; the server URL there is `http://localhost:8080`).

mod common;

use std::process::{Command, Stdio};

/// The `exit=…` / `out: …` / `err: …` block number `n` (0-based) of `live.out`.
fn live(n: usize) -> String {
    let text = include_str!("fixtures/kcadm-cli/live.out");
    let starts: Vec<usize> = text.match_indices("exit=").map(|(i, _)| i).collect();
    let end = starts.get(n + 1).copied().unwrap_or(text.len());
    text[starts[n]..end].to_owned()
}

/// Runs kcadm in `dir` and formats the result as `live.sh` does.
fn kcadm(dir: &std::path::Path, args: &[&str], env: &[(&str, &str)]) -> String {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_kcadm"));
    cmd.args(args).current_dir(dir).env_clear().stdin(Stdio::null());
    for (k, v) in env {
        cmd.env(k, v);
    }
    let o = cmd.output().unwrap();
    let trim = |b: &[u8]| String::from_utf8_lossy(b).trim_end_matches('\n').to_owned();
    format!("exit={}\nout: {}\nerr: {}\n", o.status.code().unwrap(), trim(&o.stdout), trim(&o.stderr))
}

#[test]
fn password_login_then_status() {
    let dir = tempfile::tempdir().unwrap();
    let replay = common::replay::serve(vec!["token-password"]);
    let login = kcadm(
        dir.path(),
        &[
            "config",
            "credentials",
            "--server",
            &replay.url,
            "--realm",
            "master",
            "--user",
            "admin",
            "--password",
            "admin",
            "--config",
            "c.config",
        ],
        &[],
    );
    assert_eq!(login.replace(&replay.url, "http://localhost:8080"), live(0));
    // The recorded token answer says expires_in 60 (the oracle printed 59s); the seconds left depend on timing.
    let status = kcadm(dir.path(), &["config", "credentials", "--status", "--config", "c.config"], &[]);
    assert_eq!(seconds(&status.replace(&replay.url, "http://localhost:8080")), seconds(&live(1)));
    // Access token expired: not logged in.
    let config = std::fs::read_to_string(dir.path().join("c.config")).unwrap();
    let expired = regex_lite_expires(&config);
    std::fs::write(dir.path().join("f.config"), expired).unwrap();
    let status = kcadm(dir.path(), &["config", "credentials", "--status", "--config", "f.config"], &[]);
    assert_eq!(status, live(6));
}

#[test]
fn password_from_env() {
    let dir = tempfile::tempdir().unwrap();
    let replay = common::replay::serve(vec!["token-password"]);
    let login = kcadm(
        dir.path(),
        &[
            "config",
            "credentials",
            "--server",
            &replay.url,
            "--realm",
            "master",
            "--user",
            "admin",
            "--config",
            "e.config",
        ],
        &[("KC_CLI_PASSWORD", "admin")],
    );
    assert_eq!(login.replace(&replay.url, "http://localhost:8080"), live(4));
    let requests = replay.requests.lock().unwrap();
    assert!(requests[0].body.contains("password=admin"), "{}", requests[0].body);
}

#[test]
fn failed_logins() {
    for (answer, realm, block) in [("token-bad-password", "master", 2), ("token-bad-realm", "nosuch", 3)] {
        let dir = tempfile::tempdir().unwrap();
        let replay = common::replay::serve(vec![answer]);
        let password = if realm == "master" { "wrong" } else { "admin" };
        let login = kcadm(
            dir.path(),
            &[
                "config",
                "credentials",
                "--server",
                &replay.url,
                "--realm",
                realm,
                "--user",
                "admin",
                "--password",
                password,
                "--config",
                "d.config",
            ],
            &[],
        );
        assert_eq!(login.replace(&replay.url, "http://localhost:8080"), live(block), "{answer}");
    }
}

/// `timeToExpiry: <n>s` with the number blanked, after checking it is within the token's 60 seconds.
fn seconds(status: &str) -> String {
    let (head, tail) = status.split_once("timeToExpiry: ").expect("logged in");
    let (n, rest) = tail.split_once('s').unwrap();
    let n: i64 = n.parse().unwrap();
    assert!((50..=60).contains(&n), "{status}");
    format!("{head}timeToExpiry: <n>s{rest}")
}

/// `sed 's/"expiresAt" : [0-9]*/"expiresAt" : 0/'`.
fn regex_lite_expires(config: &str) -> String {
    let key = "\"expiresAt\" : ";
    let mut out = String::new();
    let mut rest = config;
    while let Some(i) = rest.find(key) {
        out.push_str(&rest[..i + key.len()]);
        out.push('0');
        rest = rest[i + key.len()..].trim_start_matches(|c: char| c.is_ascii_digit());
    }
    out.push_str(rest);
    out
}

//! Process scenarios: every case of `tests/fixtures/kcreg-cli/cases.tsv` run against the port's `kcreg` binary and
//! compared with what the oracle's `kcreg.sh` did (`record.out`, recorded by `record.sh`): exit code, stdout and
//! stderr byte for byte, and the config file the case left. The oracle's `user.home` (`/opt/keycloak`) in help texts
//! becomes the port's.

use std::collections::HashMap;
use std::process::{Command, Stdio};

use base64::Engine;
use base64::engine::general_purpose::STANDARD;

/// Cases the port does not run, with the reason.
const SKIPPED: &[(&str, &str)] = &[];

/// Cases whose stderr is a JVM artefact, with what the port prints instead. `-x`: upstream adds the Java stack trace
/// after the message, the port the cause chain (none here). An attribute path through a `String`: upstream's
/// reflection trips over the JDK's module encapsulation (`Unable to make field private final byte[]
/// java.lang.String.value accessible`), the port reports the attribute as missing; the exit code is the same.
const STDERR_DIVERGES: &[(&str, &str)] = &[
    (
        "attrs-x",
        "Endpoint not supported: foo\nTry 'kcreg.sh attrs --help' for more information on the available options.\n",
    ),
    ("attrs-nested-list", "No such attribute: redirectUris.foo\n"),
];

/// Upstream lists attributes in its field `HashMap`'s order, the port in declaration order (collection order is not
/// contract): an `attrs` listing is compared line for line after its first line, as a sorted set.
fn listing(case: &str, text: &str) -> String {
    if !case.starts_with("attrs") {
        return text.to_owned();
    }
    let mut lines: Vec<&str> = text.split_inclusive('\n').collect();
    if lines.len() > 1 {
        lines[1..].sort_unstable();
    }
    lines.concat()
}

fn sections() -> HashMap<String, String> {
    let text = include_str!("fixtures/kcreg-cli/record.out");
    let mut map = HashMap::new();
    let mut current: Option<(String, Vec<&str>)> = None;
    for line in text.split('\n') {
        if let Some(name) = line.strip_prefix("@@ ") {
            if let Some((n, lines)) = current.take() {
                map.insert(n, lines.join("\n"));
            }
            current = Some((name.to_owned(), Vec::new()));
        } else if let Some((_, lines)) = current.as_mut() {
            lines.push(line);
        }
    }
    map
}

fn decode(s: Option<&String>) -> Vec<u8> {
    s.map(|s| STANDARD.decode(s.trim()).expect("base64")).unwrap_or_default()
}

struct Case {
    name: String,
    env: Vec<(String, String)>,
    pre: Vec<String>,
    args: Vec<String>,
}

fn cases() -> Vec<Case> {
    include_str!("fixtures/kcreg-cli/cases.tsv")
        .lines()
        .filter(|l| !l.is_empty())
        .map(|line| {
            let mut fields = line.split('\t');
            let name = fields.next().unwrap().to_owned();
            let (mut env, mut pre, mut args) = (Vec::new(), Vec::new(), Vec::new());
            for f in fields {
                if args.is_empty()
                    && let Some(kv) = f.strip_prefix("env:")
                {
                    let (k, v) = kv.split_once('=').unwrap();
                    env.push((k.to_owned(), v.to_owned()));
                } else if args.is_empty()
                    && let Some(p) = f.strip_prefix("pre:")
                {
                    pre.push(p.to_owned());
                } else {
                    args.push(f.to_owned());
                }
            }
            Case { name, env, pre, args }
        })
        .collect()
}

fn run(case: &Case, dir: &std::path::Path) -> std::process::Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_kcreg"));
    cmd.args(&case.args).current_dir(dir).env_clear().stdin(Stdio::null());
    if let Ok(path) = std::env::var("PATH") {
        cmd.env("PATH", path);
    }
    for (k, v) in &case.env {
        cmd.env(k, v);
    }
    cmd.output().expect("kcreg runs")
}

#[test]
fn kcreg_cases_match_the_oracle() {
    let sections = sections();
    let oracle_home = sections["meta.user-home"].trim().to_owned();
    let home = client_cli::console::user_home(&|n| std::env::var(n).ok());
    let all = cases();
    let mut failures = Vec::new();
    let mut ran = 0;
    for case in &all {
        if SKIPPED.iter().any(|(n, _)| *n == case.name) {
            continue;
        }
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("ts.jks"), "not a keystore\n").unwrap();
        for p in &case.pre {
            let pre = all.iter().find(|c| &c.name == p).expect("pre case");
            run(pre, dir.path());
        }
        let output = run(case, dir.path());
        ran += 1;
        let fix = |b: Vec<u8>| String::from_utf8(b).unwrap().replace(&oracle_home, &home);
        let expected_exit: i32 = sections[&format!("{}.exit", case.name)].trim().parse().unwrap();
        let expected_out = fix(decode(sections.get(&format!("{}.stdout", case.name))));
        let expected_err = match STDERR_DIVERGES.iter().find(|(n, _)| *n == case.name) {
            Some((_, port)) => (*port).to_owned(),
            None => fix(decode(sections.get(&format!("{}.stderr", case.name)))),
        };
        let actual_out = String::from_utf8_lossy(&output.stdout).into_owned();
        let actual_err = String::from_utf8_lossy(&output.stderr).into_owned();
        let mut problems = Vec::new();
        if output.status.code() != Some(expected_exit) {
            problems.push(format!("exit {:?}, oracle {expected_exit}", output.status.code()));
        }
        if listing(&case.name, &actual_out) != listing(&case.name, &expected_out) {
            problems.push(format!("stdout {actual_out:?}\n   oracle {expected_out:?}"));
        }
        if actual_err != expected_err {
            problems.push(format!("stderr {actual_err:?}\n   oracle {expected_err:?}"));
        }
        let expected_config = sections.get(&format!("{}.config", case.name)).map(|s| decode(Some(s)));
        let actual_config = std::fs::read(dir.path().join("c.config")).ok();
        if actual_config != expected_config {
            problems.push(format!(
                "c.config {:?}\n   oracle {:?}",
                actual_config.map(|b| String::from_utf8_lossy(&b).into_owned()),
                expected_config.map(|b| String::from_utf8_lossy(&b).into_owned())
            ));
        }
        if !problems.is_empty() {
            failures.push(format!("{} ({}):\n  {}", case.name, case.args.join(" "), problems.join("\n  ")));
        }
    }
    assert!(ran > 130, "only {ran} cases ran");
    assert!(failures.is_empty(), "{} of {ran} cases differ from the oracle:\n{}", failures.len(), failures.join("\n"));
}

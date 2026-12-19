//! Process scenarios of a tool's resource commands against one server, shared by `tests/kcadm_ops.rs` and
//! `tests/kcreg_ops.rs`: the steps of `<fixtures>/steps.tsv` run in order in one working directory and are compared
//! with what the oracle's own script did (`<fixtures>/record.json`): exit code, stdout and stderr byte for byte, the
//! config files left behind (token expiry times blanked), and every HTTP request sent (method, path, the headers the
//! tool sets, body): the same requests mean the same effect on the server.
//!
//! Three modes:
//! - default (CI): the port's binary against a replay of the oracle's answers;
//! - `<PREFIX>_RECORD=<oracle url>` with `<PREFIX>_SCRIPT=<oracle kcadm.sh / kcreg.sh>` (and `JAVA_HOME`): runs the
//!   oracle's script through a recording proxy in front of a live oracle and rewrites `record.json` (and
//!   `vars.json`, the values the suite's preparation of the server produced);
//! - `<PREFIX>_LIVE=<oracle url>`: the port's binary through the proxy against the live oracle, compared with
//!   `record.json` with generated ids, timestamps and tokens blanked.
//!
//! A step line is tab-separated: the name, then `stdin:<file>` / `env:K=V` / `capture:<VAR>` tokens, then the
//! arguments, where `{{server}}` is the server's URL and `${VAR}` what a `capture:` step printed or the preparation
//! produced. The files of `<fixtures>/files/` are in the working directory.

use std::collections::BTreeMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use super::exchange::{Exchange, SERVER, Server};
use serde::{Deserialize, Serialize};

/// One tool's scenario.
pub struct Suite {
    /// `tests/fixtures/<…>`, holding `steps.tsv`, `record.json`, `files/`.
    pub dir: &'static str,
    /// The port's binary.
    pub binary: &'static str,
    /// The environment variables' prefix (`KCADM_OPS`).
    pub prefix: &'static str,
    /// Resets the oracle's state before a live run (through the recording proxy, whose exchanges are dropped) and
    /// returns the variables the steps use.
    pub prepare: fn(&str) -> BTreeMap<String, String>,
}

pub struct Step {
    pub name: String,
    pub stdin: Option<String>,
    pub env: Vec<(String, String)>,
    pub capture: Option<String>,
    pub args: Vec<String>,
}

/// What one step did.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Outcome {
    pub name: String,
    pub exit: i32,
    pub stdout: String,
    pub stderr: String,
    /// The working directory's `*.config` files, expiry times blanked.
    pub configs: BTreeMap<String, String>,
    pub exchanges: Vec<Exchange>,
}

impl Suite {
    fn steps(&self) -> Vec<Step> {
        std::fs::read_to_string(format!("{}/steps.tsv", self.dir))
            .unwrap()
            .lines()
            .filter(|l| !l.is_empty())
            .map(|line| {
                let mut fields = line.split('\t');
                let mut step = Step {
                    name: fields.next().unwrap().to_owned(),
                    stdin: None,
                    env: Vec::new(),
                    capture: None,
                    args: Vec::new(),
                };
                for f in fields {
                    if !step.args.is_empty() {
                        step.args.push(f.to_owned());
                    } else if let Some(file) = f.strip_prefix("stdin:") {
                        step.stdin = Some(file.to_owned());
                    } else if let Some(kv) = f.strip_prefix("env:") {
                        let (k, v) = kv.split_once('=').unwrap();
                        step.env.push((k.to_owned(), v.to_owned()));
                    } else if let Some(var) = f.strip_prefix("capture:") {
                        step.capture = Some(var.to_owned());
                    } else {
                        step.args.push(f.to_owned());
                    }
                }
                step
            })
            .collect()
    }

    /// The tool being run: the port's binary, or the oracle's script.
    fn command(&self, oracle: Option<&str>) -> Command {
        let mut cmd = Command::new(oracle.unwrap_or(self.binary));
        cmd.env_clear();
        for name in ["PATH", "HOME", "JAVA_HOME"] {
            if let Ok(v) = std::env::var(name) {
                cmd.env(name, v);
            }
        }
        cmd
    }

    fn workdir(&self) -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        for entry in std::fs::read_dir(format!("{}/files", self.dir)).unwrap() {
            let path = entry.unwrap().path();
            std::fs::copy(&path, dir.path().join(path.file_name().unwrap())).unwrap();
        }
        dir
    }

    /// Runs one step; `vars` holds the captured values.
    fn run_step(
        &self,
        step: &Step,
        dir: &Path,
        server: &str,
        oracle: Option<&str>,
        vars: &mut BTreeMap<String, String>,
    ) -> Outcome {
        let args: Vec<String> = step
            .args
            .iter()
            .map(|a| {
                let mut a = a.replace(SERVER, server);
                for (k, v) in vars.iter() {
                    a = a.replace(&format!("${{{k}}}"), v);
                }
                a
            })
            .collect();
        let mut cmd = self.command(oracle);
        cmd.args(&args).current_dir(dir).stdout(Stdio::piped()).stderr(Stdio::piped());
        for (k, v) in &step.env {
            cmd.env(k, v);
        }
        cmd.stdin(if step.stdin.is_some() { Stdio::piped() } else { Stdio::null() });
        let mut child = cmd.spawn().expect("the tool starts");
        if let Some(file) = &step.stdin {
            let content = std::fs::read(dir.join(file)).unwrap();
            child.stdin.take().unwrap().write_all(&content).unwrap();
        }
        let output = child.wait_with_output().unwrap();
        let text = |b: &[u8]| String::from_utf8_lossy(b).replace(server, SERVER);
        let stdout = text(&output.stdout);
        if let Some(var) = &step.capture {
            vars.insert(var.clone(), stdout.trim().to_owned());
        }
        Outcome {
            name: step.name.clone(),
            exit: output.status.code().unwrap_or(-1),
            stdout,
            stderr: text(&output.stderr),
            configs: configs(dir, server),
            exchanges: Vec::new(),
        }
    }

    /// Every step against a live oracle through the recording proxy, after preparing the oracle's state.
    fn run_live(&self, oracle_url: &str, oracle_script: Option<&str>) -> (Vec<Outcome>, BTreeMap<String, String>) {
        let proxy = Server::record(oracle_url);
        // Through the proxy, so that tokens the preparation obtains name the address the steps use.
        let mut vars = (self.prepare)(&proxy.url);
        proxy.take();
        let prepared = vars.clone();
        let dir = self.workdir();
        let mut outcomes = Vec::new();
        for step in self.steps() {
            let mut outcome = self.run_step(&step, dir.path(), &proxy.url, oracle_script, &mut vars);
            outcome.exchanges = proxy.take();
            outcomes.push(outcome);
        }
        (outcomes, prepared)
    }

    fn record_path(&self) -> PathBuf {
        PathBuf::from(format!("{}/record.json", self.dir))
    }

    fn vars_path(&self) -> PathBuf {
        PathBuf::from(format!("{}/vars.json", self.dir))
    }

    fn recorded(&self) -> Vec<Outcome> {
        serde_json::from_str(&std::fs::read_to_string(self.record_path()).unwrap()).unwrap()
    }

    fn recorded_vars(&self) -> BTreeMap<String, String> {
        match std::fs::read_to_string(self.vars_path()) {
            Ok(text) => serde_json::from_str(&text).unwrap(),
            Err(_) => BTreeMap::new(),
        }
    }

    /// The test: the mode the environment selects.
    pub fn run(&self) {
        let var = |name: &str| std::env::var(format!("{}_{name}", self.prefix)).ok();
        if let Some(oracle) = var("RECORD") {
            let script = var("SCRIPT").unwrap_or_else(|| panic!("{}_SCRIPT: the oracle's script", self.prefix));
            let (outcomes, vars) = self.run_live(&oracle, Some(&script));
            let mut json = serde_json::to_string_pretty(&outcomes).unwrap();
            json.push('\n');
            std::fs::write(self.record_path(), json).unwrap();
            if !vars.is_empty() {
                let mut json = serde_json::to_string_pretty(&vars).unwrap();
                json.push('\n');
                std::fs::write(self.vars_path(), json).unwrap();
            }
            return;
        }
        if let Some(oracle) = var("LIVE") {
            self.live(&oracle);
            return;
        }
        let expected = self.recorded();
        let all = self.steps();
        assert_eq!(all.len(), expected.len(), "steps.tsv and record.json differ in length: record again");
        let server = Server::replay();
        let dir = self.workdir();
        let mut vars = self.recorded_vars();
        let mut problems = Vec::new();
        for (step, expected) in all.iter().zip(&expected) {
            assert_eq!(step.name, expected.name, "steps.tsv and record.json differ: record again");
            server.expect(expected.exchanges.clone());
            let outcome = self.run_step(step, dir.path(), &server.url, None, &mut vars);
            compare(expected, &outcome, &mut problems);
            for problem in server.problems() {
                problems.push(format!("{}: {problem}", step.name));
            }
        }
        assert!(problems.is_empty(), "{} differences from the oracle:\n{}", problems.len(), problems.join("\n"));
    }

    /// Live mode: the port against the live oracle, compared with the recording up to generated values.
    fn live(&self, oracle: &str) {
        let (actual, _) = self.run_live(oracle, None);
        let expected = self.recorded();
        let mut problems = Vec::new();
        for (expected, actual) in expected.iter().zip(&actual) {
            let e = normalized(expected);
            let a = normalized(actual);
            compare(&e, &a, &mut problems);
            let requests = |o: &Outcome| -> Vec<String> {
                o.exchanges.iter().map(|x| format!("{} {} {}", x.method, x.path, x.body)).collect()
            };
            if requests(&e) != requests(&a) {
                problems.push(format!("{}: requests {:?}\n   oracle {:?}", e.name, requests(&a), requests(&e)));
            }
        }
        assert!(problems.is_empty(), "{} differences from the oracle:\n{}", problems.len(), problems.join("\n"));
    }
}

/// `expiresAt` and the other expiry times as `0`: they depend on when the step ran.
fn blank_expiry(text: &str) -> String {
    let mut out = String::new();
    let mut rest = text;
    // `expiresAt`, `refreshExpiresAt`, `sigExpiresAt`
    while let Some(i) = [rest.find("ExpiresAt\" : "), rest.find("expiresAt\" : ")].into_iter().flatten().min() {
        let key_end = i + "ExpiresAt\" : ".len();
        out.push_str(&rest[..key_end]);
        out.push('0');
        rest = rest[key_end..].trim_start_matches(|c: char| c.is_ascii_digit());
    }
    out.push_str(rest);
    out
}

fn configs(dir: &Path, server: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().is_some_and(|e| e == "config") {
            let text = std::fs::read_to_string(&path).unwrap().replace(server, SERVER);
            map.insert(path.file_name().unwrap().to_string_lossy().into_owned(), blank_expiry(&text));
        }
    }
    map
}

/// The differences between the oracle's outcome and the port's, as lines.
fn compare(expected: &Outcome, actual: &Outcome, problems: &mut Vec<String>) {
    let mut diffs = Vec::new();
    if expected.exit != actual.exit {
        diffs.push(format!("exit {}, oracle {}", actual.exit, expected.exit));
    }
    if expected.stdout != actual.stdout {
        diffs.push(format!("stdout {:?}\n   oracle {:?}", actual.stdout, expected.stdout));
    }
    if expected.stderr != actual.stderr {
        diffs.push(format!("stderr {:?}\n   oracle {:?}", actual.stderr, expected.stderr));
    }
    if expected.configs != actual.configs {
        diffs.push(format!("configs {:?}\n   oracle {:?}", actual.configs, expected.configs));
    }
    if !diffs.is_empty() {
        problems.push(format!("{}:\n  {}", expected.name, diffs.join("\n  ")));
    }
}

/// Generated values blanked: ids, timestamps, tokens, response sizes, generated secrets and SAML keys; arrays in
/// JSON output and request bodies sorted.
fn normalized(outcome: &Outcome) -> Outcome {
    let uuid = regex::Regex::new(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}").unwrap();
    let millis = regex::Regex::new(r"\b1[0-9]{12}\b").unwrap();
    let seconds = regex::Regex::new(r#""1[0-9]{9}""#).unwrap();
    let issued = regex::Regex::new(r#"("client_id_issued_at" ?: ?)[0-9]+"#).unwrap();
    let secret = regex::Regex::new(r#"("(secret|client_secret)" ?: ?")[A-Za-z0-9]{32}""#).unwrap();
    let jwt = regex::Regex::new(r"eyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]*").unwrap();
    let length = regex::Regex::new(r"(?i)(content-length: )[0-9]+").unwrap();
    let date = regex::Regex::new(r"(?m)^(?i)(date: ).*$").unwrap();
    let saml_key = regex::Regex::new(r#"("saml\.signing\.(certificate|private\.key)" ?: ?")[^"]*""#).unwrap();
    let n = |s: &str| {
        let s = saml_key.replace_all(s, "${1}<key>\"");
        let s = uuid.replace_all(&s, "<uuid>");
        let s = millis.replace_all(&s, "<millis>");
        let s = seconds.replace_all(&s, "\"<seconds>\"");
        let s = issued.replace_all(&s, "${1}<seconds>");
        let s = secret.replace_all(&s, "${1}<secret>\"");
        let s = jwt.replace_all(&s, "<jwt>");
        let s = length.replace_all(&s, "${1}<n>");
        date.replace_all(&s, "${1}<date>").into_owned()
    };
    Outcome {
        name: outcome.name.clone(),
        exit: outcome.exit,
        stdout: unordered(&n(&outcome.stdout)),
        stderr: n(&outcome.stderr),
        configs: outcome.configs.iter().map(|(k, v)| (k.clone(), n(v))).collect(),
        exchanges: outcome
            .exchanges
            .iter()
            .map(|x| Exchange { path: sorted_query(&n(&x.path)), body: unordered(&n(&x.body)), ..x.clone() })
            .collect(),
    }
}

/// JSON output with every array sorted: lists of roles come back in the order of their generated ids, which differ
/// between two runs against the same server.
fn unordered(text: &str) -> String {
    fn sort(value: &mut serde_json::Value) {
        match value {
            serde_json::Value::Array(items) => {
                items.iter_mut().for_each(sort);
                items.sort_by_key(|v| v.to_string());
            }
            serde_json::Value::Object(map) => map.values_mut().for_each(sort),
            _ => {}
        }
    }
    match serde_json::from_str::<serde_json::Value>(text) {
        Ok(mut value) => {
            sort(&mut value);
            client_cli::json::to_pretty_string(&value)
        }
        Err(_) => text.to_owned(),
    }
}

/// A `--query` map's order is not part of the contract (upstream keeps it in a `HashMap`).
fn sorted_query(path: &str) -> String {
    match path.split_once('?') {
        Some((p, q)) => {
            let mut params: Vec<&str> = q.split('&').collect();
            params.sort();
            format!("{p}?{}", params.join("&"))
        }
        None => path.to_owned(),
    }
}

/// An admin access token for the oracle's `admin`/`admin` in master.
pub fn admin_auth(url: &str) -> String {
    use client_cli::http;
    let body = "grant_type=password&username=admin&password=admin&client_id=admin-cli";
    let token = http::do_post(
        &format!("{url}/realms/master/protocol/openid-connect/token"),
        http::APPLICATION_FORM_URL_ENCODED,
        http::APPLICATION_JSON,
        Some(body),
        None,
    )
    .expect("oracle token");
    let token: serde_json::Value = serde_json::from_slice(&token).unwrap();
    format!("Bearer {}", token["access_token"].as_str().unwrap())
}

/// Gives master's tokens an hour so that no step refreshes one (the recorded answers would not contain the refresh).
pub fn long_master_tokens(url: &str, auth: &str) {
    use client_cli::http;
    http::do_put(
        &format!("{url}/admin/realms/master"),
        http::APPLICATION_JSON,
        http::APPLICATION_JSON,
        Some(r#"{"accessTokenLifespan":3600}"#),
        Some(auth),
    )
    .expect("master token lifespan");
}

//! HTTP exchanges between kcadm and a Keycloak server: a recording proxy in front of a live server, and a strict
//! replay server that answers each request with the recorded answer after checking the request equals the recorded
//! one. Both speak plain HTTP/1.1 with keep-alive, one thread per connection; request bodies may be chunked (Apache
//! HttpClient streams `InputStreamEntity` bodies), answers always carry a `Content-Length`.

use std::io::{BufRead, BufReader, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};

/// One request and the server's answer, with the server's address replaced by `{{server}}`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Exchange {
    pub method: String,
    pub path: String,
    /// The request headers kcadm chose (transport headers left out), names lower-cased, in order.
    pub headers: Vec<(String, String)>,
    pub body: String,
    pub status: String,
    pub response_headers: Vec<(String, String)>,
    pub response_body: String,
}

/// Headers the HTTP client adds on its own; they differ between Apache HttpClient and hyper and are not compared.
const TRANSPORT: &[&str] =
    &["host", "connection", "user-agent", "accept-encoding", "content-length", "transfer-encoding", "keep-alive"];

pub const SERVER: &str = "{{server}}";

struct Message {
    start: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

/// A start line and its headers.
type Head = (String, Vec<(String, String)>);

fn read_head(reader: &mut impl BufRead) -> std::io::Result<Option<Head>> {
    let mut start = String::new();
    if reader.read_line(&mut start)? == 0 {
        return Ok(None);
    }
    let mut headers = Vec::new();
    loop {
        let mut line = String::new();
        reader.read_line(&mut line)?;
        let line = line.trim_end_matches(['\r', '\n']);
        if line.is_empty() {
            break;
        }
        let (n, v) = line.split_once(':').unwrap_or((line, ""));
        headers.push((n.trim().to_owned(), v.trim().to_owned()));
    }
    Ok(Some((start.trim_end().to_owned(), headers)))
}

fn header<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers.iter().find(|(n, _)| n.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
}

/// Reads a body by `Content-Length` or chunked; `to_eof` for an answer without either.
fn read_body(reader: &mut impl BufRead, headers: &[(String, String)], to_eof: bool) -> std::io::Result<Vec<u8>> {
    if header(headers, "transfer-encoding").is_some_and(|v| v.eq_ignore_ascii_case("chunked")) {
        let mut body = Vec::new();
        loop {
            let mut size = String::new();
            reader.read_line(&mut size)?;
            let size = usize::from_str_radix(size.trim().split(';').next().unwrap_or("0"), 16).unwrap_or(0);
            if size == 0 {
                let mut trailer = String::new();
                while reader.read_line(&mut trailer)? > 0 && !trailer.trim().is_empty() {
                    trailer.clear();
                }
                return Ok(body);
            }
            let mut chunk = vec![0; size];
            reader.read_exact(&mut chunk)?;
            body.extend_from_slice(&chunk);
            let mut crlf = String::new();
            reader.read_line(&mut crlf)?;
        }
    }
    if let Some(len) = header(headers, "content-length") {
        let mut body = vec![0; len.parse().unwrap_or(0)];
        reader.read_exact(&mut body)?;
        return Ok(body);
    }
    let mut body = Vec::new();
    if to_eof {
        reader.read_to_end(&mut body)?;
    }
    Ok(body)
}

fn read_message(reader: &mut impl BufRead, to_eof: bool) -> std::io::Result<Option<Message>> {
    let Some((start, headers)) = read_head(reader)? else { return Ok(None) };
    let no_body =
        start.contains(" 204 ") || start.contains(" 304 ") || start.ends_with(" 204") || start.ends_with(" 304");
    let body = if no_body { Vec::new() } else { read_body(reader, &headers, to_eof)? };
    Ok(Some(Message { start, headers, body }))
}

fn write_response(stream: &mut TcpStream, status: &str, headers: &[(String, String)], body: &[u8]) {
    let mut out = format!("{status}\r\n");
    for (n, v) in headers {
        out.push_str(&format!("{n}: {v}\r\n"));
    }
    out.push_str(&format!("Content-Length: {}\r\n\r\n", body.len()));
    let mut bytes = out.into_bytes();
    bytes.extend_from_slice(body);
    let _ = stream.write_all(&bytes);
    let _ = stream.flush();
}

fn kept(headers: &[(String, String)]) -> Vec<(String, String)> {
    headers.iter().filter(|(n, _)| !TRANSPORT.contains(&n.to_ascii_lowercase().as_str())).cloned().collect()
}

/// Answers without the headers the proxy sets itself.
fn kept_response(headers: &[(String, String)]) -> Vec<(String, String)> {
    headers
        .iter()
        .filter(|(n, _)| {
            let n = n.to_ascii_lowercase();
            n != "content-length" && n != "transfer-encoding" && n != "connection"
        })
        .cloned()
        .collect()
}

/// A server on an ephemeral port; `url` is `http://127.0.0.1:<port>`.
pub struct Server {
    pub url: String,
    state: Arc<Mutex<State>>,
}

#[derive(Default)]
struct State {
    /// Record mode: the server proxied to (`http://host:port`).
    upstream: Option<String>,
    /// Exchanges recorded since the last `take`, or (replay) still expected.
    exchanges: Vec<Exchange>,
    /// Replay: the problems found.
    problems: Vec<String>,
}

impl Server {
    /// A recording proxy in front of `upstream`.
    pub fn record(upstream: &str) -> Server {
        Self::start(State { upstream: Some(upstream.trim_end_matches('/').to_owned()), ..State::default() })
    }

    /// A replay server; give it each step's exchanges with [`Server::expect`].
    pub fn replay() -> Server {
        Self::start(State::default())
    }

    fn start(state: State) -> Server {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
        let state = Arc::new(Mutex::new(state));
        let shared = state.clone();
        let own = url.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(stream) = stream else { return };
                let state = shared.clone();
                let own = own.clone();
                std::thread::spawn(move || serve(stream, &state, &own));
            }
        });
        Server { url, state }
    }

    /// Record mode: the exchanges since the last call.
    pub fn take(&self) -> Vec<Exchange> {
        std::mem::take(&mut self.state.lock().unwrap().exchanges)
    }

    /// Replay mode: the exchanges the next step must make, in order.
    pub fn expect(&self, exchanges: Vec<Exchange>) {
        let mut state = self.state.lock().unwrap();
        state.exchanges = exchanges;
        state.problems.clear();
    }

    /// Replay mode: what went wrong in the step (unexpected or different requests, expected ones not made).
    pub fn problems(&self) -> Vec<String> {
        let mut state = self.state.lock().unwrap();
        let mut problems = std::mem::take(&mut state.problems);
        for missing in std::mem::take(&mut state.exchanges) {
            problems.push(format!("request not made: {} {}", missing.method, missing.path));
        }
        problems
    }
}

fn serve(stream: TcpStream, state: &Mutex<State>, own: &str) {
    let mut writer = stream.try_clone().unwrap();
    let mut reader = BufReader::new(stream);
    loop {
        let Ok(Some(request)) = read_message(&mut reader, false) else { return };
        let mut parts = request.start.split_whitespace();
        let method = parts.next().unwrap_or("").to_owned();
        let path = parts.next().unwrap_or("").to_owned();
        let headers = kept(&request.headers);
        let body = String::from_utf8_lossy(&request.body).into_owned();
        let upstream = state.lock().unwrap().upstream.clone();
        match upstream {
            Some(upstream) => {
                let answer = forward(&upstream, own, &method, &path, &request.headers, &request.body);
                let unserver = |s: &str| s.replace(own, SERVER).replace(&upstream, SERVER);
                let response_headers = kept_response(&answer.headers);
                write_response(&mut writer, &answer.start, &response_headers, &answer.body);
                state.lock().unwrap().exchanges.push(Exchange {
                    method,
                    path: unserver(&path),
                    headers: headers.iter().map(|(n, v)| (n.to_ascii_lowercase(), unserver(v))).collect(),
                    body: unserver(&body),
                    status: answer.start.clone(),
                    response_headers: response_headers.iter().map(|(n, v)| (n.clone(), unserver(v))).collect(),
                    response_body: unserver(&String::from_utf8_lossy(&answer.body)),
                });
            }
            None => {
                let actual = Exchange {
                    method,
                    path,
                    headers: headers.iter().map(|(n, v)| (n.to_ascii_lowercase(), v.replace(own, SERVER))).collect(),
                    body: body.replace(own, SERVER),
                    ..Exchange::default_answer()
                };
                let mut st = state.lock().unwrap();
                if st.exchanges.is_empty() {
                    st.problems.push(format!("unexpected request: {} {}", actual.method, actual.path));
                    drop(st);
                    write_response(&mut writer, "HTTP/1.1 599 Unexpected", &[], b"");
                    continue;
                }
                let expected = st.exchanges.remove(0);
                if let Some(problem) = differs(&expected, &actual) {
                    st.problems.push(problem);
                }
                drop(st);
                let fill = |s: &str| s.replace(SERVER, own);
                let headers: Vec<(String, String)> =
                    expected.response_headers.iter().map(|(n, v)| (n.clone(), fill(v))).collect();
                write_response(&mut writer, &expected.status, &headers, fill(&expected.response_body).as_bytes());
            }
        }
    }
}

impl Exchange {
    fn default_answer() -> Exchange {
        Exchange {
            method: String::new(),
            path: String::new(),
            headers: Vec::new(),
            body: String::new(),
            status: String::new(),
            response_headers: Vec::new(),
            response_body: String::new(),
        }
    }
}

/// The path with its query parameters sorted: a `--query` map's order is not part of the contract.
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

/// JSON bodies compare as JSON (object member order aside; arrays of role representations as sets, upstream
/// collects them in a `HashSet`); anything else byte for byte.
fn same_body(expected: &str, actual: &str) -> bool {
    if expected == actual {
        return true;
    }
    match (serde_json::from_str::<serde_json::Value>(expected), serde_json::from_str::<serde_json::Value>(actual)) {
        (Ok(serde_json::Value::Array(mut e)), Ok(serde_json::Value::Array(mut a))) => {
            let key = |v: &serde_json::Value| v.to_string();
            e.sort_by_key(key);
            a.sort_by_key(key);
            e == a
        }
        (Ok(e), Ok(a)) => e == a,
        _ => false,
    }
}

fn differs(expected: &Exchange, actual: &Exchange) -> Option<String> {
    let mut problems = Vec::new();
    if expected.method != actual.method || sorted_query(&expected.path) != sorted_query(&actual.path) {
        problems
            .push(format!("request {} {}, oracle {} {}", actual.method, actual.path, expected.method, expected.path));
    }
    let mut eh = expected.headers.clone();
    let mut ah = actual.headers.clone();
    eh.sort();
    ah.sort();
    if eh != ah {
        problems.push(format!("headers {ah:?}, oracle {eh:?}"));
    }
    if !same_body(&expected.body, &actual.body) {
        problems.push(format!("body {:?}, oracle {:?}", actual.body, expected.body));
    }
    (!problems.is_empty()).then(|| format!("{} {}: {}", expected.method, expected.path, problems.join("; ")))
}

/// Sends one request to `upstream` on a fresh connection and reads the whole answer. The `Host` header names the
/// proxy, so the URLs the server builds from it (`Location`) are the proxy's.
fn forward(upstream: &str, own: &str, method: &str, path: &str, headers: &[(String, String)], body: &[u8]) -> Message {
    let host = upstream.trim_start_matches("http://");
    let mut stream = TcpStream::connect(host).expect("oracle reachable");
    let own_host = own.trim_start_matches("http://");
    let mut out = format!("{method} {path} HTTP/1.1\r\nHost: {own_host}\r\nConnection: close\r\n");
    for (n, v) in headers {
        let lower = n.to_ascii_lowercase();
        if matches!(lower.as_str(), "host" | "connection" | "content-length" | "transfer-encoding" | "accept-encoding")
        {
            continue;
        }
        out.push_str(&format!("{n}: {v}\r\n"));
    }
    if !body.is_empty() || matches!(method, "POST" | "PUT") {
        out.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    out.push_str("\r\n");
    stream.write_all(out.as_bytes()).unwrap();
    stream.write_all(body).unwrap();
    let mut reader = BufReader::new(stream);
    let mut answer = read_message(&mut reader, true).unwrap().expect("an answer");
    if method == "HEAD" {
        answer.body.clear();
    }
    answer
}

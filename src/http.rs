//! The HTTP client: upstream's `org.keycloak.client.cli.util.HttpUtil` with `Header`, `Headers`, `HeadersBody`,
//! `HeadersBodyStatus` and `HttpResponseException`.
//!
//! Upstream drives Apache HttpClient 4 with a process-wide `SSLConnectionSocketFactory` that `setTruststore` and
//! `setSkipCertificateValidation` replace; the port keeps that process-wide TLS setting ([`set_truststore`],
//! [`set_skip_certificate_validation`]) and sends each request with hyper over rustls. Error texts are upstream's:
//! a 2xx answer is the body, 301–303 the redirect message, anything else the token endpoint's
//! `error_description [error]` or the status line.
//!
//! TLS follows upstream's `TrustSelfSignedStrategy`: a server that presents a single certificate is trusted
//! whatever signed it (the host name is still checked, as Apache's `DefaultHostnameVerifier` does); a longer chain
//! must lead to a trusted root: the truststore's certificates, or without one the platform's roots (the JVM's
//! `cacerts`). The host name check is `DefaultHostnameVerifier`'s: the DNS and IP alternative names, or when a
//! certificate has none, its subject's common name ([`common_name_matches`]; webpki alone never reads the CN).

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use indexmap::IndexMap;
use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, RootCertStore, SignatureScheme};

use crate::error::{CliError, Result};
use crate::keystore::KeyStore;

pub const APPLICATION_XML: &str = "application/xml";
pub const APPLICATION_JSON: &str = "application/json";
pub const APPLICATION_FORM_URL_ENCODED: &str = "application/x-www-form-urlencoded";
pub const UTF_8: &str = "utf-8";

/// `Header`: a name as given and its value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Header {
    pub name: String,
    pub value: String,
}

/// `Headers`: headers by lower-cased name, in insertion order; adding a name again replaces the earlier entry in
/// place (Java's `LinkedHashMap.put`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Headers {
    headers: IndexMap<String, Header>,
}

impl Headers {
    pub fn new() -> Self {
        Self::default()
    }

    /// `add`.
    pub fn add(&mut self, name: &str, value: &str) {
        self.headers.insert(name.to_lowercase(), Header { name: name.to_owned(), value: value.to_owned() });
    }

    /// `addIfMissing`.
    pub fn add_if_missing(&mut self, name: &str, value: &str) -> bool {
        let key = name.to_lowercase();
        if self.headers.contains_key(&key) {
            return false;
        }
        self.headers.insert(key, Header { name: name.to_owned(), value: value.to_owned() });
        true
    }

    /// `contains`.
    pub fn contains(&self, name: &str) -> bool {
        self.headers.contains_key(&name.to_lowercase())
    }

    /// `get`.
    pub fn get(&self, name: &str) -> Option<&Header> {
        self.headers.get(&name.to_lowercase())
    }

    pub fn iter(&self) -> impl Iterator<Item = &Header> {
        self.headers.values()
    }

    /// The charset of `Content-Type` (`ContentType.parse(…).getCharset()`), if one is named.
    pub fn content_charset(&self) -> Option<String> {
        let value = &self.get("content-type")?.value;
        value.split(';').skip(1).find_map(|param| {
            let (name, value) = param.split_once('=')?;
            name.trim().eq_ignore_ascii_case("charset").then(|| value.trim().trim_matches('"').to_owned())
        })
    }
}

/// `HeadersBody`: a request's headers and optional body.
#[derive(Debug, Clone, Default)]
pub struct HeadersBody {
    pub headers: Headers,
    pub body: Option<Vec<u8>>,
}

impl HeadersBody {
    pub fn new(headers: Headers) -> Self {
        Self { headers, body: None }
    }

    pub fn with_body(headers: Headers, body: impl Into<Vec<u8>>) -> Self {
        Self { headers, body: Some(body.into()) }
    }

    /// `readBodyString`: the body in the `Content-Type` charset, ISO-8859-1 when none is named.
    pub fn read_body_string(&self) -> String {
        decode(self.body.as_deref().unwrap_or_default(), self.headers.content_charset().as_deref())
    }
}

/// `HeadersBodyStatus`: an answer's status line, headers and body.
#[derive(Debug, Clone)]
pub struct HeadersBodyStatus {
    /// Apache's `StatusLine.toString()`: `HTTP/1.1 404 Not Found`.
    pub status: String,
    pub headers: Headers,
    pub body: Vec<u8>,
}

impl HeadersBodyStatus {
    /// `getStatusCode`.
    pub fn status_code(&self) -> u16 {
        self.status.split(' ').nth(1).and_then(|c| c.parse().ok()).unwrap_or(0)
    }

    /// `getStatusCodeAndReason`: the status line without `HTTP/1.1 `.
    fn status_code_and_reason(&self) -> &str {
        self.status.get(9..).unwrap_or("")
    }

    /// `readBodyString`.
    pub fn read_body_string(&self) -> String {
        decode(&self.body, self.headers.content_charset().as_deref())
    }

    /// `checkSuccess`: an answer outside 2xx is an `HttpResponseException` whose message is the body's
    /// `errorMessage`, else `error_description [error]` when it has an `error`, else `HTTP error - <status>`.
    pub fn check_success(&self) -> Result<()> {
        let code = self.status_code();
        if (200..300).contains(&code) {
            return Ok(());
        }
        let content = self.read_body_string();
        let message = match serde_json::from_str::<serde_json::Value>(&content) {
            Ok(serde_json::Value::Object(error)) => {
                let field = |name: &str| error.get(name).and_then(java_string);
                match (field("errorMessage"), field("error")) {
                    (Some(msg), _) => Some(msg),
                    (None, Some(err)) => {
                        Some(format!("{} [{}]", field("error_description").unwrap_or_else(|| "null".into()), err))
                    }
                    (None, None) => None,
                }
            }
            _ => None,
        };
        Err(CliError::http_response(self.status_code_and_reason(), message).caused_by(CliError::runtime(content)))
    }
}

/// A map value read as Java reads `Map<String, String>` from Jackson: a string as is, JSON `null` as null, any
/// other scalar by its JSON text.
fn java_string(value: &serde_json::Value) -> Option<String> {
    match value {
        serde_json::Value::Null => None,
        serde_json::Value::String(s) => Some(s.clone()),
        other => Some(other.to_string()),
    }
}

fn decode(bytes: &[u8], charset: Option<&str>) -> String {
    match charset.map(str::to_ascii_lowercase).as_deref() {
        Some("utf-8" | "utf8") => String::from_utf8_lossy(bytes).into_owned(),
        // ISO-8859-1 (upstream's default) maps each byte to the code point of the same value.
        _ => bytes.iter().map(|&b| b as char).collect(),
    }
}

// ---- TLS -------------------------------------------------------------------------------------------------------

static TLS: Mutex<Option<Arc<rustls::ClientConfig>>> = Mutex::new(None);
static TLS_WARNING_EMITTED: AtomicBool = AtomicBool::new(false);

fn provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

/// `setTruststore`: trust the certificates of `file` (JKS or PKCS12, by content) and any single self-signed server
/// certificate.
pub fn set_truststore(file: &std::path::Path, password: Option<&str>) -> Result<()> {
    if !file.is_file() {
        let path = std::path::absolute(file).unwrap_or_else(|_| file.to_path_buf());
        return Err(CliError::runtime(format!("Truststore file not found: {}", path.display())));
    }
    let bytes = std::fs::read(file)
        .map_err(|e| CliError::runtime(format!("Failed to read truststore: {}", file.display())).caused_by(e))?;
    let store = KeyStore::load(&bytes, password.unwrap_or(""))?;
    let mut roots = RootCertStore::empty();
    for cert in store.trusted_certificates() {
        // A certificate webpki cannot use as an anchor is skipped; the JVM would keep it and never match it either.
        let _ = roots.add(CertificateDer::from(cert));
    }
    *TLS.lock().unwrap() = Some(Arc::new(client_config(roots)));
    Ok(())
}

/// `setSkipCertificateValidation`: the JVM's default trust plus any single self-signed server certificate; warns on
/// stderr once per process.
pub fn set_skip_certificate_validation() {
    if !TLS_WARNING_EMITTED.swap(true, Ordering::SeqCst) {
        eprintln!("The server is configured to use TLS but there is no truststore specified.");
        eprintln!("The tool will skip certificate validation. This is highly discouraged for production use cases");
    }
    *TLS.lock().unwrap() = Some(Arc::new(client_config(platform_roots())));
}

/// Forgets a truststore or `--insecure` set earlier in this process (tests run several logins in one process).
pub fn reset_tls() {
    *TLS.lock().unwrap() = None;
}

fn platform_roots() -> RootCertStore {
    let mut roots = RootCertStore::empty();
    for cert in rustls_native_certs::load_native_certs().certs {
        let _ = roots.add(cert);
    }
    roots
}

fn client_config(roots: RootCertStore) -> rustls::ClientConfig {
    let provider = provider();
    let inner = if roots.is_empty() {
        None
    } else {
        WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider.clone()).build().ok()
    };
    let verifier = Arc::new(TrustSelfSigned { inner, provider: provider.clone() });
    rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("ring supports the default protocol versions")
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth()
}

fn default_config() -> Arc<rustls::ClientConfig> {
    let provider = provider();
    let roots = Arc::new(platform_roots());
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("ring supports the default protocol versions");
    Arc::new(if roots.is_empty() {
        // No platform roots: every chain is rejected, as the JVM with an empty cacerts.
        config.with_root_certificates(RootCertStore::empty()).with_no_client_auth()
    } else {
        config.with_root_certificates(roots).with_no_client_auth()
    })
}

/// `TrustSelfSignedStrategy` over the JSSE trust manager.
#[derive(Debug)]
struct TrustSelfSigned {
    inner: Option<Arc<WebPkiServerVerifier>>,
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for TrustSelfSigned {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        if intermediates.is_empty() {
            let cert = webpki::EndEntityCert::try_from(end_entity)
                .map_err(|_| rustls::Error::InvalidCertificate(rustls::CertificateError::BadEncoding))?;
            if cert.verify_is_valid_for_subject_name(server_name).is_err()
                && !common_name_matches(end_entity, server_name)
            {
                return Err(rustls::Error::InvalidCertificate(rustls::CertificateError::NotValidForName));
            }
            return Ok(ServerCertVerified::assertion());
        }
        match &self.inner {
            // webpki checks the chain before the name, so a name error means the chain is trusted.
            Some(inner) => match inner.verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now) {
                Err(rustls::Error::InvalidCertificate(rustls::CertificateError::NotValidForName))
                    if common_name_matches(end_entity, server_name) =>
                {
                    Ok(ServerCertVerified::assertion())
                }
                result => result,
            },
            None => Err(rustls::Error::InvalidCertificate(rustls::CertificateError::UnknownIssuer)),
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.provider.signature_verification_algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.provider.signature_verification_algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider.signature_verification_algorithms.supported_schemes()
    }
}

/// Apache HttpClient 4.5's `DefaultHostnameVerifier` for a certificate without DNS or IP subject alternative names:
/// the host matches the subject's most specific common name (`extractCN`), case-insensitively, a `*` in it standing
/// for characters other than `.` (`matchIdentityStrict`). A certificate that has such alternative names is matched
/// by them alone, which webpki already did.
fn common_name_matches(end_entity: &CertificateDer<'_>, server_name: &ServerName<'_>) -> bool {
    let host = match server_name {
        ServerName::DnsName(name) => name.as_ref().to_ascii_lowercase(),
        ServerName::IpAddress(ip) => std::net::IpAddr::from(*ip).to_string(),
        _ => return false,
    };
    let Ok((_, cert)) = x509_parser::parse_x509_certificate(end_entity.as_ref()) else { return false };
    let has_alt_names = match cert.subject_alternative_name() {
        Ok(Some(ext)) => ext.value.general_names.iter().any(|name| {
            matches!(
                name,
                x509_parser::extensions::GeneralName::DNSName(_) | x509_parser::extensions::GeneralName::IPAddress(_)
            )
        }),
        Ok(None) => false,
        Err(_) => return false,
    };
    if has_alt_names {
        return false;
    }
    // `extractCN` walks the RFC 2253 form, most specific RDN first: the last CN in the certificate's order.
    let Some(cn) = cert.subject().iter_common_name().last().and_then(|cn| cn.as_str().ok()) else { return false };
    let identity = cn.to_ascii_lowercase();
    match identity.find('*') {
        Some(star) => {
            let (prefix, suffix) = (&identity[..star], &identity[star + 1..]);
            host.len() >= prefix.len() + suffix.len()
                && host.starts_with(prefix)
                && host.ends_with(suffix)
                && !host[prefix.len()..host.len() - suffix.len()].contains('.')
        }
        None => host == identity,
    }
}

// ---- requests --------------------------------------------------------------------------------------------------

/// A request that never got an answer (Java's `IOException` from `HttpClient.execute`).
#[derive(Debug)]
pub struct TransportError(pub String);

impl std::fmt::Display for TransportError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for TransportError {}

/// Sends one request and reads the whole answer.
fn execute(
    method: &str,
    url: &str,
    headers: &Headers,
    body: Option<Vec<u8>>,
) -> Result<HeadersBodyStatus, TransportError> {
    let uri: http::Uri = url.parse().map_err(|e: http::uri::InvalidUri| TransportError(e.to_string()))?;
    let target = uri.clone();
    let mut builder = http::Request::builder().method(method.to_ascii_uppercase().as_str()).uri(uri);
    for header in headers.iter() {
        builder = builder.header(header.name.as_str(), header.value.as_str());
    }
    let request =
        builder.body(Full::new(Bytes::from(body.unwrap_or_default()))).map_err(|e| TransportError(e.to_string()))?;

    let tls = TLS.lock().unwrap().clone().unwrap_or_else(default_config);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| TransportError(e.to_string()))?;
    runtime.block_on(async move {
        let connector = hyper_rustls::HttpsConnectorBuilder::new()
            .with_tls_config((*tls).clone())
            .https_or_http()
            .enable_http1()
            .build();
        let client = hyper_util::client::legacy::Client::builder(hyper_util::rt::TokioExecutor::new()).build(connector);
        let response = client.request(request).await.map_err(|e| TransportError(transport_message(&e, &target)))?;
        let status = response.status();
        let reason = response
            .extensions()
            .get::<hyper::ext::ReasonPhrase>()
            .map(|r| String::from_utf8_lossy(r.as_bytes()).into_owned())
            .or_else(|| status.canonical_reason().map(str::to_owned))
            .unwrap_or_default();
        let version = match response.version() {
            http::Version::HTTP_10 => "HTTP/1.0",
            _ => "HTTP/1.1",
        };
        let mut headers = Headers::new();
        for (name, value) in response.headers() {
            // Apache keeps each header line; `Headers.add` keeps the last of a repeated name, as upstream's loop.
            headers.add(&canonical_name(name.as_str()), &String::from_utf8_lossy(value.as_bytes()));
        }
        let body = response.into_body().collect().await.map_err(|e| TransportError(e.to_string()))?.to_bytes();
        Ok(HeadersBodyStatus {
            status: format!("{version} {} {reason}", status.as_u16()),
            headers,
            body: body.to_vec(),
        })
    })
}

/// hyper lower-cases header names; Apache keeps the server's spelling. Keycloak sends them capitalised per word.
fn canonical_name(name: &str) -> String {
    name.split('-')
        .map(|part| {
            let mut chars = part.chars();
            match chars.next() {
                Some(first) => first.to_ascii_uppercase().to_string() + chars.as_str(),
                None => String::new(),
            }
        })
        .collect::<Vec<_>>()
        .join("-")
}

fn transport_message(error: &hyper_util::client::legacy::Error, uri: &http::Uri) -> String {
    let mut source: Option<&dyn std::error::Error> = std::error::Error::source(error);
    let mut last = error.to_string();
    while let Some(e) = source {
        if let Some(io) = e.downcast_ref::<std::io::Error>()
            && io.kind() == std::io::ErrorKind::ConnectionRefused
        {
            return connection_refused(uri);
        }
        last = e.to_string();
        source = e.source();
    }
    last
}

/// Apache HttpClient's `HttpHostConnectException` for a refused connection: `Connect to <host>:<port> [<addresses>]
/// failed: Connection refused`, the addresses as Java's `InetAddress.toString()` prints them (`host/ip`, IPv4 ones
/// first, IPv6 ones uncompressed), as `InetAddress.getAllByName` returns them.
fn connection_refused(uri: &http::Uri) -> String {
    let host = uri.host().unwrap_or_default();
    let port = uri.port_u16().unwrap_or(if uri.scheme_str() == Some("https") { 443 } else { 80 });
    let bare = host.trim_start_matches('[').trim_end_matches(']');
    let literal = bare.parse::<std::net::IpAddr>().is_ok();
    let mut addresses: Vec<std::net::IpAddr> = Vec::new();
    if let Ok(resolved) = std::net::ToSocketAddrs::to_socket_addrs(&(bare, port)) {
        for a in resolved {
            if !addresses.contains(&a.ip()) {
                addresses.push(a.ip());
            }
        }
    }
    addresses.sort_by_key(|a| a.is_ipv6());
    let name = if literal { "" } else { bare };
    let listed: Vec<String> = addresses
        .iter()
        .map(|a| match a {
            std::net::IpAddr::V4(v4) => format!("{name}/{v4}"),
            std::net::IpAddr::V6(v6) => {
                let groups: Vec<String> = v6.segments().iter().map(|g| format!("{g:x}")).collect();
                format!("{name}/{}", groups.join(":"))
            }
        })
        .collect();
    format!("Connect to {host}:{port} [{}] failed: Connection refused", listed.join(", "))
}

/// `doRequest(type, url, HeadersBody)`: any method upstream supports, the answer whatever its status.
pub fn do_request(method: &str, url: &str, request: &HeadersBody) -> Result<HeadersBodyStatus, TransportError> {
    if !matches!(method, "get" | "post" | "put" | "delete" | "options" | "head") {
        return Err(TransportError(format!("Method not supported: {method}")));
    }
    // `delete` is upstream's own entity-enclosing `org.keycloak.client.cli.util.HttpDelete`.
    if request.body.is_some() && !matches!(method, "post" | "put" | "delete") {
        return Err(TransportError(format!("Request type does not support body: {method}")));
    }
    execute(method, url, &request.headers, request.body.clone())
}

/// The private `doRequest(authorization, request)` behind `doGet`/`doPost`/`doPut`/`doDelete`: the body of a 2xx
/// answer, else upstream's error texts.
fn do_simple(
    method: &str,
    url: &str,
    headers: Headers,
    content: Option<&str>,
    authorization: Option<&str>,
) -> Result<Vec<u8>> {
    let mut headers = headers;
    if let Some(authorization) = authorization {
        headers.add("Authorization", authorization);
    }
    let response = execute(method, url, &headers, content.map(|c| c.as_bytes().to_vec()))
        .map_err(|e| CliError::runtime(format!("Failed to send request - {e}")).caused_by(e))?;

    let code = response.status_code();
    if (200..300).contains(&code) {
        return Ok(response.body);
    }
    if (301..=303).contains(&code) {
        let location = response.headers.get("Location").map(|h| h.value.as_str()).unwrap_or("UNKNOWN");
        return Err(CliError::runtime(format!(
            "Request was unsuccessful as the server responded with a redirect to {location} - please check that your server URL is correct."
        )));
    }
    let mut message = None;
    if response.headers.get("Content-Type").is_some_and(|h| h.value == APPLICATION_JSON) {
        let error: serde_json::Value = serde_json::from_slice(&response.body).map_err(|e| {
            CliError::runtime(format!("Failed to read error response - {}", jackson_message(&e))).caused_by(e)
        })?;
        if let serde_json::Value::Object(error) = error {
            let field = |name: &str| error.get(name).and_then(java_string).unwrap_or_else(|| "null".into());
            message = Some(format!("{} [{}]", field("error_description"), field("error")));
        }
    }
    // `getStatusCode() + " " + getReasonPhrase()`.
    Err(CliError::runtime(message.unwrap_or_else(|| response.status.get(9..).unwrap_or("").to_owned())))
}

fn jackson_message(e: &serde_json::Error) -> String {
    e.to_string()
}

/// `doGet(url, acceptType, authorization)`.
pub fn do_get(url: &str, accept_type: &str, authorization: Option<&str>) -> Result<Vec<u8>> {
    let mut headers = Headers::new();
    headers.add("Accept", accept_type);
    do_simple("get", url, headers, None, authorization)
}

/// `doPost(url, contentType, acceptType, content, authorization)`.
pub fn do_post(
    url: &str,
    content_type: &str,
    accept_type: &str,
    content: Option<&str>,
    authorization: Option<&str>,
) -> Result<Vec<u8>> {
    let mut headers = Headers::new();
    headers.add("Content-Type", content_type);
    headers.add("Accept", accept_type);
    do_simple("post", url, headers, content, authorization)
}

/// `doPut(url, contentType, acceptType, content, authorization)`.
pub fn do_put(
    url: &str,
    content_type: &str,
    accept_type: &str,
    content: Option<&str>,
    authorization: Option<&str>,
) -> Result<Vec<u8>> {
    let mut headers = Headers::new();
    headers.add("Content-Type", content_type);
    headers.add("Accept", accept_type);
    do_simple("put", url, headers, content, authorization)
}

/// `doDelete(url, authorization)`.
pub fn do_delete(url: &str, authorization: Option<&str>) -> Result<()> {
    do_simple("delete", url, Headers::new(), None, authorization).map(|_| ())
}

/// `checkSuccess(url, response)`: a 404 becomes `Resource not found for url: <url>`.
pub fn check_success(url: &str, response: &HeadersBodyStatus) -> Result<()> {
    response.check_success().map_err(|e| {
        if e.status_code() == Some(404) {
            CliError::runtime(format!("Resource not found for url: {url}")).caused_by(e)
        } else {
            e
        }
    })
}

fn auth_headers(auth: Option<&str>) -> Headers {
    let mut headers = Headers::new();
    if let Some(auth) = auth {
        headers.add("Authorization", auth);
    }
    headers
}

/// `doGetJSON`.
pub fn do_get_json(resource_url: &str, auth: Option<&str>) -> Result<serde_json::Value> {
    let mut headers = auth_headers(auth);
    headers.add("Accept", "application/json");
    let response = do_request("get", resource_url, &HeadersBody::new(headers))
        .map_err(|e| CliError::runtime(format!("HTTP request failed: GET {resource_url}")).caused_by(e))?;
    check_success(resource_url, &response)?;
    serde_json::from_slice(&response.body).map_err(|e| CliError::runtime("Failed to read JSON response").caused_by(e))
}

/// `doPostJSON` / `doDeleteJSON`: `content` as compact JSON.
pub fn do_send_json(method: &str, resource_url: &str, auth: Option<&str>, content: &serde_json::Value) -> Result<()> {
    let mut headers = auth_headers(auth);
    headers.add("Content-Type", "application/json");
    let body = crate::json::to_compact_string(content);
    let request = HeadersBody::with_body(headers, body.clone());
    // Upstream's DELETE with a body goes through its own `HttpDelete` (an entity-enclosing request).
    let response = execute(method, resource_url, &request.headers, request.body.clone()).map_err(|e| {
        CliError::runtime(format!("HTTP request failed: {} {resource_url}\n{body}", method.to_ascii_uppercase()))
            .caused_by(e)
    })?;
    check_success(resource_url, &response)
}

/// `urlencode`: Java's `URLEncoder.encode(value, "utf-8")` (`application/x-www-form-urlencoded`).
pub fn urlencode(value: &str) -> String {
    form_urlencoded::byte_serialize(value.as_bytes()).collect()
}

/// `extractIdFromLocation`.
pub fn extract_id_from_location(location: &str) -> Option<String> {
    location.rfind('/').map(|i| location[i + 1..].to_owned())
}

/// `addQueryParamsToUri(uri, String...)`.
pub fn add_query_params_to_uri_pairs(uri: &str, params: &[&str]) -> Result<String> {
    if !params.len().is_multiple_of(2) {
        return Err(CliError::runtime(format!("Value missing for query parameter: {}", params[params.len() - 1])));
    }
    let mut map = IndexMap::new();
    for pair in params.chunks(2) {
        map.insert(pair[0].to_owned(), pair[1].to_owned());
    }
    Ok(add_query_params_to_uri(uri, &map))
}

/// `addQueryParamsToUri(uri, Map)`.
pub fn add_query_params_to_uri(uri: &str, params: &IndexMap<String, String>) -> String {
    if params.is_empty() {
        return uri.to_owned();
    }
    let query = params.iter().map(|(k, v)| format!("{k}={}", urlencode(v))).collect::<Vec<_>>().join("&");
    format!("{uri}{}{query}", if uri.contains('?') { "&" } else { "?" })
}

/// `composeResourceUrl`.
pub fn compose_resource_url(admin_root: &str, realm: &str, uri: &str) -> String {
    if uri.starts_with("http:") || uri.starts_with("https:") {
        return uri.to_owned();
    }
    if uri == "realms" || uri.starts_with("realms/") || uri == "serverinfo" {
        format!("{}{uri}", normalize(admin_root))
    } else {
        format!("{}realms/{realm}/{uri}", normalize(admin_root))
    }
}

/// `normalize`: a trailing slash.
pub fn normalize(value: &str) -> String {
    if value.ends_with('/') { value.to_owned() } else { format!("{value}/") }
}

/// `singularize`.
pub fn singularize(value: &str) -> String {
    let mut chars = value.chars();
    chars.next_back();
    chars.as_str().to_owned()
}

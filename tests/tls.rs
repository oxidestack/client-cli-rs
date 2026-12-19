//! TLS as upstream sets it up: Apache's `TrustSelfSignedStrategy` over the JSSE trust
//! manager. A server presenting one certificate is trusted under `--insecure` or with any truststore, its host name
//! still checked; a longer chain must lead to a truststore certificate. The TLS setting is process-wide, as upstream's
//! static `SSLConnectionSocketFactory`, so the cases run in one test, in order.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::Arc;

use client_cli::http;
use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

/// An HTTPS server presenting `chain` that answers every request with `{}`; its port.
fn serve(chain: Vec<CertificateDer<'static>>, key: &KeyPair, connections: usize) -> u16 {
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(chain, PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())))
        .unwrap();
    let config = Arc::new(config);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for _ in 0..connections {
            let Ok((tcp, _)) = listener.accept() else { return };
            let conn = rustls::ServerConnection::new(config.clone()).unwrap();
            let mut tls = rustls::StreamOwned::new(conn, tcp);
            let mut head = Vec::new();
            let mut byte = [0u8; 1];
            while !head.ends_with(b"\r\n\r\n") {
                match tls.read(&mut byte) {
                    Ok(1) => head.push(byte[0]),
                    _ => break,
                }
            }
            if head.ends_with(b"\r\n\r\n") {
                let _ = tls.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
                );
                let _ = tls.flush();
                tls.conn.send_close_notify();
                let _ = tls.flush();
            }
        }
    });
    port
}

fn self_signed(name: &str) -> (CertificateDer<'static>, KeyPair) {
    let key = KeyPair::generate().unwrap();
    let cert = CertificateParams::new(vec![name.to_owned()]).unwrap().self_signed(&key).unwrap();
    (cert.der().clone(), key)
}

/// A self-signed certificate whose subject is `CN=<cn>`, with `alt_names` as DNS subject alternative names (none: the
/// common name is the only name, as in upstream's testsuite keystore `keycloak.jks`, `CN=localhost`).
fn self_signed_cn(cn: &str, alt_names: &[&str]) -> (CertificateDer<'static>, KeyPair) {
    let key = KeyPair::generate().unwrap();
    let mut params = CertificateParams::new(alt_names.iter().map(|n| (*n).to_owned()).collect::<Vec<_>>()).unwrap();
    params.distinguished_name.push(rcgen::DnType::CommonName, cn);
    let cert = params.self_signed(&key).unwrap();
    (cert.der().clone(), key)
}

fn jks_truststore(dir: &std::path::Path, certs: &[&CertificateDer<'_>]) -> std::path::PathBuf {
    let mut store = jks::KeyStore::new();
    for (i, cert) in certs.iter().enumerate() {
        store
            .set_trusted_certificate_entry(
                &format!("cert{i}"),
                jks::TrustedCertificateEntry {
                    creation_time: std::time::SystemTime::now(),
                    certificate: jks::Certificate { cert_type: "X.509".into(), content: cert.to_vec() },
                },
            )
            .unwrap();
    }
    let path = dir.join("truststore.jks");
    let mut out = Vec::new();
    store.store(&mut out, b"trustpass").unwrap();
    std::fs::write(&path, out).unwrap();
    path
}

fn get(port: u16) -> client_cli::error::Result<Vec<u8>> {
    http::do_get(&format!("https://localhost:{port}/x"), "application/json", None)
}

#[test]
fn trust_follows_trust_self_signed_strategy() {
    let dir = tempfile::tempdir().unwrap();
    let (leaf, leaf_key) = self_signed("localhost");

    // No truststore, no --insecure: the platform's roots only.
    http::reset_tls();
    let error = get(serve(vec![leaf.clone()], &leaf_key, 1)).unwrap_err();
    assert!(error.message().starts_with("Failed to send request - "), "{}", error.message());

    // --insecure: a lone self-signed certificate is accepted.
    http::set_skip_certificate_validation();
    assert_eq!(get(serve(vec![leaf.clone()], &leaf_key, 1)).unwrap(), b"{}");

    // ... but its host name is still checked.
    let (other, other_key) = self_signed("other.example");
    assert!(get(serve(vec![other.clone()], &other_key, 1)).is_err());

    // Apache's DefaultHostnameVerifier: a certificate without DNS or IP alternative names is matched by its subject's
    // common name (upstream's testsuite server certificate is `CN=localhost` alone, and the cli classes pass).
    let (cn_only, cn_only_key) = self_signed_cn("LocalHost", &[]);
    assert_eq!(get(serve(vec![cn_only], &cn_only_key, 1)).unwrap(), b"{}");
    let (wildcard_cn, wildcard_cn_key) = self_signed_cn("*.example", &[]);
    assert!(get(serve(vec![wildcard_cn], &wildcard_cn_key, 1)).is_err());
    let (other_cn, other_cn_key) = self_signed_cn("other.example", &[]);
    assert!(get(serve(vec![other_cn], &other_cn_key, 1)).is_err());
    // With alternative names the common name is not looked at.
    let (cn_and_alt, cn_and_alt_key) = self_signed_cn("localhost", &["other.example"]);
    assert!(get(serve(vec![cn_and_alt], &cn_and_alt_key, 1)).is_err());

    // A two-certificate chain from an unknown CA is not a self-signed certificate.
    let ca_key = KeyPair::generate().unwrap();
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca = ca_params.self_signed(&ca_key).unwrap();
    let issuer = Issuer::new(ca_params, &ca_key);
    let signed_key = KeyPair::generate().unwrap();
    let signed = CertificateParams::new(vec!["localhost".to_owned()]).unwrap().signed_by(&signed_key, &issuer).unwrap();
    let chain = vec![signed.der().clone(), ca.der().clone()];
    assert!(get(serve(chain.clone(), &signed_key, 1)).is_err());

    // A truststore holding the CA: the chain is trusted, and a lone self-signed certificate still is.
    http::reset_tls();
    let truststore = jks_truststore(dir.path(), &[ca.der()]);
    http::set_truststore(&truststore, Some("trustpass")).unwrap();
    assert_eq!(get(serve(chain, &signed_key, 1)).unwrap(), b"{}");
    assert_eq!(get(serve(vec![leaf], &leaf_key, 1)).unwrap(), b"{}");

    // A wrong truststore password.
    let error = http::set_truststore(&truststore, Some("wrong")).unwrap_err();
    assert_eq!(error.message(), "Keystore was tampered with, or password was incorrect");
    http::reset_tls();
}

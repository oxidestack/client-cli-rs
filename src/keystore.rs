//! Key and trust stores as upstream reads them: `KeystoreUtil.loadKeyPairFromKeystore` for `--keystore` (signed JWT
//! client authentication) and Apache's `SSLContexts.loadTrustMaterial` for `--truststore`.
//!
//! On the JDK upstream runs on, a `JKS` or `PKCS12` `KeyStore` reads either format (`keystore.type.compat`), so the
//! format is told by content, not by the type name: JKS starts with `0xFEEDFEED`, PKCS12 is DER. `jks` reads JKS,
//! `p12-keystore` PKCS12.

use crate::error::{CliError, Result};

/// One loaded key store.
pub enum KeyStore {
    Jks(jks::KeyStore),
    Pkcs12(p12_keystore::KeyStore),
}

/// `KeystoreUtil.KeystoreFormat`, chosen by file extension (`getKeystoreType(null, path, "JKS")`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeystoreFormat {
    Jks,
    Pkcs12,
    Bcfks,
}

impl KeystoreFormat {
    /// `getKeystoreFormat(path)`: by the extension after the last dot, `None` when it names no format.
    pub fn from_path(path: &str) -> Option<KeystoreFormat> {
        let ext = path.rsplit_once('.')?.1.to_lowercase();
        match ext.as_str() {
            "jks" => Some(KeystoreFormat::Jks),
            "p12" | "pfx" | "pkcs12" => Some(KeystoreFormat::Pkcs12),
            "bcfks" => Some(KeystoreFormat::Bcfks),
            _ => None,
        }
    }
}

const JKS_MAGIC: [u8; 4] = [0xfe, 0xed, 0xfe, 0xed];

impl KeyStore {
    /// `KeyStore.load(stream, password)`; a store that does not open with `password` gives the JDK's text.
    pub fn load(bytes: &[u8], password: &str) -> Result<KeyStore> {
        if bytes.starts_with(&JKS_MAGIC) {
            let mut store = jks::KeyStore::new();
            store.load(bytes, password.as_bytes()).map_err(|e| {
                let text = match e {
                    jks::KeyStoreError::InvalidDigest => "Keystore was tampered with, or password was incorrect".into(),
                    ref other => other.to_string(),
                };
                CliError::runtime(text).caused_by(e)
            })?;
            Ok(KeyStore::Jks(store))
        } else {
            p12_keystore::KeyStore::from_pkcs12(bytes, password, p12_keystore::Pkcs12ImportPolicy::Relaxed)
                .map(KeyStore::Pkcs12)
                .map_err(|e| {
                    let text = match e {
                        p12_keystore::error::Error::MacError(_) => "keystore password was incorrect".into(),
                        ref other => other.to_string(),
                    };
                    CliError::runtime(text).caused_by(e)
                })
        }
    }

    /// The certificates a JSSE trust manager trusts from this store: every trusted certificate entry and the first
    /// certificate of every key entry.
    pub fn trusted_certificates(&self) -> Vec<Vec<u8>> {
        let mut certs = Vec::new();
        match self {
            KeyStore::Jks(store) => {
                let mut aliases = store.aliases();
                aliases.sort();
                for alias in aliases {
                    if let Ok(entry) = store.get_trusted_certificate_entry(&alias) {
                        certs.push(entry.certificate.content);
                    } else if let Ok(chain) = store.get_private_key_entry_certificate_chain(&alias)
                        && let Some(first) = chain.into_iter().next()
                    {
                        certs.push(first.content);
                    }
                }
            }
            KeyStore::Pkcs12(store) => {
                for (_, entry) in store.entries() {
                    match entry {
                        p12_keystore::KeyStoreEntry::Certificate(cert) => certs.push(cert.as_der().to_vec()),
                        p12_keystore::KeyStoreEntry::PrivateKeyChain(chain) => {
                            if let Some(first) = chain.certs().first() {
                                certs.push(first.as_der().to_vec());
                            }
                        }
                        p12_keystore::KeyStoreEntry::Secret(_) => {}
                    }
                }
            }
        }
        certs
    }

    /// `KeyStore.getKey(alias, keyPassword)`: the private key as PKCS #8 DER, `None` when there is no key entry
    /// under `alias`. PKCS12 key entries are protected by the store password, which `load` already used.
    pub fn private_key(&self, alias: &str, key_password: &str) -> Result<Option<Vec<u8>>> {
        match self {
            KeyStore::Jks(store) => {
                if !store.is_private_key_entry(alias) {
                    return Ok(None);
                }
                // SUN's KeyProtector reports a wrong key password as an UnrecoverableKeyException with this text.
                store
                    .get_private_key_entry(alias, key_password.as_bytes())
                    .map(|e| Some(e.private_key))
                    .map_err(|e| CliError::runtime("Cannot recover key").caused_by(e))
            }
            KeyStore::Pkcs12(store) => Ok(match pkcs12_entry(store, alias) {
                Some(p12_keystore::KeyStoreEntry::PrivateKeyChain(chain)) => Some(chain.key().as_der().to_vec()),
                _ => None,
            }),
        }
    }

    /// The first certificate of the key entry `alias` (`getCertificate(alias)`).
    pub fn certificate(&self, alias: &str) -> Option<Vec<u8>> {
        match self {
            KeyStore::Jks(store) => {
                store.get_private_key_entry_certificate_chain(alias).ok()?.into_iter().next().map(|c| c.content)
            }
            KeyStore::Pkcs12(store) => match pkcs12_entry(store, alias)? {
                p12_keystore::KeyStoreEntry::PrivateKeyChain(chain) => {
                    chain.certs().first().map(|c| c.as_der().to_vec())
                }
                p12_keystore::KeyStoreEntry::Certificate(cert) => Some(cert.as_der().to_vec()),
                p12_keystore::KeyStoreEntry::Secret(_) => None,
            },
        }
    }
}

/// SUN's PKCS12 store looks aliases up case-insensitively (it lower-cases them on load).
fn pkcs12_entry<'a>(store: &'a p12_keystore::KeyStore, alias: &str) -> Option<&'a p12_keystore::KeyStoreEntry> {
    store.entry(alias).or_else(|| store.entries().find(|(a, _)| a.eq_ignore_ascii_case(alias)).map(|(_, e)| e))
}

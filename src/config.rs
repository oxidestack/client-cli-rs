//! The configuration file (`~/.keycloak/kcadm.config`, `kcreg.config`): upstream's `org.keycloak.client.cli.config`
//! (`ConfigData`, `RealmConfigData`, `ConfigHandler`, `FileConfigHandler`, `InMemoryConfigHandler`).
//!
//! The file is Jackson's pretty-printed `ConfigData` (`JsonSerialization.writeValueAsPrettyString`): properties in
//! field declaration order, null ones left out, `clients` left out when empty. Maps keep the order they were read in
//! (Java's `HashMap` order for `endpoints` is not reproduced: collection order is not contract), so a file the Java
//! tools wrote is read and written back byte for byte.

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use indexmap::IndexMap;
use serde::{Deserialize, Serialize};

use crate::error::{CliError, Result};
use crate::json;

/// Endpoint URL → realm name → that realm's session.
pub type Endpoints = IndexMap<String, IndexMap<String, RealmConfigData>>;

/// `ConfigData`: the current server and realm, the truststore, and every session by endpoint and realm.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ConfigData {
    /// `@JsonIgnore externalToken`: a token given on the command line, never stored.
    #[serde(skip)]
    pub external_token: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub server_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub realm: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub truststore: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub trustpass: Option<String>,
    #[serde(default)]
    endpoints: Endpoints,
}

/// `RealmConfigData`: one realm's session on one server.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RealmConfigData {
    /// Not a bean property upstream (`serverUrl()`): never in the file, set from the enclosing endpoint key.
    #[serde(skip)]
    server_url: Option<String>,
    /// Not a bean property upstream (`realm()`): never in the file, set from the enclosing realm key.
    #[serde(skip)]
    realm: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub client_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub token: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub refresh_token: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub signing_token: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub secret: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub grant_type_for_authentication: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub expires_at: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub refresh_expires_at: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub sig_expires_at: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub initial_token: Option<String>,
    /// kcreg's registration access tokens by client id (`@JsonInclude(NON_EMPTY)`).
    #[serde(skip_serializing_if = "IndexMap::is_empty", default)]
    pub clients: IndexMap<String, String>,
}

impl ConfigData {
    /// Parses a config file's content (`JsonSerialization.readValue(…, ConfigData.class)`), then gives every realm
    /// entry its endpoint and realm name, as `setEndpoints` does.
    pub fn from_json(text: &str) -> serde_json::Result<Self> {
        let mut data: ConfigData = serde_json::from_str(text)?;
        let endpoints = std::mem::take(&mut data.endpoints);
        data.set_endpoints(endpoints);
        Ok(data)
    }

    /// The file content: `JsonSerialization.writeValueAsPrettyString(config)`.
    pub fn to_pretty_json(&self) -> String {
        let value = serde_json::to_value(self).expect("ConfigData serializes");
        json::to_pretty_string(&value)
    }

    pub fn endpoints(&self) -> &Endpoints {
        &self.endpoints
    }

    /// `setEndpoints`: replaces the sessions, naming each entry after its keys.
    pub fn set_endpoints(&mut self, mut endpoints: Endpoints) {
        for (endpoint, realms) in endpoints.iter_mut() {
            for (realm, data) in realms.iter_mut() {
                data.server_url = Some(endpoint.clone());
                data.realm = Some(realm.clone());
            }
        }
        self.endpoints = endpoints;
    }

    /// `sessionRealmConfigData`: the current server and realm's session, created when missing.
    pub fn session_realm_config_data(&mut self) -> Result<&mut RealmConfigData> {
        let Some(server_url) = self.server_url.clone() else {
            return Err(CliError::runtime("Illegal state - no current endpoint in config data"));
        };
        let Some(realm) = self.realm.clone() else {
            return Err(CliError::runtime("Illegal state - no current realm in config data"));
        };
        Ok(self.ensure_realm_config_data(&server_url, &realm))
    }

    /// `getRealmConfigData`.
    pub fn realm_config_data(&self, endpoint: &str, realm: &str) -> Option<&RealmConfigData> {
        self.endpoints.get(endpoint)?.get(realm)
    }

    pub fn realm_config_data_mut(&mut self, endpoint: &str, realm: &str) -> Option<&mut RealmConfigData> {
        self.endpoints.get_mut(endpoint)?.get_mut(realm)
    }

    /// `ensureRealmConfigData`.
    pub fn ensure_realm_config_data(&mut self, endpoint: &str, realm: &str) -> &mut RealmConfigData {
        self.endpoints
            .entry(endpoint.to_owned())
            .or_default()
            .entry(realm.to_owned())
            .or_insert_with(|| RealmConfigData::new(endpoint, realm))
    }

    /// `setRealmConfigData`: stores `data` under its own endpoint and realm.
    pub fn set_realm_config_data(&mut self, data: RealmConfigData) {
        let endpoint = data.server_url.clone().unwrap_or_default();
        let realm = data.realm.clone().unwrap_or_default();
        self.endpoints.entry(endpoint).or_default().insert(realm, data);
    }

    /// `merge`: takes `source`'s current server, realm and truststore, and merges its session for that server and
    /// realm into this one's.
    pub fn merge(&mut self, source: &ConfigData) {
        self.server_url = source.server_url.clone();
        self.realm = source.realm.clone();
        self.truststore = source.truststore.clone();
        self.trustpass = source.trustpass.clone();

        let endpoint = self.server_url.clone().unwrap_or_default();
        let realm = self.realm.clone().unwrap_or_default();
        // Upstream dereferences the source session unconditionally; a missing one is a NullPointerException there.
        let Some(source_realm) = source.realm_config_data(&endpoint, &realm) else {
            return;
        };
        match self.realm_config_data_mut(&endpoint, &realm) {
            Some(current) => current.merge(source_realm),
            None => self.set_realm_config_data(source_realm.clone()),
        }
    }

    /// `deepcopy`.
    pub fn deepcopy(&self) -> ConfigData {
        self.clone()
    }
}

impl RealmConfigData {
    pub fn new(endpoint: &str, realm: &str) -> Self {
        Self { server_url: Some(endpoint.to_owned()), realm: Some(realm.to_owned()), ..Self::default() }
    }

    /// `serverUrl()`.
    pub fn server_url(&self) -> Option<&str> {
        self.server_url.as_deref()
    }

    /// `realm()`.
    pub fn realm(&self) -> Option<&str> {
        self.realm.as_deref()
    }

    pub fn set_server_url(&mut self, server_url: impl Into<String>) {
        self.server_url = Some(server_url.into());
    }

    pub fn set_realm(&mut self, realm: impl Into<String>) {
        self.realm = Some(realm.into());
    }

    /// `merge`: every field from `source`; `clients` merged key by key, an empty value removing the key.
    pub fn merge(&mut self, source: &RealmConfigData) {
        let clients = std::mem::take(&mut self.clients);
        *self = RealmConfigData { clients, ..source.clone() };
        for (key, value) in &source.clients {
            if value.is_empty() {
                self.clients.shift_remove(key);
            } else {
                self.clients.insert(key.clone(), value.clone());
            }
        }
    }

    /// `mergeRefreshTokens`: the access and refresh tokens and their expiries from `source`.
    pub fn merge_refresh_tokens(&mut self, source: &RealmConfigData) {
        self.token = source.token.clone();
        self.refresh_token = source.refresh_token.clone();
        self.expires_at = source.expires_at;
        self.refresh_expires_at = source.refresh_expires_at;
    }

    /// `deepcopy`.
    pub fn deepcopy(&self) -> RealmConfigData {
        self.clone()
    }
}

/// `ConfigUpdateOperation` is a closure over the loaded config: `ConfigHandler.saveMergeConfig(op)`.
pub trait ConfigHandler {
    /// `saveMergeConfig`: loads the current config, applies `op`, and stores the result.
    fn save_merge_config(&mut self, op: &mut dyn FnMut(&mut ConfigData)) -> Result<()>;

    /// `loadConfig`.
    fn load_config(&self) -> Result<ConfigData>;
}

/// `InMemoryConfigHandler`: the config given with `--no-config`, kept in memory only.
#[derive(Debug, Default)]
pub struct InMemoryConfigHandler {
    cached: ConfigData,
}

impl InMemoryConfigHandler {
    pub fn new(data: ConfigData) -> Self {
        Self { cached: data }
    }

    /// `setConfigData`.
    pub fn set_config_data(&mut self, data: ConfigData) {
        self.cached = data;
    }
}

impl ConfigHandler for InMemoryConfigHandler {
    fn save_merge_config(&mut self, op: &mut dyn FnMut(&mut ConfigData)) -> Result<()> {
        op(&mut self.cached);
        Ok(())
    }

    fn load_config(&self) -> Result<ConfigData> {
        Ok(self.cached.clone())
    }
}

/// `FileConfigHandler`: the config file, read without a lock and rewritten under an exclusive lock.
#[derive(Debug, Clone)]
pub struct FileConfigHandler {
    config_file: PathBuf,
}

/// `FileConfigHandler.MAX_SIZE`: a bigger file is reported and overwritten.
pub const MAX_SIZE: u64 = 10 * 1024 * 1024;

impl FileConfigHandler {
    pub fn new(config_file: impl Into<PathBuf>) -> Self {
        Self { config_file: config_file.into() }
    }

    /// `getConfigFile`.
    pub fn config_file(&self) -> &Path {
        &self.config_file
    }

    /// `ensureFile`: creates the file and its directory, readable by the owner only, when they are missing.
    pub fn ensure_file(&self) -> Result<()> {
        let path = std::path::absolute(&self.config_file).unwrap_or_else(|_| self.config_file.clone());
        ensure_file(&path)
            .map_err(|e| CliError::runtime(format!("Failed to create config file: {}", path.display())).caused_by(e))
    }

    fn file_display(&self) -> String {
        self.config_file.display().to_string()
    }
}

impl ConfigHandler for FileConfigHandler {
    fn load_config(&self) -> Result<ConfigData> {
        let failed = |e: Box<dyn std::error::Error + Send + Sync>| {
            CliError::runtime(format!("Failed to load {}", self.file_display())).caused_by(Boxed(e))
        };
        match fs::metadata(&self.config_file) {
            Ok(meta) if meta.is_file() && meta.len() > 0 => {}
            _ => return Ok(ConfigData::default()),
        }
        let text = fs::read_to_string(&self.config_file).map_err(|e| failed(Box::new(e)))?;
        ConfigData::from_json(&text).map_err(|e| failed(Box::new(e)))
    }

    fn save_merge_config(&mut self, op: &mut dyn FnMut(&mut ConfigData)) -> Result<()> {
        self.ensure_file()?;
        let failed_save =
            |e: std::io::Error| CliError::runtime(format!("Failed to save {}", self.file_display())).caused_by(e);

        let mut file = OpenOptions::new().read(true).write(true).open(&self.config_file).map_err(failed_save)?;
        if !try_lock(&file).map_err(failed_save)? {
            return Err(CliError::runtime(format!("Failed to get lock on {}", self.file_display())));
        }
        let result = (|| -> Result<()> {
            let mut config = ConfigData::default();
            let size = file.metadata().map_err(failed_save)?.len();
            if size > MAX_SIZE {
                eprintln!("Config file {} is too big. It will be overwritten.", self.file_display());
                file.set_len(0).map_err(failed_save)?;
            } else if size > 0 {
                let mut buf = Vec::with_capacity(size as usize);
                file.read_to_end(&mut buf).map_err(failed_save)?;
                let text = String::from_utf8_lossy(&buf);
                // Upstream lets Jackson's IOException surface as "Failed to save".
                config = ConfigData::from_json(&text)
                    .map_err(|e| CliError::runtime(format!("Failed to save {}", self.file_display())).caused_by(e))?;
            }

            op(&mut config);

            let content = config.to_pretty_json().into_bytes();
            file.seek(SeekFrom::Start(0)).map_err(failed_save)?;
            file.write_all(&content).map_err(failed_save)?;
            file.set_len(content.len() as u64).map_err(failed_save)?;
            Ok(())
        })();
        unlock(&file);
        result
    }
}

// An io::Error-like wrapper so a boxed error can be a cause.
#[derive(Debug)]
struct Boxed(Box<dyn std::error::Error + Send + Sync>);

impl std::fmt::Display for Boxed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(f)
    }
}

impl std::error::Error for Boxed {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.0.source()
    }
}

/// `IoUtil.ensureFile`: the parent directory (mode 0700) and the file, each only when missing.
pub fn ensure_file(path: &Path) -> std::io::Result<()> {
    if let Some(parent) = path.parent()
        && !parent.is_dir()
    {
        fs::create_dir_all(parent)?;
        restrict_permissions(parent, true)?;
    }
    if !path.is_file() {
        File::options().write(true).create_new(true).open(path)?;
        restrict_permissions(path, false)?;
    }
    Ok(())
}

#[cfg(unix)]
fn restrict_permissions(path: &Path, dir: bool) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(if dir { 0o700 } else { 0o600 }))
}

#[cfg(not(unix))]
fn restrict_permissions(path: &Path, _dir: bool) -> std::io::Result<()> {
    // Upstream rewrites the Windows ACL to the owner only; the port leaves the inherited ACL and warns, as upstream
    // does on a file system with neither POSIX permissions nor ACLs.
    eprintln!("WARN: Failed to restrict access permissions on config file: {}", path.display());
    Ok(())
}

/// `FileChannel.tryLock()`: an exclusive whole-file fcntl lock; `false` when another process holds one.
#[cfg(unix)]
fn try_lock(file: &File) -> std::io::Result<bool> {
    use rustix::fs::{FlockOperation, fcntl_lock};
    match fcntl_lock(file, FlockOperation::NonBlockingLockExclusive) {
        Ok(()) => Ok(true),
        Err(e) if e == rustix::io::Errno::AGAIN || e == rustix::io::Errno::ACCESS => Ok(false),
        Err(e) => Err(e.into()),
    }
}

#[cfg(unix)]
fn unlock(file: &File) {
    let _ = rustix::fs::fcntl_lock(file, rustix::fs::FlockOperation::Unlock);
}

#[cfg(not(unix))]
fn try_lock(file: &File) -> std::io::Result<bool> {
    match file.try_lock() {
        Ok(()) => Ok(true),
        Err(std::fs::TryLockError::WouldBlock) => Ok(false),
        Err(std::fs::TryLockError::Error(e)) => Err(e),
    }
}

#[cfg(not(unix))]
fn unlock(file: &File) {
    let _ = file.unlock();
}

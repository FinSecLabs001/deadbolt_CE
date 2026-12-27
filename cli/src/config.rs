use std::{
    collections::HashMap,
    fs::{self, OpenOptions},
    io::Write,
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::Arc,
};

#[cfg(windows)]
use std::process::Command;

use deadbolt_core::{
    CircuitBreakerConfig, DeadboltError, EnforcementMode, EnvSecretBroker, NodeSigner,
    QuotaManager, ResponsePolicyAction, ResponseScanner, RiskSignalVerifier,
};
use deadbolt_http::{HttpProxyConfig, SecretHeaderMapping};
use ed25519_dalek::{SigningKey, VerifyingKey};
use figment::{
    Figment,
    providers::{Env, Format, Toml},
};
use rand_core::{OsRng, RngCore};
use reqwest::Url;
use serde::Deserialize;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("configuration error: {0}")]
    Invalid(String),
    #[error(transparent)]
    Core(#[from] DeadboltError),
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, clap::ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum ConfigEnforcementMode {
    #[default]
    Enforce,
    Shadow,
}

impl From<ConfigEnforcementMode> for EnforcementMode {
    fn from(mode: ConfigEnforcementMode) -> Self {
        match mode {
            ConfigEnforcementMode::Enforce => Self::Enforce,
            ConfigEnforcementMode::Shadow => Self::Shadow,
        }
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppConfig {
    pub policy_path: PathBuf,
    pub audit_log_path: PathBuf,
    /// Defaults to fail-closed enforcement.
    #[serde(default)]
    pub enforcement_mode: ConfigEnforcementMode,
    #[serde(default)]
    pub allowed_env_prefixes: Vec<String>,
    #[serde(default)]
    pub mcp_secret_names: Vec<String>,
    #[serde(default)]
    pub shadow_value_allowlist: Vec<String>,
    #[serde(default)]
    pub allowed_roots: Vec<PathBuf>,
    #[serde(default)]
    pub http_proxy: Option<HttpProxySettings>,
    /// Unsupported in the standalone Community Edition; setting it is an error.
    #[serde(default)]
    pub control_plane_url: Option<String>,
    #[serde(default)]
    pub risk_signals: Option<RiskSignalSettings>,
    #[serde(default)]
    pub node: NodeIdentityConfig,
    #[serde(default)]
    pub response_scanner: ResponseScannerSettings,
    #[serde(default)]
    pub strict_metadata_hygiene: bool,
    #[serde(default)]
    pub tool_name_allowlist: Vec<String>,
    #[serde(default)]
    pub pinned_tool_names: Vec<String>,
    #[serde(default)]
    pub circuit_breaker: CircuitBreakerConfig,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResponseScannerSettings {
    #[serde(default = "default_response_scanner_enabled")]
    pub enabled: bool,
    #[serde(default)]
    pub action: ResponsePolicyAction,
}

impl Default for ResponseScannerSettings {
    fn default() -> Self {
        Self {
            enabled: true,
            action: ResponsePolicyAction::RedactAndForward,
        }
    }
}

fn default_response_scanner_enabled() -> bool {
    true
}

impl AppConfig {
    pub fn response_scanner(&self) -> ResponseScanner {
        ResponseScanner::new(self.response_scanner.enabled, self.response_scanner.action)
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RiskSignalSettings {
    #[serde(default)]
    pub required: bool,
    pub trusted_public_keys: HashMap<String, String>,
    #[serde(default)]
    pub nonce_journal_path: Option<PathBuf>,
}

#[derive(Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NodeIdentityConfig {
    pub node_id: Option<String>,
    pub signing_key_hex: Option<String>,
    #[serde(default)]
    pub trusted_node_public_keys: HashMap<String, String>,
}

impl std::fmt::Debug for NodeIdentityConfig {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("NodeIdentityConfig")
            .field("node_id", &self.node_id)
            .field(
                "signing_key_hex",
                &self.signing_key_hex.as_ref().map(|_| "[redacted]"),
            )
            .field("trusted_node_public_keys", &self.trusted_node_public_keys)
            .finish()
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HttpProxySettings {
    pub bind_address: String,
    pub upstream_url: String,
    pub max_body_bytes: usize,
    pub upstream_secret_name: String,
    pub outbound_secret_header: String,
    pub outbound_secret_prefix: String,
    #[serde(default)]
    pub allowed_private_hosts: Vec<String>,
}

#[derive(Deserialize)]
struct InventorySigningConfig {
    node: NodeIdentityConfig,
}

/// Loads an explicit identity without opening an audit file or creating node state.
pub fn load_inventory_signer(path: &Path) -> Result<NodeSigner, ConfigError> {
    let text = fs::read_to_string(path)
        .map_err(|error| ConfigError::Invalid(format!("could not read signing config: {error}")))?;
    let config: InventorySigningConfig = Figment::new()
        .merge(Toml::string(&text))
        .extract()
        .map_err(|_| {
            ConfigError::Invalid("invalid signing config TOML or node identity fields".to_owned())
        })?;
    let node_id = config.node.node_id.ok_or_else(|| {
        ConfigError::Invalid("node.node_id is required for inventory signing".to_owned())
    })?;
    let key = config.node.signing_key_hex.ok_or_else(|| {
        ConfigError::Invalid("node.signing_key_hex is required for inventory signing".to_owned())
    })?;
    Ok(NodeSigner::for_inventory(
        node_id,
        SigningKey::from_bytes(&decode_key(&key, "node.signing_key_hex")?),
    )?)
}

impl AppConfig {
    pub fn risk_signal_verifier(&self) -> Result<Option<Arc<RiskSignalVerifier>>, ConfigError> {
        let Some(settings) = &self.risk_signals else {
            return Ok(None);
        };
        let keys = settings
            .trusted_public_keys
            .iter()
            .map(|(key_id, public_key)| {
                let bytes = hex::decode(public_key).map_err(|_| {
                    ConfigError::Invalid(format!(
                        "risk_signals.trusted_public_keys.{key_id} must be hexadecimal"
                    ))
                })?;
                let bytes: [u8; 32] = bytes.try_into().map_err(|_| {
                    ConfigError::Invalid(format!(
                        "risk_signals.trusted_public_keys.{key_id} must contain 32 bytes"
                    ))
                })?;
                let key = VerifyingKey::from_bytes(&bytes).map_err(|_| {
                    ConfigError::Invalid(format!(
                        "risk_signals.trusted_public_keys.{key_id} is not a valid Ed25519 key"
                    ))
                })?;
                Ok((key_id.clone(), key))
            })
            .collect::<Result<HashMap<_, _>, ConfigError>>()?;
        Ok(Some(Arc::new(RiskSignalVerifier::new(
            keys,
            settings.nonce_journal_path.clone(),
        )?)))
    }

    pub fn risk_signals_required(&self) -> bool {
        self.risk_signals
            .as_ref()
            .is_some_and(|settings| settings.required)
    }

    pub fn node_signer(&self, quota: &QuotaManager) -> Result<Arc<NodeSigner>, ConfigError> {
        let state_path = quota.state_path();
        let directory = state_path
            .parent()
            .ok_or_else(|| ConfigError::Invalid("quota state has no directory".to_owned()))?;
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .open(state_path)
            .map_err(|error| {
                ConfigError::Invalid(format!("could not open node identity lock: {error}"))
            })?;
        lock.lock().map_err(|error| {
            ConfigError::Invalid(format!("could not lock node identity: {error}"))
        })?;
        let node_id = match &self.node.node_id {
            Some(id) => id.clone(),
            None => load_or_create(
                &directory.join("node_id"),
                || uuid::Uuid::new_v4().to_string(),
                false,
            )?,
        };
        if node_id.trim().is_empty() {
            return Err(ConfigError::Invalid(
                "node.node_id must not be empty".to_owned(),
            ));
        }
        let encoded_key = match &self.node.signing_key_hex {
            Some(key) => key.clone(),
            None => load_or_create(
                &directory.join("node_signing.key"),
                || {
                    let mut secret = [0; 32];
                    OsRng.fill_bytes(&mut secret);
                    hex::encode(secret)
                },
                true,
            )?,
        };
        let key = SigningKey::from_bytes(&decode_key(&encoded_key, "node.signing_key_hex")?);
        let mut trusted = HashMap::new();
        for (id, value) in &self.node.trusted_node_public_keys {
            if id.trim().is_empty() {
                return Err(ConfigError::Invalid(
                    "trusted node ID must not be empty".to_owned(),
                ));
            }
            let bytes = decode_key(value, "trusted node public key")?;
            let public_key = VerifyingKey::from_bytes(&bytes).map_err(|error| {
                ConfigError::Invalid(format!("invalid trusted node public key: {error}"))
            })?;
            trusted.insert(id.clone(), public_key);
        }
        Ok(Arc::new(NodeSigner::new(
            node_id,
            key,
            trusted,
            state_path,
            directory.join("consumed_nonces.json"),
        )?))
    }

    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        let config_path = fs::canonicalize(path).map_err(|error| {
            ConfigError::Invalid(format!(
                "configuration file {} cannot be resolved: {error}",
                path.display()
            ))
        })?;
        if !config_path.is_file() {
            return Err(ConfigError::Invalid(format!(
                "configuration path {} is not a file",
                config_path.display()
            )));
        }

        let figment = Figment::new()
            .merge(Toml::file(&config_path))
            .merge(Env::prefixed("DEADBOLT_").split("__"));
        let mut config: Self = figment.extract().map_err(|error| {
            ConfigError::Invalid(format!(
                "could not load configuration from {}: {error}",
                config_path.display()
            ))
        })?;

        let base_dir = config_path.parent().ok_or_else(|| {
            ConfigError::Invalid(format!(
                "configuration file {} has no parent directory",
                config_path.display()
            ))
        })?;
        config.policy_path = resolve_existing_file(base_dir, &config.policy_path, "policy_path")?;
        config.audit_log_path = resolve_audit_path(base_dir, &config.audit_log_path)?;
        for root in &mut config.allowed_roots {
            if root.is_relative() {
                *root = base_dir.join(&*root);
            }
        }
        config.validate()?;
        Ok(config)
    }

    pub fn http_proxy_config(&self) -> Result<HttpProxyConfig, ConfigError> {
        let settings = self.http_proxy.as_ref().ok_or_else(|| {
            ConfigError::Invalid(
                "http_proxy settings are required for the proxy-http command".to_owned(),
            )
        })?;
        let upstream_url = Url::parse(&settings.upstream_url).map_err(|error| {
            ConfigError::Invalid(format!(
                "http_proxy.upstream_url is not a valid URL: {error}"
            ))
        })?;
        let bind_address: SocketAddr = settings.bind_address.parse().map_err(|error| {
            ConfigError::Invalid(format!(
                "http_proxy.bind_address must be a socket address such as 127.0.0.1:8080: {error}"
            ))
        })?;
        let upstream_secret_header = SecretHeaderMapping::new(
            settings.upstream_secret_name.clone(),
            &settings.outbound_secret_header,
            settings.outbound_secret_prefix.clone(),
        )?;

        Ok(HttpProxyConfig {
            upstream_url,
            bind_address,
            max_body_bytes: settings.max_body_bytes,
            upstream_secret_header,
            allowed_private_hosts: settings.allowed_private_hosts.clone(),
        })
    }

    fn validate(&self) -> Result<(), ConfigError> {
        if self.control_plane_url.is_some() {
            return Err(ConfigError::Invalid(
                "control_plane_url is unsupported in the standalone Community Edition".to_owned(),
            ));
        }
        let broker = EnvSecretBroker::new(self.allowed_env_prefixes.clone())?;
        let _ = broker;

        for path in &self.shadow_value_allowlist {
            if !valid_json_pointer(path) {
                return Err(ConfigError::Invalid(format!(
                    "shadow_value_allowlist contains an invalid JSON pointer: {path:?}"
                )));
            }
        }

        for secret_name in &self.mcp_secret_names {
            if !self
                .allowed_env_prefixes
                .iter()
                .any(|prefix| secret_name.starts_with(prefix))
            {
                return Err(ConfigError::Invalid(format!(
                    "mcp_secret_names contains {secret_name:?}, which does not match allowed_env_prefixes"
                )));
            }
        }

        if let Some(settings) = &self.http_proxy {
            let proxy_config = self.http_proxy_config()?;
            if proxy_config.max_body_bytes == 0 {
                return Err(ConfigError::Invalid(
                    "http_proxy.max_body_bytes must be greater than zero".to_owned(),
                ));
            }
            if !self
                .allowed_env_prefixes
                .iter()
                .any(|prefix| settings.upstream_secret_name.starts_with(prefix))
            {
                return Err(ConfigError::Invalid(
                    "http_proxy.upstream_secret_name must match allowed_env_prefixes".to_owned(),
                ));
            }
        }

        Ok(())
    }
}

fn decode_key(encoded: &str, field: &str) -> Result<[u8; 32], ConfigError> {
    let bytes = hex::decode(encoded.trim())
        .map_err(|error| ConfigError::Invalid(format!("invalid {field}: {error}")))?;
    bytes
        .try_into()
        .map_err(|_| ConfigError::Invalid(format!("{field} must be 32 bytes")))
}

fn load_or_create(
    path: &Path,
    generate: impl FnOnce() -> String,
    private: bool,
) -> Result<String, ConfigError> {
    match fs::symlink_metadata(path) {
        Ok(metadata) => {
            if !metadata.file_type().is_file() {
                return Err(ConfigError::Invalid(format!(
                    "{} is not a regular file",
                    path.display()
                )));
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                if private && metadata.permissions().mode() & 0o077 != 0 {
                    return Err(ConfigError::Invalid(format!(
                        "{} must not be accessible to group or others",
                        path.display()
                    )));
                }
            }
            #[cfg(windows)]
            if private {
                restrict_private_file_permissions(path)?;
            }
            let value = fs::read_to_string(path).map_err(|error| {
                ConfigError::Invalid(format!("could not read {}: {error}", path.display()))
            })?;
            if value.len() > 1024 {
                return Err(ConfigError::Invalid(format!(
                    "{} is too large",
                    path.display()
                )));
            }
            Ok(value.trim().to_owned())
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let mut options = OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            let mut file = options.open(path).map_err(|error| {
                ConfigError::Invalid(format!("could not create {}: {error}", path.display()))
            })?;
            #[cfg(windows)]
            if private && let Err(error) = restrict_private_file_permissions(path) {
                drop(file);
                let _ = fs::remove_file(path);
                return Err(error);
            }
            #[cfg(all(not(unix), not(windows)))]
            if private {
                return Err(ConfigError::Invalid(
                    "private signing-key permissions are unsupported on this platform".to_owned(),
                ));
            }
            let value = generate();
            file.write_all(value.as_bytes())
                .and_then(|_| file.sync_all())
                .map_err(|error| {
                    ConfigError::Invalid(format!("could not persist {}: {error}", path.display()))
                })?;
            Ok(value)
        }
        Err(error) => Err(ConfigError::Invalid(format!(
            "could not inspect {}: {error}",
            path.display()
        ))),
    }
}

#[cfg(windows)]
fn restrict_private_file_permissions(path: &Path) -> Result<(), ConfigError> {
    let output = Command::new("whoami")
        .args(["/user", "/fo", "csv", "/nh"])
        .output()
        .map_err(|error| {
            ConfigError::Invalid(format!(
                "could not determine the current Windows user SID for {}: {error}",
                path.display()
            ))
        })?;
    if !output.status.success() {
        return Err(ConfigError::Invalid(format!(
            "could not determine the current Windows user SID for {}: {}",
            path.display(),
            String::from_utf8_lossy(&output.stderr).trim()
        )));
    }
    let output = String::from_utf8_lossy(&output.stdout);
    let sid = output
        .lines()
        .next()
        .and_then(|line| line.split(',').nth(1))
        .map(|value| value.trim().trim_matches('"'))
        .filter(|value| value.starts_with("S-"))
        .ok_or_else(|| {
            ConfigError::Invalid(format!(
                "could not parse the current Windows user SID for {}",
                path.display()
            ))
        })?;
    let grant = format!("*{sid}:(F)");
    let reset = Command::new("icacls")
        .arg(path)
        .arg("/reset")
        .output()
        .map_err(|error| {
            ConfigError::Invalid(format!(
                "could not reset the Windows ACL for {}: {error}",
                path.display()
            ))
        })?;
    if !reset.status.success() {
        return Err(ConfigError::Invalid(format!(
            "could not reset the Windows ACL for {}: {}",
            path.display(),
            String::from_utf8_lossy(&reset.stderr).trim()
        )));
    }
    let result = Command::new("icacls")
        .arg(path)
        .args(["/inheritance:r", "/grant:r"])
        .arg(grant)
        .output()
        .map_err(|error| {
            ConfigError::Invalid(format!(
                "could not apply a restrictive Windows ACL to {}: {error}",
                path.display()
            ))
        })?;
    if !result.status.success() {
        return Err(ConfigError::Invalid(format!(
            "could not apply a restrictive Windows ACL to {}: {}",
            path.display(),
            String::from_utf8_lossy(&result.stderr).trim()
        )));
    }
    Ok(())
}

fn valid_json_pointer(path: &str) -> bool {
    if path.is_empty() {
        return true;
    }
    if !path.starts_with('/') {
        return false;
    }
    let mut chars = path.chars();
    while let Some(ch) = chars.next() {
        if ch == '~' && !matches!(chars.next(), Some('0' | '1')) {
            return false;
        }
    }
    true
}

fn resolve_existing_file(
    base_dir: &Path,
    configured_path: &Path,
    field: &str,
) -> Result<PathBuf, ConfigError> {
    let path = if configured_path.is_absolute() {
        configured_path.to_path_buf()
    } else {
        base_dir.join(configured_path)
    };
    let canonical = fs::canonicalize(&path).map_err(|error| {
        ConfigError::Invalid(format!(
            "{field} {} cannot be resolved; ensure it exists and is readable: {error}",
            path.display()
        ))
    })?;
    if !canonical.is_file() {
        return Err(ConfigError::Invalid(format!(
            "{field} {} is not a regular file",
            canonical.display()
        )));
    }
    fs::read_to_string(&canonical).map_err(|error| {
        ConfigError::Invalid(format!(
            "{field} {} cannot be read as UTF-8: {error}",
            canonical.display()
        ))
    })?;
    Ok(canonical)
}

fn resolve_audit_path(base_dir: &Path, configured_path: &Path) -> Result<PathBuf, ConfigError> {
    let path = if configured_path.is_absolute() {
        configured_path.to_path_buf()
    } else {
        base_dir.join(configured_path)
    };
    let file_name = path.file_name().ok_or_else(|| {
        ConfigError::Invalid(format!(
            "audit_log_path {} must name a file",
            path.display()
        ))
    })?;
    let parent = path.parent().ok_or_else(|| {
        ConfigError::Invalid(format!(
            "audit_log_path {} has no parent directory",
            path.display()
        ))
    })?;
    let canonical_parent = fs::canonicalize(parent).map_err(|error| {
        ConfigError::Invalid(format!(
            "audit_log_path parent {} must exist and be accessible: {error}",
            parent.display()
        ))
    })?;
    if !canonical_parent.is_dir() {
        return Err(ConfigError::Invalid(format!(
            "audit_log_path parent {} is not a directory",
            canonical_parent.display()
        )));
    }
    let canonical_path = canonical_parent.join(file_name);
    if canonical_path.exists() && !canonical_path.is_file() {
        return Err(ConfigError::Invalid(format!(
            "audit_log_path {} is not a regular file",
            canonical_path.display()
        )));
    }
    OpenOptions::new()
        .create(true)
        .append(true)
        .open(&canonical_path)
        .map_err(|error| {
            ConfigError::Invalid(format!(
                "audit_log_path {} is not writable: {error}",
                canonical_path.display()
            ))
        })?;
    Ok(canonical_path)
}

#[cfg(test)]
mod tests {
    use super::{AppConfig, ConfigEnforcementMode, valid_json_pointer};
    use deadbolt_core::{QuotaManager, QuotaMode};
    use ed25519_dalek::SigningKey;
    use figment::{
        Figment,
        providers::{Format, Toml},
    };

    #[test]
    fn node_identity_is_persisted_and_configured_keys_are_validated()
    -> Result<(), Box<dyn std::error::Error>> {
        let directory = tempfile::tempdir()?;
        let quota =
            QuotaManager::open(directory.path().join("ce_usage.json"), QuotaMode::Community)?;
        let base = "policy_path = 'policy.rego'\naudit_log_path = 'audit.jsonl'\n";
        let config: AppConfig = Figment::new().merge(Toml::string(base)).extract()?;
        let first = config.node_signer(&quota)?;
        let second = config.node_signer(&quota)?;
        assert_eq!(first.node_id(), second.node_id());
        assert_eq!(first.public_key(), second.public_key());
        assert!(directory.path().join("node_id").is_file());
        assert!(directory.path().join("node_signing.key").is_file());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(directory.path().join("node_signing.key"))?
                .permissions()
                .mode();
            assert_eq!(mode & 0o077, 0);
        }

        let configured: AppConfig = Figment::new()
            .merge(Toml::string(&format!(
                "{base}[node]\nnode_id = 'configured'\nsigning_key_hex = '{}'\n[node.trusted_node_public_keys]\nremote = '{}'\n",
                hex::encode([42; 32]),
                hex::encode(first.public_key().to_bytes())
            )))
            .extract()?;
        assert_eq!(configured.node_signer(&quota)?.node_id(), "configured");
        let invalid: AppConfig = Figment::new()
            .merge(Toml::string(&format!(
                "{base}[node]\nsigning_key_hex = 'invalid'\n"
            )))
            .extract()?;
        assert!(invalid.node_signer(&quota).is_err());
        Ok(())
    }

    #[test]
    fn configures_trusted_risk_signal_keys_and_nonce_journal()
    -> Result<(), Box<dyn std::error::Error>> {
        let key = SigningKey::from_bytes(&[91; 32]);
        let config_text = format!(
            "policy_path = 'policy.rego'\naudit_log_path = 'audit.jsonl'\n[risk_signals]\nrequired = true\nnonce_journal_path = 'risk-nonces.jsonl'\n[risk_signals.trusted_public_keys]\ngateway = '{}'\n",
            hex::encode(key.verifying_key().to_bytes())
        );
        let config: AppConfig = Figment::new().merge(Toml::string(&config_text)).extract()?;
        assert!(config.risk_signals_required());
        assert!(config.risk_signal_verifier()?.is_some());

        let invalid: AppConfig = Figment::new()
            .merge(Toml::string(
                "policy_path = 'policy.rego'\naudit_log_path = 'audit.jsonl'\n[risk_signals]\nrequired = true\n[risk_signals.trusted_public_keys]\ngateway = '00'\n",
            ))
            .extract()?;
        assert!(invalid.risk_signal_verifier().is_err());
        Ok(())
    }

    #[test]
    fn metadata_hygiene_config_parses_and_defaults_safe() -> Result<(), Box<dyn std::error::Error>>
    {
        let base = "policy_path = 'policy.rego'\naudit_log_path = 'audit.jsonl'\n";
        let config: AppConfig = Figment::new().merge(Toml::string(base)).extract()?;
        assert!(!config.strict_metadata_hygiene);
        assert!(config.tool_name_allowlist.is_empty());
        assert!(config.pinned_tool_names.is_empty());

        let configured: AppConfig = Figment::new()
            .merge(Toml::string(
                "policy_path = 'policy.rego'\naudit_log_path = 'audit.jsonl'\nstrict_metadata_hygiene = true\ntool_name_allowlist = ['read_flie']\npinned_tool_names = ['read_file']\n",
            ))
            .extract()?;
        assert!(configured.strict_metadata_hygiene);
        assert_eq!(configured.tool_name_allowlist, ["read_flie"]);
        assert_eq!(configured.pinned_tool_names, ["read_file"]);
        Ok(())
    }

    #[test]
    fn shadow_allowlist_defaults_empty_and_accepts_explicit_paths()
    -> Result<(), Box<dyn std::error::Error>> {
        let base = "policy_path = 'policy.rego'\naudit_log_path = 'audit.jsonl'\n";
        let config: AppConfig = Figment::new().merge(Toml::string(base)).extract()?;
        assert!(config.shadow_value_allowlist.is_empty());
        let config: AppConfig = Figment::new()
            .merge(Toml::string(&format!(
                "{base}shadow_value_allowlist = ['/args/0', '/a~1b']\n"
            )))
            .extract()?;
        assert_eq!(config.shadow_value_allowlist, ["/args/0", "/a~1b"]);
        assert!(valid_json_pointer(""));
        assert!(valid_json_pointer("/a~1b/~0"));
        assert!(!valid_json_pointer("args.name"));
        assert!(!valid_json_pointer("/bad~2"));
        let invalid: AppConfig = Figment::new()
            .merge(Toml::string(&format!(
                "{base}allowed_env_prefixes = ['SAFE_']\nshadow_value_allowlist = ['not/a/pointer']\n"
            )))
            .extract()?;
        assert!(invalid.validate().is_err());
        Ok(())
    }

    #[test]
    fn standalone_defaults_to_enforce_and_rejects_control_plane_url()
    -> Result<(), Box<dyn std::error::Error>> {
        let base = "policy_path = 'policy.rego'\naudit_log_path = 'audit.jsonl'\nallowed_env_prefixes = ['SAFE_']\n";
        let config: AppConfig = Figment::new().merge(Toml::string(base)).extract()?;
        assert!(matches!(
            config.enforcement_mode,
            ConfigEnforcementMode::Enforce
        ));
        assert!(config.validate().is_ok());

        let configured: AppConfig = Figment::new()
            .merge(Toml::string(&format!(
                "{base}control_plane_url = 'https://control.example'\n"
            )))
            .extract()?;
        assert!(matches!(
            configured.validate(),
            Err(super::ConfigError::Invalid(message))
                if message.contains("unsupported in the standalone Community Edition")
        ));

        let directory = tempfile::tempdir()?;
        std::fs::write(
            directory.path().join("policy.rego"),
            "package deadbolt.authz\n",
        )?;
        let config_path = directory.path().join("deadbolt.toml");
        std::fs::write(
            &config_path,
            "policy_path = 'policy.rego'\naudit_log_path = 'audit.jsonl'\nallowed_env_prefixes = ['SAFE_']\n",
        )?;
        assert!(AppConfig::load(&config_path).is_ok());
        std::fs::write(
            &config_path,
            "policy_path = 'policy.rego'\naudit_log_path = 'audit.jsonl'\nallowed_env_prefixes = ['SAFE_']\ncontrol_plane_url = 'https://control.example'\n",
        )?;
        assert!(matches!(
            AppConfig::load(&config_path),
            Err(super::ConfigError::Invalid(message))
                if message.contains("unsupported in the standalone Community Edition")
        ));
        Ok(())
    }

    #[cfg(windows)]
    #[test]
    fn generated_signing_key_has_non_inherited_restrictive_acl()
    -> Result<(), Box<dyn std::error::Error>> {
        use super::load_or_create;
        use std::process::Command;

        let directory = tempfile::tempdir()?;
        let path = directory.path().join("node_signing.key");
        load_or_create(&path, || "test-key-material".to_owned(), true)?;
        let result = Command::new("icacls").arg(&path).output()?;
        assert!(result.status.success());
        let acl = String::from_utf8(result.stdout)?;
        assert!(acl.contains("(F)"));
        assert!(!acl.contains("(I)"));
        assert!(!acl.contains("Everyone"));
        assert!(!acl.contains("Authenticated Users"));
        assert!(!acl.contains("BUILTIN\\Users"));
        Ok(())
    }
}

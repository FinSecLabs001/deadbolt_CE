use std::{fs, path::Path};

use sha2::{Digest, Sha256};

pub const PACK_NAMES: [&str; 3] = ["default", "owasp-mcp-starter", "read-only-local"];

pub fn pack_policy(name: &str) -> Option<&'static str> {
    match name {
        "default" => Some(DEFAULT_PACK),
        "owasp-mcp-starter" => Some(OWASP_MCP_STARTER),
        "read-only-local" => Some(READONLY_LOCAL),
        _ => None,
    }
}

pub fn generate(out_dir: &Path, name: &str, force: bool) -> Result<Vec<(String, String)>, String> {
    if !PACK_NAMES.contains(&name) {
        return Err(format!(
            "unknown pack {name:?}; expected one of {}",
            PACK_NAMES.join(", ")
        ));
    }

    let policy = pack_policy(name).ok_or_else(|| "pack template unavailable".to_owned())?;
    deadbolt_compiler::compile_yaml(policy)
        .map_err(|error| format!("built-in pack failed policy validation: {error}"))?;

    fs::create_dir_all(out_dir).map_err(|error| {
        format!(
            "could not create output directory {}: {error}",
            out_dir.display()
        )
    })?;

    let policy_path = out_dir.join("deadbolt.policy.yaml");
    let config_path = out_dir.join("deadbolt.toml");
    if !force {
        for path in [&policy_path, &config_path] {
            if path.exists() {
                return Err(format!(
                    "refusing to overwrite existing file {}; use --force",
                    path.display()
                ));
            }
        }
    }

    let config = pack_config(name);
    let policy_temp = out_dir.join(".deadbolt.policy.yaml.tmp");
    let config_temp = out_dir.join(".deadbolt.toml.tmp");
    let old_policy = fs::read(&policy_path).ok();
    let old_config = fs::read(&config_path).ok();
    fs::write(&policy_temp, policy)
        .map_err(|error| format!("could not stage {}: {error}", policy_temp.display()))?;
    fs::write(&config_temp, config).map_err(|error| {
        let _ = fs::remove_file(&policy_temp);
        format!("could not stage {}: {error}", config_temp.display())
    })?;

    for path in [&policy_temp, &config_temp] {
        if !path.is_file() {
            let _ = fs::remove_file(&policy_temp);
            let _ = fs::remove_file(&config_temp);
            return Err(format!(
                "pack staging validation failed for {}",
                path.display()
            ));
        }
    }

    if force {
        let _ = fs::remove_file(&policy_path);
        let _ = fs::remove_file(&config_path);
    }
    if let Err(error) = fs::rename(&policy_temp, &policy_path) {
        let _ = fs::remove_file(&policy_temp);
        let _ = fs::remove_file(&config_temp);
        return Err(format!(
            "could not write {}: {error}",
            policy_path.display()
        ));
    }
    if let Err(error) = fs::rename(&config_temp, &config_path) {
        let _ = fs::remove_file(&policy_path);
        if let Some(old) = old_policy {
            let _ = fs::write(&policy_path, old);
        }
        let _ = fs::remove_file(&config_temp);
        if let Some(old) = old_config {
            let _ = fs::write(&config_path, old);
        }
        return Err(format!(
            "could not write {}: {error}",
            config_path.display()
        ));
    }

    Ok(vec![
        (
            policy_path.display().to_string(),
            hex::encode(Sha256::digest(policy.as_bytes())),
        ),
        (
            config_path.display().to_string(),
            hex::encode(Sha256::digest(config.as_bytes())),
        ),
    ])
}

fn pack_config(name: &str) -> &'static str {
    match name {
        "default" => DEFAULT_CONFIG,
        "owasp-mcp-starter" => OWASP_STARTER_CONFIG,
        "read-only-local" => READ_ONLY_LOCAL_CONFIG,
        _ => "",
    }
}

const DEFAULT_PACK: &str = r#"# Starter: default
# Review and narrow tools/arguments before deployment.
apiVersion: deadbolt.io/v1alpha1
kind: AgentPolicy
metadata:
  name: default
  version: "1.0.0"
spec:
  defaultAction: deny
  responseScanner:
    enabled: true
    action: redact_and_forward
  metadataHygiene:
    strict: true
  circuitBreaker:
    windowSeconds: 60
    maxCallsPerWindow: 120
    maxMutationsPerWindow: 30
    maxRequestBytes: 1048576
    maxResponseBytes: 1048576
    maxSessionEgressBytes: 10485760
    cooldownSeconds: 30
  tools:
    - name: read_file
      protocol: mcp
      argumentConstraints:
        path:
          regex: "^safe/"
"#;

const OWASP_MCP_STARTER: &str = r#"# Starter: owasp-mcp-starter
# MCP supply-chain metadata hygiene and response secret redaction are enabled.
apiVersion: deadbolt.io/v1alpha1
kind: AgentPolicy
metadata:
  name: owasp-mcp-starter
  version: "1.0.0"
spec:
  defaultAction: deny
  responseScanner:
    enabled: true
    action: redact_and_forward
  metadataHygiene:
    strict: true
  circuitBreaker:
    windowSeconds: 60
    maxCallsPerWindow: 120
    maxMutationsPerWindow: 30
    maxRequestBytes: 1048576
    maxResponseBytes: 1048576
    maxSessionEgressBytes: 10485760
    cooldownSeconds: 30
  tools:
    - name: read_file
      protocol: mcp
      argumentConstraints:
        path:
          prefix: "safe/"
    - name: search
      protocol: mcp
      argumentConstraints:
        query:
          min: 1
"#;

const READONLY_LOCAL: &str = r#"# Starter: read-only-local
# Only GET/HEAD to the local API allowlist. Private upstream IPs are denied.
apiVersion: deadbolt.io/v1alpha1
kind: AgentPolicy
metadata:
  name: read-only-local
  version: "1.0.0"
spec:
  defaultAction: deny
  responseScanner:
    enabled: true
    action: redact_and_forward
  metadataHygiene:
    strict: true
  circuitBreaker:
    windowSeconds: 60
    maxCallsPerWindow: 60
    maxMutationsPerWindow: 0
    maxRequestBytes: 262144
    maxResponseBytes: 1048576
    maxSessionEgressBytes: 8388608
    cooldownSeconds: 30
  tools:
    - name: http_read
      protocol: http
      httpRules:
        methods:
          - GET
          - HEAD
        urlPattern: "^/api/"
        argumentConstraints:
          host:
            domain_allowlist:
              - "api.example.invalid"
"#;

const DEFAULT_CONFIG: &str = r#"# Default starter configuration
policy_path = "deadbolt.policy.yaml"
audit_log_path = "deadbolt-audit.jsonl"
enforcement_mode = "enforce"
allowed_env_prefixes = ["DEADBOLT_"]
mcp_secret_names = []
allowed_roots = ["safe"]
strict_metadata_hygiene = true

[circuit_breaker]
window_seconds = 60
max_calls_per_window = 120
max_mutations_per_window = 30
max_request_bytes = 1048576
max_response_bytes = 1048576
max_session_egress_bytes = 10485760
cooldown_seconds = 30
"#;

const OWASP_STARTER_CONFIG: &str = r#"# OWASP MCP starter configuration
# Keep MCP secrets under this allowlisted environment-prefix namespace.
policy_path = "deadbolt.policy.yaml"
audit_log_path = "deadbolt-audit.jsonl"
enforcement_mode = "enforce"
allowed_env_prefixes = ["DEADBOLT_"]
mcp_secret_names = []
allowed_roots = ["."]
strict_metadata_hygiene = true

[circuit_breaker]
window_seconds = 60
max_calls_per_window = 120
max_mutations_per_window = 30
max_request_bytes = 1048576
max_response_bytes = 1048576
max_session_egress_bytes = 10485760
cooldown_seconds = 30
"#;

const READ_ONLY_LOCAL_CONFIG: &str = r#"# Read-only local API configuration
# Private, loopback, link-local, and cloud metadata addresses remain denied.
policy_path = "deadbolt.policy.yaml"
audit_log_path = "deadbolt-audit.jsonl"
enforcement_mode = "enforce"
allowed_env_prefixes = ["DEADBOLT_"]
mcp_secret_names = []
strict_metadata_hygiene = true

[http_proxy]
bind_address = "127.0.0.1:8080"
upstream_url = "https://api.example.invalid"
max_body_bytes = 1048576
upstream_secret_name = "DEADBOLT_UPSTREAM_TOKEN"
outbound_secret_header = "authorization"
outbound_secret_prefix = "Bearer "
allowed_private_hosts = []

[circuit_breaker]
window_seconds = 60
max_calls_per_window = 60
max_mutations_per_window = 0
max_request_bytes = 262144
max_response_bytes = 1048576
max_session_egress_bytes = 8388608
cooldown_seconds = 30
"#;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::AppConfig;
    use figment::{
        Figment,
        providers::{Format, Toml},
    };
    use tempfile::tempdir;

    #[test]
    fn every_pack_compiles_and_fail_closed_defaults() -> Result<(), Box<dyn std::error::Error>> {
        for name in PACK_NAMES {
            let policy = pack_policy(name).ok_or("missing pack")?;
            let rego = deadbolt_compiler::compile_yaml(policy)?;
            assert!(rego.contains("default allow := false"));
            let dir = tempdir()?;
            let files = generate(dir.path(), name, false)?;
            assert_eq!(files.len(), 2);
        }
        Ok(())
    }

    #[test]
    fn refuse_overwrite_without_force() -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempdir()?;
        generate(dir.path(), "owasp-mcp-starter", false)?;
        assert!(generate(dir.path(), "owasp-mcp-starter", false).is_err());
        generate(dir.path(), "owasp-mcp-starter", true)?;
        Ok(())
    }

    #[test]
    fn unknown_pack_and_output_errors_are_explicit() -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempdir()?;
        assert!(generate(dir.path(), "not-a-pack", false).is_err());
        let file = dir.path().join("not-a-directory");
        fs::write(&file, b"x")?;
        assert!(generate(&file, "default", false).is_err());
        Ok(())
    }

    #[test]
    fn every_example_yaml_compiles() -> Result<(), Box<dyn std::error::Error>> {
        let examples = Path::new(env!("CARGO_MANIFEST_DIR")).join("../examples");
        for entry in fs::read_dir(examples)? {
            let path = entry?.path();
            let extension = path.extension().and_then(|extension| extension.to_str());
            if extension == Some("yaml") {
                let yaml = fs::read_to_string(&path)?;
                if yaml.contains("apiVersion: deadbolt.io/v1alpha1") {
                    deadbolt_compiler::compile_yaml(&yaml)
                        .map_err(|error| std::io::Error::other(format!("{path:?}: {error}")))?;
                }
            }
            if extension == Some("toml") {
                let text = fs::read_to_string(&path)?;
                let _: AppConfig = Figment::new()
                    .merge(Toml::string(&text))
                    .extract()
                    .map_err(|error| std::io::Error::other(format!("{path:?}: {error}")))?;
            }
            if path.file_name().and_then(|name| name.to_str()) == Some("mcp-claude-desktop.json") {
                let _: serde_json::Value = serde_json::from_slice(&fs::read(&path)?)?;
            }
            if path.file_name().and_then(|name| name.to_str()) == Some("mcp-claude-desktop.yaml") {
                let _: serde_yaml::Value = serde_yaml::from_slice(&fs::read(&path)?)?;
            }
        }
        Ok(())
    }
}

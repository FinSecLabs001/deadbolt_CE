//! Read-only, local discovery. Observations are incomplete and are not authorization decisions.

use std::{
    collections::{BTreeMap, BTreeSet},
    env, fs,
    io::{self, Read},
    path::{Path, PathBuf},
};

use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::{DeadboltError, NodeSigner};

const MAX_SOURCE_BYTES: u64 = 4 * 1024 * 1024;

/// A canonical, inventory-safe description of one discovery finding.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ScanFinding {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub executable_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub script_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub model_host: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mcp_server_name: Option<String>,
}

/// Backward-compatible name for an inventory finding record.
pub type ScanRecord = ScanFinding;

/// Locations examined by the scanner. All paths are read-only inputs.
#[derive(Clone, Debug)]
pub struct ScanPaths {
    pub home: Option<PathBuf>,
    pub config_home: Option<PathBuf>,
    pub appdata: Option<PathBuf>,
    pub workspace: PathBuf,
    pub proc_root: PathBuf,
}

impl ScanPaths {
    pub fn from_environment() -> io::Result<Self> {
        let home = env::var_os("HOME")
            .or_else(|| env::var_os("USERPROFILE"))
            .map(PathBuf::from);
        Ok(Self {
            config_home: env::var_os("XDG_CONFIG_HOME")
                .map(PathBuf::from)
                .or_else(|| home.as_ref().map(|path| path.join(".config"))),
            appdata: env::var_os("APPDATA").map(PathBuf::from),
            home,
            workspace: env::current_dir()?,
            proc_root: PathBuf::from("/proc"),
        })
    }
}

/// Scans accessible sources and returns sorted, newline-terminated canonical JSON records.
pub fn scan(paths: &ScanPaths) -> Result<Vec<u8>, DeadboltError> {
    let mut records = Vec::new();
    let mut sources = vec![
        (
            "cursor_workspace",
            Some(paths.workspace.join(".cursor/mcp.json")),
        ),
        (
            "vscode_workspace_mcp",
            Some(paths.workspace.join(".vscode/mcp.json")),
        ),
        (
            "vscode_workspace_settings",
            Some(paths.workspace.join(".vscode/settings.json")),
        ),
    ];
    sources.extend([
        (
            "cursor_user",
            paths.home.as_ref().map(|p| p.join(".cursor/mcp.json")),
        ),
        (
            "claude_macos",
            paths
                .home
                .as_ref()
                .map(|p| p.join("Library/Application Support/Claude/claude_desktop_config.json")),
        ),
        (
            "claude_config",
            paths
                .config_home
                .as_ref()
                .map(|p| p.join("Claude/claude_desktop_config.json")),
        ),
        (
            "claude_appdata",
            paths
                .appdata
                .as_ref()
                .map(|p| p.join("Claude/claude_desktop_config.json")),
        ),
        (
            "vscode_config",
            paths
                .config_home
                .as_ref()
                .map(|p| p.join("Code/User/settings.json")),
        ),
        (
            "vscode_appdata",
            paths
                .appdata
                .as_ref()
                .map(|p| p.join("Code/User/settings.json")),
        ),
        (
            "vscode_user_mcp",
            paths
                .config_home
                .as_ref()
                .map(|p| p.join("Code/User/mcp.json")),
        ),
        (
            "vscode_appdata_mcp",
            paths.appdata.as_ref().map(|p| p.join("Code/User/mcp.json")),
        ),
        (
            "vscode_macos",
            paths
                .home
                .as_ref()
                .map(|p| p.join("Library/Application Support/Code/User/settings.json")),
        ),
        (
            "vscode_macos_mcp",
            paths
                .home
                .as_ref()
                .map(|p| p.join("Library/Application Support/Code/User/mcp.json")),
        ),
    ]);
    for (name, path) in sources {
        scan_config(name, path.as_deref(), &mut records);
    }
    scan_processes(&paths.proc_root, &mut records);
    records.push(json!({
        "type": "warning",
        "status": "partial_visibility",
        "reason": "system_wide_process_and_socket_attribution_may_require_privileges_or_bpf"
    }));
    let mut lines = records
        .into_iter()
        .map(|record| serde_json::to_string(&record).map_err(invalid))
        .collect::<Result<Vec<_>, _>>()?;
    lines.sort_unstable();
    let mut output = lines.join("\n").into_bytes();
    output.push(b'\n');
    Ok(output)
}

fn scan_config(source: &str, path: Option<&Path>, records: &mut Vec<Value>) {
    let Some(path) = path else {
        records.push(source_status(source, "unavailable"));
        return;
    };
    let bytes = match read_bounded(path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            records.push(source_status(source, "not_present"));
            return;
        }
        Err(_) => {
            records.push(source_status(source, "partial_visibility"));
            return;
        }
    };
    let document = match parse_jsonc(&bytes) {
        Ok(value) if value.is_object() => value,
        Ok(_) | Err(_) => {
            records.push(source_status(source, "malformed"));
            return;
        }
    };
    records.push(source_status(source, "observed"));
    let servers = document
        .get("mcpServers")
        .or_else(|| document.pointer("/mcp/servers"))
        .or_else(|| document.get("mcp.servers"))
        .or_else(|| document.get("servers"));
    if let Some(servers) = servers.and_then(Value::as_object) {
        for (name, server) in servers {
            let transport = if server.get("command").is_some() {
                "stdio"
            } else if server.get("url").is_some() {
                "network"
            } else {
                "unknown"
            };
            let executable_path = server
                .get("command")
                .and_then(Value::as_str)
                .and_then(|command| resolve_executable(command, path));
            let script_path = server
                .get("args")
                .and_then(Value::as_array)
                .and_then(|args| find_target_script(args, path, executable_path.as_deref()));
            let sha256 = script_path
                .as_deref()
                .and_then(hash_normalized_path)
                .or_else(|| executable_path.as_deref().and_then(hash_normalized_path));
            let model_host = server
                .get("url")
                .and_then(Value::as_str)
                .and_then(normalize_model_host);
            records.push(json!({
                "type": "mcp_server",
                "source": source,
                "server_id_sha256": digest(name.as_bytes()),
                "transport": transport,
                "argument_count": server.get("args").and_then(Value::as_array).map(Vec::len),
                "environment_variable_count": server.get("env").and_then(Value::as_object).map(|v| v.len()),
                "executable_path": executable_path,
                "script_path": script_path,
                "sha256": sha256,
                "model_host": model_host,
                "mcp_server_name": name
            }));
        }
    } else if servers.is_some() {
        records.push(source_status(source, "malformed"));
    }
}

fn source_status(source: &str, status: &str) -> Value {
    json!({ "type": "source", "source": source, "status": status })
}

fn read_bounded(path: &Path) -> io::Result<Vec<u8>> {
    if !fs::metadata(path)?.is_file() {
        return Err(io::Error::other("source is not a regular file"));
    }
    let file = fs::File::open(path)?;
    if !file.metadata()?.is_file() {
        return Err(io::Error::other("source is not a regular file"));
    }
    let mut bytes = Vec::new();
    file.take(MAX_SOURCE_BYTES + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_SOURCE_BYTES {
        return Err(io::Error::other("source exceeds size limit"));
    }
    Ok(bytes)
}

fn parse_jsonc(input: &[u8]) -> Result<Value, serde_json::Error> {
    let mut output = Vec::with_capacity(input.len());
    let mut index = 0;
    let mut in_string = false;
    let mut escaped = false;
    while index < input.len() {
        let byte = input[index];
        if in_string {
            output.push(byte);
            if escaped {
                escaped = false;
            } else if byte == b'\\' {
                escaped = true;
            } else if byte == b'"' {
                in_string = false;
            }
            index += 1;
        } else if byte == b'"' {
            in_string = true;
            output.push(byte);
            index += 1;
        } else if input.get(index..index + 2) == Some(b"//") {
            index += 2;
            while index < input.len() && input[index] != b'\n' {
                index += 1;
            }
            output.push(b' ');
        } else if input.get(index..index + 2) == Some(b"/*") {
            index += 2;
            while index + 1 < input.len() && &input[index..index + 2] != b"*/" {
                index += 1;
            }
            if index + 1 >= input.len() {
                return serde_json::from_slice(input);
            }
            index += 2;
            output.push(b' ');
        } else {
            output.push(byte);
            index += 1;
        }
    }
    let mut normalized = Vec::with_capacity(output.len());
    let mut in_string = false;
    let mut escaped = false;
    for (index, &byte) in output.iter().enumerate() {
        if in_string {
            if escaped {
                escaped = false;
            } else if byte == b'\\' {
                escaped = true;
            } else if byte == b'"' {
                in_string = false;
            }
        } else if byte == b'"' {
            in_string = true;
        } else if byte == b','
            && output[index + 1..]
                .iter()
                .find(|byte| !byte.is_ascii_whitespace())
                .is_some_and(|byte| matches!(byte, b'}' | b']'))
        {
            continue;
        }
        normalized.push(byte);
    }
    serde_json::from_slice(&normalized)
}

fn scan_processes(root: &Path, records: &mut Vec<Value>) {
    let entries = match fs::read_dir(root) {
        Ok(entries) => entries,
        Err(_) => {
            records.push(source_status("proc", "partial_visibility"));
            return;
        }
    };
    let mut pids = BTreeSet::new();
    for entry in entries {
        match entry {
            Ok(entry) => {
                if let Some(pid) = entry
                    .file_name()
                    .to_str()
                    .and_then(|name| name.parse::<u32>().ok())
                {
                    pids.insert(pid);
                }
            }
            Err(_) => records.push(source_status("proc", "partial_visibility")),
        }
    }
    records.push(source_status("proc", "observed"));
    let mut partial = false;
    for pid in pids {
        let path = root.join(pid.to_string());
        let comm = match read_bounded(&path.join("comm")) {
            Ok(comm) => comm,
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            Err(_) => {
                partial = true;
                continue;
            }
        };
        let Some(classification) = classify_process(&comm) else {
            continue;
        };
        let executable_path = fs::read_link(path.join("exe"))
            .ok()
            .and_then(normalize_resolved_path);
        let script_path = read_bounded(&path.join("cmdline"))
            .ok()
            .and_then(|cmdline| find_process_script(&cmdline, executable_path.as_deref(), root));
        let sha256 = script_path
            .as_deref()
            .and_then(hash_normalized_path)
            .or_else(|| executable_path.as_deref().and_then(hash_normalized_path));
        records.push(json!({
            "type": "process",
            "pid": pid,
            "classification": classification,
            "classification_basis": "inferred_from_process_name",
            "executable_path": executable_path,
            "script_path": script_path,
            "sha256": sha256,
            "model_host": null,
            "mcp_server_name": null
        }));
        if scan_sockets(&path, pid, records).is_err() {
            partial = true;
        }
    }
    if partial {
        records.push(source_status(
            "proc_processes_or_sockets",
            "partial_visibility",
        ));
    }
}

fn classify_process(comm: &[u8]) -> Option<&'static str> {
    let name = std::str::from_utf8(comm).ok()?.trim().to_ascii_lowercase();
    match name.as_str() {
        "claude" | "claude.exe" => Some("claude"),
        "cursor" | "cursor.exe" => Some("cursor"),
        "code" | "code.exe" => Some("vscode"),
        "ollama" | "ollama.exe" => Some("ollama"),
        "copilot" | "copilot.exe" => Some("copilot"),
        _ => None,
    }
}

fn scan_sockets(path: &Path, pid: u32, records: &mut Vec<Value>) -> io::Result<()> {
    let mut inodes = BTreeSet::new();
    for fd in fs::read_dir(path.join("fd"))? {
        let target = match fs::read_link(fd?.path()) {
            Ok(target) => target,
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            Err(error) => return Err(error),
        };
        if let Some(inode) = target
            .to_str()
            .and_then(|s| s.strip_prefix("socket:["))
            .and_then(|s| s.strip_suffix(']'))
        {
            inodes.insert(inode.to_owned());
        }
    }
    scan_socket_tables(path, pid, &inodes, records)
}

fn scan_socket_tables(
    path: &Path,
    pid: u32,
    inodes: &BTreeSet<String>,
    records: &mut Vec<Value>,
) -> io::Result<()> {
    for (name, protocol) in [("tcp", "tcp"), ("tcp6", "tcp6"), ("unix", "unix")] {
        let bytes = match read_bounded(&path.join("net").join(name)) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == io::ErrorKind::NotFound && name != "tcp" => continue,
            Err(error) => return Err(error),
        };
        let text = std::str::from_utf8(&bytes).map_err(io::Error::other)?;
        for (inode, endpoint) in socket_rows(text, protocol) {
            if inodes.contains(&inode) {
                records.push(json!({
                    "type": "socket",
                    "pid": pid,
                    "protocol": protocol,
                    "endpoint_sha256": digest(endpoint.as_bytes()),
                    "classification_basis": "observed_socket_of_inferred_process"
                }));
            }
        }
    }
    Ok(())
}

fn socket_rows(text: &str, protocol: &str) -> BTreeMap<String, String> {
    let mut rows = BTreeMap::new();
    for line in text.lines().skip(1) {
        let fields: Vec<_> = line.split_whitespace().collect();
        if protocol == "unix" {
            if fields.len() >= 7 && fields[5] == "03" {
                rows.insert(
                    fields[6].to_owned(),
                    fields.get(7).unwrap_or(&"").to_string(),
                );
            }
        } else if fields.len() >= 10 && fields[3] == "01" {
            rows.insert(fields[9].to_owned(), fields[2].to_owned());
        }
    }
    rows
}

fn digest(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn normalize_model_host(url: &str) -> Option<String> {
    let authority = url
        .split_once("://")
        .map(|(_, rest)| rest)
        .unwrap_or(url)
        .split(['/', '?', '#'])
        .next()?;
    let authority = authority
        .rsplit_once('@')
        .map(|(_, host)| host)
        .unwrap_or(authority);
    let host = if authority.starts_with('[') {
        authority
            .split_once(']')
            .map(|(host, _)| &host[1..])
            .unwrap_or(authority)
            .to_owned()
    } else if authority.matches(':').count() == 1 {
        authority
            .split_once(':')
            .map(|(host, _)| host)
            .unwrap_or(authority)
            .to_owned()
    } else {
        authority.to_owned()
    };
    if host.is_empty() {
        None
    } else {
        Some(host.to_ascii_lowercase())
    }
}

fn normalize_resolved_path(path: PathBuf) -> Option<String> {
    let text = path.to_string_lossy();
    let text = text.strip_suffix(" (deleted)").unwrap_or(&text);
    let path = PathBuf::from(text);
    let normalized = if path.is_absolute() {
        fs::canonicalize(&path).unwrap_or(path)
    } else {
        fs::canonicalize(&path).ok()?
    };
    normalized
        .is_file()
        .then(|| normalized.to_string_lossy().into_owned())
}

fn resolve_executable(command: &str, config_path: &Path) -> Option<String> {
    if command.is_empty() {
        return None;
    }
    let command_path = Path::new(command);
    if command_path.is_absolute() || command.contains('/') || command.contains('\\') {
        let candidate = if command_path.is_absolute() {
            command_path.to_owned()
        } else {
            config_path
                .parent()
                .unwrap_or(Path::new("."))
                .join(command_path)
        };
        return normalize_resolved_path(candidate);
    }
    env::var_os("PATH").and_then(|paths| {
        env::split_paths(&paths).find_map(|dir| normalize_resolved_path(dir.join(command_path)))
    })
}

fn find_target_script(
    args: &[Value],
    config_path: &Path,
    executable_path: Option<&str>,
) -> Option<String> {
    let base = config_path.parent().unwrap_or(Path::new("."));
    args.iter()
        .filter_map(Value::as_str)
        .filter_map(|arg| normalize_script_candidate(base.join(arg), executable_path))
        .next()
}

fn find_process_script(
    cmdline: &[u8],
    executable_path: Option<&str>,
    proc_root: &Path,
) -> Option<String> {
    let mut executable_seen = false;
    for argument in cmdline
        .split(|byte| *byte == 0)
        .filter(|part| !part.is_empty())
    {
        let text = String::from_utf8(argument.to_vec()).ok()?;
        if !executable_seen {
            executable_seen = true;
            continue;
        }
        let candidate = PathBuf::from(text);
        if let Some(path) = normalize_script_candidate(candidate, executable_path) {
            return Some(path);
        }
    }
    let _ = proc_root;
    None
}

fn normalize_script_candidate(path: PathBuf, executable_path: Option<&str>) -> Option<String> {
    if executable_path.is_some_and(|executable| Path::new(executable) == path) {
        return None;
    }
    let normalized = fs::canonicalize(path).ok()?;
    if normalized.is_file() {
        Some(normalized.to_string_lossy().into_owned())
    } else {
        None
    }
}

fn hash_normalized_path(path: &str) -> Option<String> {
    let mut file = fs::File::open(path).ok()?;
    let mut hasher = Sha256::new();
    let mut buffer = [0u8; 8192];
    loop {
        let read = file.read(&mut buffer).ok()?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    Some(hex::encode(hasher.finalize()))
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct InventorySigner {
    #[serde(rename = "type")]
    record_type: String,
    node_id: String,
    public_key: String,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct InventorySignature {
    #[serde(rename = "type")]
    record_type: String,
    algorithm: String,
    signature: String,
}

/// Appends a detached signature record over the exact preceding JSONL bytes.
pub fn sign_inventory(inventory: &[u8], signer: &NodeSigner) -> Result<Vec<u8>, DeadboltError> {
    if !inventory.ends_with(b"\n") {
        return Err(invalid("inventory is not newline terminated"));
    }
    let signer_record = InventorySigner {
        record_type: "signer".to_owned(),
        node_id: signer.node_id().to_owned(),
        public_key: hex::encode(signer.public_key().to_bytes()),
    };
    let mut result = inventory.to_vec();
    result.extend(serde_json::to_vec(&signer_record).map_err(invalid)?);
    result.push(b'\n');
    let signature = InventorySignature {
        record_type: "signature".to_owned(),
        algorithm: "ed25519".to_owned(),
        signature: hex::encode(signer.sign_inventory(&result).to_bytes()),
    };
    result.extend(serde_json::to_vec(&signature).map_err(invalid)?);
    result.push(b'\n');
    Ok(result)
}

/// Produces a deny-by-default draft; it never applies a policy or starts a process.
pub fn draft_policy(inventory: &[u8]) -> Result<String, DeadboltError> {
    let mut servers = 0usize;
    for line in inventory
        .split(|byte| *byte == b'\n')
        .filter(|line| !line.is_empty())
    {
        let value: Value = serde_json::from_slice(line).map_err(invalid)?;
        if value.get("type").and_then(Value::as_str) == Some("mcp_server") {
            servers += 1;
        }
    }
    Ok(format!(
        "# DRAFT: review before use; no rules are automatically authorized.\n\
         # inventory_sha256: {}\n\
         # observed_mcp_servers: {servers}\n\
         apiVersion: deadbolt.io/v1alpha1\n\
         kind: AgentPolicy\n\
         metadata:\n  name: shadow-discovery-draft\n  version: \"0.1.0\"\n\
         spec:\n  defaultAction: deny\n  tools: []\n",
        digest(inventory)
    ))
}

/// Verifies a signed inventory against a separately supplied trusted public key.
pub fn verify_inventory(
    inventory: &[u8],
    trusted_key: &VerifyingKey,
) -> Result<String, DeadboltError> {
    let without_last_newline = inventory
        .strip_suffix(b"\n")
        .ok_or_else(|| invalid("inventory is not newline terminated"))?;
    let split = without_last_newline
        .iter()
        .rposition(|byte| *byte == b'\n')
        .ok_or_else(|| invalid("inventory signature is missing"))?;
    let payload = &inventory[..=split];
    let mut signer = None;
    for line in payload
        .split(|byte| *byte == b'\n')
        .filter(|line| !line.is_empty())
    {
        let value: Value = serde_json::from_slice(line).map_err(invalid)?;
        if value.get("type").and_then(Value::as_str) == Some("signature") {
            return Err(invalid("unexpected signature record"));
        }
        if value.get("type").and_then(Value::as_str) == Some("signer") {
            if signer.is_some() {
                return Err(invalid("duplicate signer record"));
            }
            signer = Some(serde_json::from_value::<InventorySigner>(value).map_err(invalid)?);
        }
    }
    let signer = signer.ok_or_else(|| invalid("inventory signer record is missing"))?;
    let signature: InventorySignature =
        serde_json::from_slice(&without_last_newline[split + 1..]).map_err(invalid)?;
    if signature.record_type != "signature"
        || signature.algorithm != "ed25519"
        || signer.public_key != hex::encode(trusted_key.to_bytes())
        || signer.node_id.trim().is_empty()
    {
        return Err(invalid("inventory signature metadata is invalid"));
    }
    let bytes = hex::decode(signature.signature).map_err(invalid)?;
    let signature_bytes: [u8; 64] = bytes
        .try_into()
        .map_err(|_| invalid("invalid signature length"))?;
    trusted_key
        .verify(payload, &Signature::from_bytes(&signature_bytes))
        .map_err(invalid)?;
    Ok(signer.node_id)
}

fn invalid(error: impl std::fmt::Display) -> DeadboltError {
    DeadboltError::SignatureVerification(error.to_string())
}

#[cfg(test)]
mod tests {
    use std::{collections::BTreeSet, fs};

    use super::{parse_jsonc, scan_socket_tables, socket_rows};

    #[test]
    fn parses_jsonc_without_rewriting_strings() -> Result<(), Box<dyn std::error::Error>> {
        let value = parse_jsonc(
            br#"{"url":"https://host/*x*/","items":[1,2,],// comment
            "escaped":"\\\"",}"#,
        )?;
        assert_eq!(value["url"], "https://host/*x*/");
        assert_eq!(value["items"], serde_json::json!([1, 2]));
        assert!(parse_jsonc(br#"{"a":1,/* unclosed"#).is_err());
        Ok(())
    }

    #[test]
    fn selects_only_connected_socket_rows() {
        let tcp =
            "header\n0: 00000000:0000 0100007F:01BB 01 0 0 0 0 0 123\n1: 0 0 0A 0 0 0 0 0 456\n";
        assert_eq!(
            socket_rows(tcp, "tcp").get("123").map(String::as_str),
            Some("0100007F:01BB")
        );
        assert_eq!(socket_rows(tcp, "tcp").len(), 1);
        let unix =
            "header\n0: 0 0 0 0001 03 789 /tmp/private\n1: 0 0 0 0001 01 456 /tmp/listener\n";
        assert_eq!(
            socket_rows(unix, "unix").get("789").map(String::as_str),
            Some("/tmp/private")
        );
        assert_eq!(socket_rows(unix, "unix").len(), 1);
    }

    #[test]
    fn scans_socket_tables_from_disk_without_emitting_endpoints()
    -> Result<(), Box<dyn std::error::Error>> {
        let directory = tempfile::tempdir()?;
        let net = directory.path().join("net");
        fs::create_dir(&net)?;
        fs::write(
            net.join("tcp"),
            "header\n0: 00000000:0000 0100007F:01BB 01 0 0 0 0 0 123\n",
        )?;
        fs::write(net.join("tcp6"), "header\n")?;
        fs::write(
            net.join("unix"),
            "header\n0: 0 0 0 0001 03 789 /private/socket\n",
        )?;
        let mut records = Vec::new();
        scan_socket_tables(
            directory.path(),
            111,
            &BTreeSet::from(["123".to_owned(), "789".to_owned()]),
            &mut records,
        )?;
        assert_eq!(records.len(), 2);
        assert_eq!(records[0]["protocol"], "tcp");
        assert_eq!(records[1]["protocol"], "unix");
        let output = serde_json::to_string(&records)?;
        assert!(!output.contains("0100007F"));
        assert!(!output.contains("/private/socket"));
        Ok(())
    }
}

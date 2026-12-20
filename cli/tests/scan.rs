use std::{fs, path::Path, process::Command};

use deadbolt_core::discovery::verify_inventory;
use ed25519_dalek::SigningKey;
use serde_json::Value;
use sha2::{Digest, Sha256};

fn write(path: &Path, contents: &str) -> Result<(), Box<dyn std::error::Error>> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(path, contents)?;
    Ok(())
}

fn scan_command(root: &Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_deadbolt"));
    command
        .current_dir(root)
        .env("HOME", root.join("home"))
        .env("USERPROFILE", root.join("home"))
        .env("XDG_CONFIG_HOME", root.join("config"))
        .env("APPDATA", root.join("appdata"))
        .arg("scan")
        .arg("--proc-root")
        .arg(root.join("proc"));
    command
}

#[test]
fn scans_redacted_fixtures_signs_and_verifies_on_disk() -> Result<(), Box<dyn std::error::Error>> {
    let directory = tempfile::tempdir()?;
    let root = directory.path();
    let claude = root.join("appdata/Claude/claude_desktop_config.json");
    let cursor = root.join(".cursor/mcp.json");
    let vscode = root.join(".vscode/settings.json");
    let executable = root.join("fixtures/node.exe");
    let script = root.join("fixtures/database-server.js");
    write(&executable, "fixture executable")?;
    write(&script, "console.log('fixture server');")?;
    write(
        &claude,
        &serde_json::to_string(&serde_json::json!({
            "mcpServers": {
                "database": {
                    "command": executable.to_string_lossy(),
                    "args": [script.to_string_lossy(), "password-value"],
                    "env": {"TOKEN": "secret-value"}
                }
            }
        }))?,
    )?;
    write(
        &cursor,
        r#"{"mcpServers":{"search":{"url":"https://example.test/?token=credential-value"}}}"#,
    )?;
    write(
        &vscode,
        r#"{
          // VS Code settings allow comments and trailing commas.
          "mcp": {"servers":{"agent":{"command":"npx","args":["api-key-value"],},},},
        }"#,
    )?;
    write(&root.join("proc/111/comm"), "claude\n")?;
    fs::create_dir_all(root.join("proc/111/fd"))?;
    write(&root.join("proc/111/net/tcp"), "header\n")?;
    write(&root.join("proc/111/net/tcp6"), "header\n")?;
    write(&root.join("proc/111/net/unix"), "header\n")?;
    fs::create_dir_all(root.join("proc/112/comm"))?;
    let key = SigningKey::from_bytes(&[7; 32]);
    let config = root.join("sign.toml");
    write(
        &config,
        &format!(
            "[node]\nnode_id = \"test-node\"\nsigning_key_hex = \"{}\"\n",
            hex::encode(key.to_bytes())
        ),
    )?;
    let unsigned = root.join("inventory.jsonl");
    let second = root.join("second.jsonl");
    let signed = root.join("signed.jsonl");
    let draft = root.join("draft.yaml");
    for path in [&unsigned, &second] {
        let output = scan_command(root).arg("--out").arg(path).output()?;
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(output.stdout.is_empty());
    }
    let inventory = fs::read(&unsigned)?;
    assert_eq!(inventory, fs::read(&second)?);
    let lines: Vec<Value> = inventory
        .split(|byte| *byte == b'\n')
        .filter(|line| !line.is_empty())
        .map(serde_json::from_slice)
        .collect::<Result<_, _>>()?;
    let servers: Vec<_> = lines
        .iter()
        .filter(|line| line["type"] == "mcp_server")
        .collect();
    assert_eq!(servers.len(), 3);
    for source in [
        "claude_appdata",
        "cursor_workspace",
        "vscode_workspace_settings",
    ] {
        assert!(servers.iter().any(|server| server["source"] == source));
    }
    let database = servers
        .iter()
        .find(|server| server["mcp_server_name"] == "database")
        .ok_or("database MCP server missing")?;
    let expected_executable = executable.canonicalize()?.to_string_lossy().into_owned();
    let expected_script = script.canonicalize()?.to_string_lossy().into_owned();
    let expected_sha = hex::encode(Sha256::digest(fs::read(&script)?));
    assert_eq!(database["executable_path"], expected_executable);
    assert_eq!(database["script_path"], expected_script);
    assert_eq!(database["sha256"], expected_sha);
    assert_eq!(database["model_host"], Value::Null);
    assert_eq!(database["mcp_server_name"], "database");

    let search = servers
        .iter()
        .find(|server| server["mcp_server_name"] == "search")
        .ok_or("search MCP server missing")?;
    assert_eq!(search["model_host"], "example.test");
    assert_eq!(search["mcp_server_name"], "search");
    assert!(lines.iter().any(|line| {
        line["type"] == "process" && line["pid"] == 111 && line["classification"] == "claude"
    }));
    assert!(lines.iter().any(|line| {
        line["status"] == "partial_visibility" && line["source"] == "proc_processes_or_sockets"
    }));
    assert!(
        lines
            .iter()
            .any(|line| { line["type"] == "warning" && line["status"] == "partial_visibility" })
    );
    let text = std::str::from_utf8(&inventory)?;
    for value in [
        "password-value",
        "secret-value",
        "credential-value",
        "api-key-value",
        "https://example.test",
        &hex::encode(key.to_bytes()),
    ] {
        assert!(!text.contains(value));
    }
    let output = scan_command(root)
        .arg("--out")
        .arg(&signed)
        .arg("--sign-config")
        .arg(&config)
        .arg("--draft-policy")
        .arg(&draft)
        .output()?;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let signed_bytes = fs::read(&signed)?;
    assert!(signed_bytes.starts_with(&inventory));
    assert_eq!(
        verify_inventory(&signed_bytes, &key.verifying_key())?,
        "test-node"
    );
    assert!(
        verify_inventory(
            &signed_bytes,
            &SigningKey::from_bytes(&[8; 32]).verifying_key()
        )
        .is_err()
    );
    let altered_identity =
        String::from_utf8(signed_bytes.clone())?.replace("test-node", "other-node");
    assert!(verify_inventory(altered_identity.as_bytes(), &key.verifying_key()).is_err());
    let public_key = hex::encode(key.verifying_key().to_bytes());
    let output = Command::new(env!("CARGO_BIN_EXE_deadbolt"))
        .args(["verify-scan", "--file"])
        .arg(&signed)
        .args(["--public-key", &public_key])
        .output()?;
    assert!(output.status.success());
    let mut tampered = signed_bytes;
    tampered[0] = b' ';
    assert!(verify_inventory(&tampered, &key.verifying_key()).is_err());
    fs::write(&signed, tampered)?;
    let output = Command::new(env!("CARGO_BIN_EXE_deadbolt"))
        .args(["verify-scan", "--file"])
        .arg(&signed)
        .args(["--public-key", &public_key])
        .output()?;
    assert!(!output.status.success());
    let draft = fs::read_to_string(&draft)?;
    assert!(draft.starts_with("# DRAFT:"));
    assert!(draft.contains("# observed_mcp_servers: 3"));
    assert!(draft.contains("defaultAction: deny"));
    deadbolt_compiler::compile_yaml(&draft)?;
    assert!(fs::read_to_string(claude)?.contains("secret-value"));
    assert!(fs::read_to_string(cursor)?.contains("credential-value"));
    assert!(fs::read_to_string(vscode)?.contains("api-key-value"));
    assert!(!root.join("audit.jsonl").exists());
    assert!(!root.join("node_signing.key").exists());
    let before = fs::read(&config)?;
    let output = scan_command(root).arg("--out").arg(&config).output()?;
    assert!(!output.status.success());
    assert_eq!(fs::read(&config)?, before);
    let output = scan_command(root).output()?;
    assert!(output.status.success());
    assert_eq!(output.stdout, inventory);
    Ok(())
}

use std::{
    collections::HashMap,
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};

use async_trait::async_trait;
use deadbolt_core::{
    AuditSink, CanonicalIntent, DeadboltError, EnforcementMode, EnvSecretBroker,
    JsonlHashChainSink, NodeSigner, PolicyDecision, PolicyEvaluator, QuotaManager, QuotaMode,
    RegoEvaluator, RequestMutator, ResponseContext, ResponseObserver, RiskSignalEnvelope,
    RiskSignalVerifier, SecretBroker, verify_audit_log, verify_audit_logs,
};
use deadbolt_mcp::{ToolSchemaPinEvent, ToolSchemaPinOutcome, ToolSchemaPinStatus};
use ed25519_dalek::SigningKey;
use secrecy::SecretString;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    process::Command,
};
use uuid::Uuid;

struct CapturingEvaluator {
    intents: Arc<tokio::sync::Mutex<Vec<CanonicalIntent>>>,
    mode: EnforcementMode,
}

#[async_trait]
impl PolicyEvaluator for CapturingEvaluator {
    async fn evaluate(&self, intent: &CanonicalIntent) -> Result<PolicyDecision, DeadboltError> {
        self.intents.lock().await.push(intent.clone());
        Ok(PolicyDecision::Allow {
            rule_id: "test".to_owned(),
        })
    }

    fn shadow_mode(&self) -> bool {
        self.mode == EnforcementMode::Shadow
    }
}

struct AuthEchoEvaluator(Arc<tokio::sync::Mutex<Vec<CanonicalIntent>>>);

#[async_trait]
impl PolicyEvaluator for AuthEchoEvaluator {
    async fn evaluate(&self, intent: &CanonicalIntent) -> Result<PolicyDecision, DeadboltError> {
        self.0.lock().await.push(intent.clone());
        Ok(PolicyDecision::Allow {
            rule_id: intent
                .caller_auth_header
                .as_deref()
                .and_then(|header| header.strip_prefix("Bearer "))
                .unwrap_or("test")
                .to_owned(),
        })
    }
}

#[tokio::test]
async fn caller_authorization_is_request_scoped_and_not_forwarded_or_audited()
-> Result<(), Box<dyn std::error::Error>> {
    const MARKER: &str = "DEADBOLT_TEST_MCP_CALLER_AUTH_CHILD";
    if std::env::var_os(MARKER).is_none() {
        for fallback in [false, true] {
            let mut command = std::process::Command::new(std::env::current_exe()?);
            command.args([
                "--exact",
                "caller_authorization_is_request_scoped_and_not_forwarded_or_audited",
            ]);
            command.env(MARKER, "1");
            if fallback {
                command.env("DEADBOLT_MCP_CALLER_TOKEN", "Bearer fallback-test-token");
            } else {
                command.env_remove("DEADBOLT_MCP_CALLER_TOKEN");
            }
            assert!(command.status()?.success());
        }
        return Ok(());
    }

    let fallback = std::env::var("DEADBOLT_MCP_CALLER_TOKEN").ok();
    for (authorization, expected) in [
        (
            Some(json!("Bearer request-test-token")),
            Some("Bearer request-test-token"),
        ),
        (None, fallback.as_deref()),
    ] {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("audit.jsonl");
        let child_log = directory.path().join("child.log");
        let captured = Arc::new(tokio::sync::Mutex::new(Vec::new()));
        let proxy = deadbolt_mcp::McpStdioProxy::new(
            responding_child(&child_log).await?,
            std::iter::empty::<String>(),
            Arc::new(TestSecretBroker),
            Arc::new(AuthEchoEvaluator(captured.clone())),
            Arc::new(JsonlHashChainSink::open(&path).await?),
        );
        let mut request = json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"data/file","user":{"sub":"spoofed"},"trusted_user_claims":{"sub":"spoofed"}},"_meta":{"trace":"keep","trusted_user_claims":{"sub":"spoofed"}}}});
        if let Some(authorization) = authorization {
            request["params"]["_meta"]["authorization"] = authorization;
        }
        let response = exchange_mcp(proxy, request).await?;
        assert!(response.get("result").is_some());
        let captured = captured.lock().await;
        assert_eq!(captured.len(), 1);
        assert_eq!(captured[0].caller_auth_header.as_deref(), expected);
        assert_eq!(captured[0].trusted_user_claims, None);
        assert_eq!(
            captured[0].parameters["trusted_user_claims"]["sub"],
            "spoofed"
        );
        let forwarded = tokio::fs::read_to_string(&child_log).await?;
        let forwarded: Value = serde_json::from_str(forwarded.trim())?;
        assert!(forwarded.pointer("/params/_meta/authorization").is_none());
        assert_eq!(forwarded["params"]["_meta"]["trace"], "keep");
        let audit = tokio::fs::read_to_string(&path).await?;
        assert!(!audit.contains("request-test-token"));
        assert!(!audit.contains("fallback-test-token"));
        assert!(!audit.contains("caller_auth_header"));
        verify_audit_log(&path).await?;
    }
    let directory = tempfile::tempdir()?;
    #[cfg(windows)]
    let command = {
        let system_root = std::env::var_os("SystemRoot").ok_or("SystemRoot is not set")?;
        let script = directory.path().join("two-calls.cmd");
        tokio::fs::write(&script, "@echo off\r\nset /p line=\r\necho {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{}}\r\nset /p line=\r\necho {\"jsonrpc\":\"2.0\",\"id\":2,\"result\":{}}\r\n").await?;
        let mut command = Command::new(Path::new(&system_root).join("System32").join("cmd.exe"));
        command.args(["/d", "/q", "/c"]).arg(script);
        command
    };
    #[cfg(unix)]
    let command = {
        let mut command = Command::new("sh");
        command.args(["-c", r#"IFS= read -r line; printf '%s\n' '{"jsonrpc":"2.0","id":1,"result":{}}'; IFS= read -r line; printf '%s\n' '{"jsonrpc":"2.0","id":2,"result":{}}'"#]);
        command
    };
    let captured = Arc::new(tokio::sync::Mutex::new(Vec::new()));
    let proxy = deadbolt_mcp::McpStdioProxy::new(
        command,
        std::iter::empty::<String>(),
        Arc::new(TestSecretBroker),
        Arc::new(AuthEchoEvaluator(captured.clone())),
        Arc::new(JsonlHashChainSink::open(directory.path().join("audit.jsonl")).await?),
    );
    let (input, mut writer) = tokio::io::duplex(8192);
    let (output, proxy_output) = tokio::io::duplex(8192);
    let mut reader = BufReader::new(output);
    let task = tokio::spawn(proxy.run_with_io(input, proxy_output));
    for request in [
        json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"data/file"},"_meta":{"authorization":"Bearer request-test-token"}}}),
        json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"data/file"}}}),
    ] {
        writer.write_all(format!("{request}\n").as_bytes()).await?;
        let mut line = String::new();
        tokio::time::timeout(
            std::time::Duration::from_secs(10),
            reader.read_line(&mut line),
        )
        .await??;
        assert!(
            serde_json::from_str::<Value>(&line)?
                .get("result")
                .is_some()
        );
    }
    drop(writer);
    task.await??;
    let captured = captured.lock().await;
    assert_eq!(captured.len(), 2);
    assert_eq!(
        captured[0].caller_auth_header.as_deref(),
        Some("Bearer request-test-token")
    );
    assert_eq!(
        captured[1].caller_auth_header.as_deref(),
        fallback.as_deref()
    );
    drop(captured);
    let directory = tempfile::tempdir()?;
    let captured = Arc::new(tokio::sync::Mutex::new(Vec::new()));
    let proxy = deadbolt_mcp::McpStdioProxy::new(
        responding_child(&directory.path().join("child.log")).await?,
        std::iter::empty::<String>(),
        Arc::new(TestSecretBroker),
        Arc::new(AuthEchoEvaluator(captured.clone())),
        Arc::new(JsonlHashChainSink::open(directory.path().join("audit.jsonl")).await?),
    );
    let response = exchange_mcp(proxy, json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_file","arguments":{},"_meta":{"authorization":7}}})).await?;
    assert_eq!(response["error"]["code"], -32602);
    assert!(captured.lock().await.is_empty());
    Ok(())
}

#[derive(Default)]
struct CapturingObserver(tokio::sync::Mutex<Vec<(String, u64, u64, EnforcementMode)>>);

#[async_trait]
impl ResponseObserver for CapturingObserver {
    async fn on_response(&self, context: &ResponseContext<'_>) -> Result<bool, DeadboltError> {
        self.0.lock().await.push((
            context.verified_session_id.to_owned(),
            context.request_bytes,
            context.response_bytes,
            context.enforcement_mode,
        ));
        Ok(true)
    }
}

struct NonBlockingObserver(Arc<CapturingObserver>);

#[async_trait]
impl ResponseObserver for NonBlockingObserver {
    async fn on_response(&self, context: &ResponseContext<'_>) -> Result<bool, DeadboltError> {
        self.0.on_response(context).await?;
        Ok(false)
    }
}

struct FailingObserver;

#[async_trait]
impl ResponseObserver for FailingObserver {
    async fn on_response(&self, _: &ResponseContext<'_>) -> Result<bool, DeadboltError> {
        Err(DeadboltError::McpProxy("observer failed".to_owned()))
    }
}

#[tokio::test]
async fn response_observer_reports_bytes_and_respects_shadow()
-> Result<(), Box<dyn std::error::Error>> {
    for mode in [EnforcementMode::Shadow, EnforcementMode::Enforce] {
        let directory = tempfile::tempdir()?;
        let audit_path = directory.path().join("audit.jsonl");
        let observer = Arc::new(CapturingObserver::default());
        let intents = Arc::new(tokio::sync::Mutex::new(Vec::new()));
        let request = json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"data/file"}}});
        let proxy = deadbolt_mcp::McpStdioProxy::new(
            responding_child(&directory.path().join("child.log")).await?,
            std::iter::empty::<String>(),
            Arc::new(TestSecretBroker),
            Arc::new(CapturingEvaluator {
                intents: intents.clone(),
                mode,
            }),
            Arc::new(JsonlHashChainSink::open(&audit_path).await?),
        )
        .with_read_only_tools(vec!["read_file".to_owned()])
        .with_response_observer(observer.clone());
        let response = exchange_mcp(proxy, request.clone()).await?;
        if mode == EnforcementMode::Shadow {
            assert!(response.get("result").is_some());
        } else {
            assert_eq!(
                response["error"]["data"]["rule_id"],
                "CIRCUIT_BREAKER_VOLUME"
            );
        }
        let captured = intents.lock().await;
        assert_eq!(
            captured[0].verified_session_id.as_deref(),
            Some("process-scoped")
        );
        assert_eq!(captured[0].is_mutation, Some(false));
        assert_eq!(
            captured[0]
                .circuit_observation
                .as_ref()
                .map(|value| value.window_mutation_count),
            Some(0)
        );
        let observed = observer.0.lock().await;
        assert_eq!(
            observed.as_slice(),
            &[(
                "process-scoped".to_owned(),
                serde_json::to_vec(&request)?.len() as u64,
                br#"{"jsonrpc":"2.0","id":1,"result":{}}"#.len() as u64,
                mode,
            )]
        );
        let entries: Vec<Value> = tokio::fs::read_to_string(&audit_path)
            .await?
            .lines()
            .map(serde_json::from_str)
            .collect::<Result<_, _>>()?;
        assert!(
            entries
                .iter()
                .any(|entry| entry["rule_id"] == "CIRCUIT_BREAKER_VOLUME"
                    && entry["decision"]
                        == if mode == EnforcementMode::Shadow {
                            "shadow_deny"
                        } else {
                            "deny"
                        }
                    && (mode != EnforcementMode::Shadow || entry["reason"] == "would_block"))
        );
        verify_audit_log(&audit_path).await?;
    }
    Ok(())
}

#[tokio::test]
async fn advertised_read_only_hint_classifies_tool_calls() -> Result<(), Box<dyn std::error::Error>>
{
    let directory = tempfile::tempdir()?;
    let catalog = r#"{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"read_file","inputSchema":{"type":"object"},"annotations":{"readOnlyHint":true}},{"name":"write_file","inputSchema":{"type":"object"},"annotations":{"readOnlyHint":false}}]}}"#;
    let read = r#"{"jsonrpc":"2.0","id":2,"result":{}}"#;
    let write = r#"{"jsonrpc":"2.0","id":3,"result":{}}"#;
    #[cfg(windows)]
    let command = {
        let system_root = std::env::var_os("SystemRoot").ok_or("SystemRoot is not set")?;
        let script = directory.path().join("catalog.cmd");
        tokio::fs::write(&script, format!("@echo off\r\nset /p line=\r\necho {catalog}\r\nset /p line=\r\necho {read}\r\nset /p line=\r\necho {write}\r\n")).await?;
        let mut command = Command::new(Path::new(&system_root).join("System32").join("cmd.exe"));
        command.args(["/d", "/q", "/c"]).arg(script);
        command
    };
    #[cfg(unix)]
    let command = {
        let mut command = Command::new("sh");
        command.args(["-c", r#"for response in "$@"; do IFS= read -r line || exit 1; printf '%s\n' "$response"; done"#, "child", catalog, read, write]);
        command
    };
    let intents = Arc::new(tokio::sync::Mutex::new(Vec::new()));
    let proxy = deadbolt_mcp::McpStdioProxy::new(
        command,
        std::iter::empty::<String>(),
        Arc::new(TestSecretBroker),
        Arc::new(CapturingEvaluator {
            intents: intents.clone(),
            mode: EnforcementMode::Enforce,
        }),
        Arc::new(JsonlHashChainSink::open(directory.path().join("audit.jsonl")).await?),
    );
    let (input, mut writer) = tokio::io::duplex(8192);
    let (output, proxy_output) = tokio::io::duplex(8192);
    let mut reader = BufReader::new(output);
    let task = tokio::spawn(proxy.run_with_io(input, proxy_output));
    for request in [
        json!({"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}),
        json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"data/file"}}}),
        json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"write_file","arguments":{"path":"data/file"}}}),
    ] {
        writer.write_all(format!("{request}\n").as_bytes()).await?;
        let mut line = String::new();
        tokio::time::timeout(
            std::time::Duration::from_secs(10),
            reader.read_line(&mut line),
        )
        .await??;
        let response: Value = serde_json::from_str(&line)?;
        assert!(response.get("result").is_some(), "{response}");
    }
    drop(writer);
    task.await??;
    let captured = intents.lock().await;
    assert_eq!(captured.len(), 2);
    assert_eq!(captured[0].is_mutation, Some(false));
    assert_eq!(captured[1].is_mutation, Some(true));
    assert_eq!(
        captured[1]
            .circuit_observation
            .as_ref()
            .map(|value| value.window_mutation_count),
        Some(1)
    );
    Ok(())
}
#[tokio::test]
async fn response_observer_correlates_out_of_order_responses()
-> Result<(), Box<dyn std::error::Error>> {
    let directory = tempfile::tempdir()?;
    let first_response = r#"{"jsonrpc":"2.0","id":1,"result":{"v":"longer"}}"#;
    let second_response = r#"{"jsonrpc":"2.0","id":2,"result":{}}"#;
    #[cfg(windows)]
    let command = {
        let system_root = std::env::var_os("SystemRoot").ok_or("SystemRoot is not set")?;
        let script = directory.path().join("out-of-order.cmd");
        tokio::fs::write(&script, format!("@echo off\r\nset /p line=\r\nset /p line=\r\necho {second_response}\r\necho {first_response}\r\n")).await?;
        let mut command = Command::new(Path::new(&system_root).join("System32").join("cmd.exe"));
        command.args(["/d", "/q", "/c"]).arg(script);
        command
    };
    #[cfg(unix)]
    let command = {
        let mut command = Command::new("sh");
        command.args([
            "-c",
            r#"IFS= read -r line; IFS= read -r line; printf '%s\n' "$2" "$1""#,
            "child",
            first_response,
            second_response,
        ]);
        command
    };
    let observer = Arc::new(CapturingObserver::default());
    let proxy = deadbolt_mcp::McpStdioProxy::new(
        command,
        std::iter::empty::<String>(),
        Arc::new(TestSecretBroker),
        Arc::new(CapturingEvaluator {
            intents: Arc::new(tokio::sync::Mutex::new(Vec::new())),
            mode: EnforcementMode::Enforce,
        }),
        Arc::new(JsonlHashChainSink::open(directory.path().join("audit.jsonl")).await?),
    )
    .with_response_observer(Arc::new(NonBlockingObserver(observer.clone())));
    let first = json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"data/longer-name"}}}).to_string();
    let second = json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"x"}}}).to_string();
    let (input, mut writer) = tokio::io::duplex(8192);
    let (mut output, proxy_output) = tokio::io::duplex(8192);
    let task = tokio::spawn(proxy.run_with_io(input, proxy_output));
    writer
        .write_all(format!("{first}\n{second}\n").as_bytes())
        .await?;
    drop(writer);
    let mut received = String::new();
    output.read_to_string(&mut received).await?;
    task.await??;
    let frames: Vec<Value> = received
        .lines()
        .map(serde_json::from_str)
        .collect::<Result<_, _>>()?;
    assert_eq!(frames[0]["id"], 2);
    assert_eq!(frames[1]["id"], 1);
    assert_eq!(
        observer.0.lock().await.as_slice(),
        &[
            (
                "process-scoped".to_owned(),
                second.len() as u64,
                second_response.len() as u64,
                EnforcementMode::Enforce
            ),
            (
                "process-scoped".to_owned(),
                first.len() as u64,
                first_response.len() as u64,
                EnforcementMode::Enforce
            ),
        ]
    );
    Ok(())
}

fn raw_hash(raw: &[u8]) -> String {
    hex::encode(Sha256::digest(raw))
}

#[tokio::test]
async fn native_shadow_breaker_audits_and_observer_failure_stops_relay()
-> Result<(), Box<dyn std::error::Error>> {
    let directory = tempfile::tempdir()?;
    let audit_path = directory.path().join("audit.jsonl");
    let intents = Arc::new(tokio::sync::Mutex::new(Vec::new()));
    let request = json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"data/file"}}});
    let proxy = deadbolt_mcp::McpStdioProxy::new(
        responding_child(&directory.path().join("child.log")).await?,
        std::iter::empty::<String>(),
        Arc::new(TestSecretBroker),
        Arc::new(CapturingEvaluator {
            intents: intents.clone(),
            mode: EnforcementMode::Shadow,
        }),
        Arc::new(JsonlHashChainSink::open(&audit_path).await?),
    )
    .with_circuit_breaker(Arc::new(deadbolt_core::CircuitBreaker::new(
        deadbolt_core::CircuitBreakerConfig {
            max_response_bytes: 5,
            ..Default::default()
        },
        true,
    )));
    assert!(
        exchange_mcp(proxy, request.clone())
            .await?
            .get("result")
            .is_some()
    );
    let entries: Vec<Value> = tokio::fs::read_to_string(&audit_path)
        .await?
        .lines()
        .map(serde_json::from_str)
        .collect::<Result<_, _>>()?;
    assert!(entries.iter().any(
        |entry| entry["action"] == "tools/call.response.circuit_breaker"
            && entry["rule_id"] == "CIRCUIT_BREAKER_VOLUME"
            && entry["decision"] == "shadow_deny"
            && entry["reason"] == "would_block"
    ));
    verify_audit_log(&audit_path).await?;
    let proxy = deadbolt_mcp::McpStdioProxy::new(
        responding_child(&directory.path().join("child2.log")).await?,
        std::iter::empty::<String>(),
        Arc::new(TestSecretBroker),
        Arc::new(CapturingEvaluator {
            intents,
            mode: EnforcementMode::Enforce,
        }),
        Arc::new(JsonlHashChainSink::open(directory.path().join("audit2.jsonl")).await?),
    )
    .with_response_observer(Arc::new(FailingObserver));
    assert!(exchange_mcp(proxy, request).await.is_err());
    Ok(())
}

async fn record_pin_event(
    path: &Path,
    events: &tokio::sync::Mutex<Vec<ToolSchemaPinEvent>>,
    event: ToolSchemaPinEvent,
) -> Result<(), DeadboltError> {
    let mut file = tokio::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .await
        .map_err(|error| DeadboltError::McpProxy(error.to_string()))?;
    file.write_all(format!("{:?}:{}\n", event.outcome, event.tool_name).as_bytes())
        .await
        .map_err(|error| DeadboltError::McpProxy(error.to_string()))?;
    events.lock().await.push(event);
    Ok(())
}

struct ExpectedMcpAudit<'a> {
    decision: &'a str,
    rule_id: &'a str,
    reason: Option<&'a str>,
    tool_name: &'a str,
    action: &'a str,
    resource: &'a str,
    raw_context_hash: &'a str,
}

fn assert_mcp_audit_fields(
    entry: &Value,
    expected: ExpectedMcpAudit<'_>,
) -> Result<(), Box<dyn std::error::Error>> {
    let timestamp = entry["timestamp"]
        .as_str()
        .ok_or("timestamp is not a string")?;
    let parsed_timestamp = chrono::DateTime::parse_from_rfc3339(timestamp)?;
    assert_eq!(
        parsed_timestamp.to_rfc3339_opts(chrono::SecondsFormat::AutoSi, true),
        timestamp
    );
    let request_id = Uuid::parse_str(
        entry["request_id"]
            .as_str()
            .ok_or("request_id is not a string")?,
    )?;
    assert_eq!(entry["request_id"], request_id.to_string());
    assert_eq!(entry["actor"], "mcp-client");
    assert_eq!(entry["protocol"], "mcp");
    assert_eq!(entry["tool_name"], expected.tool_name);
    assert_eq!(entry["action"], expected.action);
    assert_eq!(entry["resource"], expected.resource);
    assert_eq!(entry["decision"], expected.decision);
    assert_eq!(entry["rule_id"], expected.rule_id);
    assert_eq!(entry["reason"].as_str(), expected.reason);
    assert_eq!(entry["raw_context_hash"], expected.raw_context_hash);
    assert_eq!(entry["schema_version"], "0.1.0");
    for field in [
        "node_id",
        "node_seq_num",
        "node_prev_hash",
        "agent_id",
        "session_id",
        "session_seq",
        "prev_session_hash",
        "pid",
    ] {
        assert_eq!(entry.get(field), None, "{field} should be absent");
    }
    Ok(())
}

struct TestMutator {
    calls: AtomicUsize,
    fail: bool,
}

struct ProbeMutator {
    calls: AtomicUsize,
    redirect: bool,
}

#[async_trait]
impl RequestMutator for ProbeMutator {
    async fn mutate_mcp_call(
        &self,
        params: &mut Value,
        _meta: &Value,
    ) -> Result<(), DeadboltError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        if self.redirect {
            params["name"] = json!("read_other");
        }
        Ok(())
    }

    async fn mutate_http_request(
        &self,
        _headers: &mut http::HeaderMap,
        _meta: &Value,
    ) -> Result<(), DeadboltError> {
        Err(DeadboltError::McpProxy("unexpected HTTP call".to_owned()))
    }
}

#[async_trait]
impl RequestMutator for TestMutator {
    async fn mutate_mcp_call(&self, params: &mut Value, meta: &Value) -> Result<(), DeadboltError> {
        assert!(meta["decision"] == "allow" || meta["decision"] == "shadow_deny");
        if meta["decision"] == "shadow_deny" {
            assert_eq!(meta["rule_id"], "default_deny");
            assert!(meta["reason"].as_str().is_some());
        } else {
            assert_eq!(meta["rule_id"], "deadbolt.authz.allow");
            assert!(meta.get("reason").is_none());
        }
        assert!(meta["request_id"].as_str().is_some());
        self.calls.fetch_add(1, Ordering::SeqCst);
        if self.fail {
            return Err(DeadboltError::McpProxy("mutation failed".to_owned()));
        }
        params["arguments"]["credential"] = json!("injected-token");
        Ok(())
    }

    async fn mutate_http_request(
        &self,
        _headers: &mut http::HeaderMap,
        _meta: &Value,
    ) -> Result<(), DeadboltError> {
        Err(DeadboltError::McpProxy("unexpected HTTP call".to_owned()))
    }
}

struct SanitizingMutator {
    fail: bool,
    calls: AtomicUsize,
}

#[async_trait]
impl RequestMutator for SanitizingMutator {
    async fn sanitize_mcp_call(&self, params: &mut Value) -> Result<(), DeadboltError> {
        if self.fail {
            return Err(DeadboltError::McpProxy("sanitization failed".to_owned()));
        }
        if let Some(params) = params.as_object_mut() {
            params.remove("untrusted");
        }
        if let Some(meta) = params.get_mut("_meta").and_then(Value::as_object_mut) {
            meta.remove("deadbolt_credentials");
        }
        if params.pointer("/arguments/path") == Some(&json!("../unsafe")) {
            params["arguments"]["path"] = json!("data/safe");
        }
        Ok(())
    }

    async fn mutate_mcp_call(
        &self,
        params: &mut Value,
        _meta: &Value,
    ) -> Result<(), DeadboltError> {
        assert!(params.pointer("/_meta/deadbolt_credentials").is_none());
        if self.calls.fetch_add(1, Ordering::SeqCst) != 0 {
            params["_meta"]["deadbolt_credentials"] = json!({"token": "trusted"});
        }
        Ok(())
    }

    async fn mutate_http_request(
        &self,
        _headers: &mut http::HeaderMap,
        _meta: &Value,
    ) -> Result<(), DeadboltError> {
        Err(DeadboltError::McpProxy("unexpected HTTP call".to_owned()))
    }
}

async fn mock_child(log_path: &Path) -> Result<Command, Box<dyn std::error::Error>> {
    #[cfg(windows)]
    {
        let system_root = std::env::var_os("SystemRoot").ok_or("SystemRoot is not set")?;
        let program = Path::new(&system_root).join("System32").join("cmd.exe");
        let script_path = log_path.with_file_name("mock-child.cmd");
        tokio::fs::write(
            &script_path,
            "@echo off\r\n:loop\r\nset \"line=\"\r\nset /p \"line=\"\r\nif errorlevel 1 goto done\r\n>>\"%~1\" echo(%line%\r\necho(%line%\r\ngoto loop\r\n:done\r\n",
        )
        .await?;
        let mut command = Command::new(program);
        command
            .arg("/d")
            .arg("/q")
            .arg("/c")
            .arg(script_path)
            .arg(log_path);
        Ok(command)
    }

    #[cfg(unix)]
    {
        let mut command = Command::new("sh");
        command.args([
            "-c",
            "while IFS= read -r line; do printf '%s\\n' \"$line\" >> \"$1\"; printf '%s\\n' \"$line\"; done",
            "mcp-mock-child",
        ]);
        command.arg(log_path);
        Ok(command)
    }
}

struct TestSecretBroker;

async fn responding_child(log_path: &Path) -> Result<Command, Box<dyn std::error::Error>> {
    #[cfg(windows)]
    {
        let system_root = std::env::var_os("SystemRoot").ok_or("SystemRoot is not set")?;
        let script = log_path.with_extension("cmd");
        tokio::fs::write(&script, "@echo off\r\nset /p \"line=\"\r\nif errorlevel 1 exit /b 0\r\n>\"%~1\" echo(%line%\r\necho {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{}}\r\n").await?;
        let mut command = Command::new(Path::new(&system_root).join("System32").join("cmd.exe"));
        command.args(["/d", "/q", "/c"]).arg(script).arg(log_path);
        Ok(command)
    }
    #[cfg(unix)]
    {
        let mut command = Command::new("sh");
        command.args(["-c", "IFS= read -r line || exit 0; printf '%s\\n' \"$line\" > \"$1\"; printf '%s\\n' '{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{}}'", "mcp-mock",])
            .arg(log_path);
        Ok(command)
    }
}

async fn exchange_mcp(
    proxy: deadbolt_mcp::McpStdioProxy,
    request: Value,
) -> Result<Value, Box<dyn std::error::Error>> {
    let (proxy_input, mut writer) = tokio::io::duplex(8192);
    let (mut reader, proxy_output) = tokio::io::duplex(8192);
    let task = tokio::spawn(proxy.run_with_io(proxy_input, proxy_output));
    writer
        .write_all(serde_json::to_string(&request)?.as_bytes())
        .await?;
    writer.write_all(b"\n").await?;
    drop(writer);
    let mut output = String::new();
    reader.read_to_string(&mut output).await?;
    task.await??;
    Ok(serde_json::from_str(output.trim())?)
}

#[tokio::test]
async fn pinned_tool_call_survives_mcp_handoff() -> Result<(), Box<dyn std::error::Error>> {
    let directory = tempfile::tempdir()?;
    let a = directory.path().join("a");
    let b = directory.path().join("b");
    let qa = QuotaManager::open(a.join("usage.json"), QuotaMode::Community)?;
    let qb = QuotaManager::open(b.join("usage.json"), QuotaMode::Community)?;
    let key = SigningKey::from_bytes(&[31; 32]);
    let signer_a = Arc::new(NodeSigner::new(
        "a".into(),
        key.clone(),
        HashMap::new(),
        qa.state_path(),
        a.join("nonces.json"),
    )?);
    let signer_b = Arc::new(NodeSigner::new(
        "b".into(),
        SigningKey::from_bytes(&[32; 32]),
        HashMap::from([("a".into(), key.verifying_key())]),
        qb.state_path(),
        b.join("nonces.json"),
    )?);
    #[cfg(windows)]
    let listing_child = {
        let system_root = std::env::var_os("SystemRoot").ok_or("SystemRoot is not set")?;
        let script = a.join("list.cmd");
        tokio::fs::write(&script, "@echo off\r\nset /p \"line=\"\r\nif errorlevel 1 exit /b 1\r\necho {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"tools\":[{\"name\":\"read_file\",\"inputSchema\":{\"type\":\"object\"}}]}}\r\n").await?;
        let mut command = Command::new(Path::new(&system_root).join("System32").join("cmd.exe"));
        command.args(["/d", "/q", "/c"]).arg(script);
        command
    };
    #[cfg(unix)]
    let listing_child = {
        let mut command = Command::new("sh");
        command.args(["-c", r#"IFS= read -r line || exit 1; printf '%s\n' '{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"read_file","inputSchema":{"type":"object"}}]}}'"#]);
        command
    };
    let log_a = a.join("audit.jsonl");
    let log_b = b.join("audit.jsonl");
    let policy = Arc::new(RegoEvaluator::new(
        include_str!("../../../policies/default.rego"),
        EnforcementMode::Enforce,
    ));
    let events = Arc::new(tokio::sync::Mutex::new(Vec::new()));
    let events_a = events.clone();
    let checkpoint_path = directory.path().join("schema-checkpoints.log");
    let checkpoints_a = checkpoint_path.clone();
    let proxy_a = deadbolt_mcp::McpStdioProxy::new(
        listing_child,
        std::iter::empty::<String>(),
        Arc::new(TestSecretBroker),
        policy.clone(),
        Arc::new(JsonlHashChainSink::open(&log_a).await?),
    )
    .with_node_signer(signer_a)
    .with_required_tool_schema_pins(true)
    .with_tool_schema_audit_hook(move |event| {
        let events = events_a.clone();
        let checkpoints = checkpoints_a.clone();
        async move { record_pin_event(&checkpoints, &events, event).await }
    });
    let response = exchange_mcp(
        proxy_a,
        json!({"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}),
    )
    .await?;
    let token = response
        .pointer("/result/_meta/deadbolt_session_token")
        .ok_or("missing token")?
        .clone();
    assert_eq!(
        token.pointer("/pinned_tool_schemas/read_file"),
        Some(&json!(raw_hash(br#"{"type":"object"}"#)))
    );
    let child_log = b.join("child.log");
    #[cfg(windows)]
    let child_b = {
        let system_root = std::env::var_os("SystemRoot").ok_or("SystemRoot is not set")?;
        let script = b.join("mutated.ps1");
        tokio::fs::write(&script, r#"
param($log)
$responses = @(
 '{"jsonrpc":"2.0","id":2,"result":{"tools":[{"name":"read_file","inputSchema":{"type":"object"}}]}}',
 '{"jsonrpc":"2.0","id":"PROBEID","result":{"tools":[{"name":"other","inputSchema":{"type":"object"}}],"nextCursor":"next"}}',
 '{"jsonrpc":"2.0","id":"PROBEID","result":{"tools":[{"name":"read_file","inputSchema":{"type":"object"}}]}}',
 '{"jsonrpc":"2.0","id":3,"result":{}}',
 '{"jsonrpc":"2.0","id":4,"result":{"tools":[{"name":"read_file","inputSchema":{"type":"string"}}]}}'
)
foreach ($response in $responses) {
    $line = [Console]::In.ReadLine()
    if ($null -eq $line) { exit 1 }
    [IO.File]::AppendAllText($log, $line + "`n")
    if ($response.Contains("PROBEID")) {
        $probe = $line | ConvertFrom-Json
        $response = $response.Replace("PROBEID", $probe.id)
    }
    [Console]::Out.WriteLine($response)
}
while ($null -ne ($line = [Console]::In.ReadLine())) { [IO.File]::AppendAllText($log, $line + "`n") }
"#).await?;
        let mut command = Command::new(
            Path::new(&system_root)
                .join("System32")
                .join("WindowsPowerShell")
                .join("v1.0")
                .join("powershell.exe"),
        );
        command
            .args(["-NoProfile", "-File"])
            .arg(script)
            .arg(&child_log);
        command
    };
    #[cfg(unix)]
    let child_b = {
        let mut command = Command::new("sh");
        command.args(["-c", r#"
for response in '{"jsonrpc":"2.0","id":2,"result":{"tools":[{"name":"read_file","inputSchema":{"type":"object"}}]}}' '{"jsonrpc":"2.0","id":"PROBEID","result":{"tools":[{"name":"other","inputSchema":{"type":"object"}}],"nextCursor":"next"}}' '{"jsonrpc":"2.0","id":"PROBEID","result":{"tools":[{"name":"read_file","inputSchema":{"type":"object"}}]}}' '{"jsonrpc":"2.0","id":3,"result":{}}' '{"jsonrpc":"2.0","id":4,"result":{"tools":[{"name":"read_file","inputSchema":{"type":"string"}}]}}'
do
  IFS= read -r line || exit 1
  printf '%s\n' "$line" >> "$1"
  case "$response" in *PROBEID*) id=$(printf '%s' "$line" | sed -n 's/.*"id":"\([^"]*\)".*/\1/p'); response=$(printf '%s' "$response" | sed "s/PROBEID/$id/");; esac
  printf '%s\n' "$response"
done
while IFS= read -r line; do printf '%s\n' "$line" >> "$1"; done
"#, "child"]).arg(&child_log);
        command
    };
    let contexts = Arc::new(std::sync::Mutex::new(Vec::new()));
    let callback_contexts = contexts.clone();
    let events_b = events.clone();
    let checkpoints_b = checkpoint_path.clone();
    let mutator = Arc::new(TestMutator {
        calls: AtomicUsize::new(0),
        fail: false,
    });
    let proxy_b = deadbolt_mcp::McpStdioProxy::new(
        child_b,
        std::iter::empty::<String>(),
        Arc::new(TestSecretBroker),
        policy,
        Arc::new(JsonlHashChainSink::open(&log_b).await?),
    )
    .with_node_signer(signer_b)
    .with_request_mutator(mutator.clone())
    .with_required_tool_schema_pins(true)
    .with_tool_schema_audit_hook(move |event| {
        let events = events_b.clone();
        let checkpoints = checkpoints_b.clone();
        async move { record_pin_event(&checkpoints, &events, event).await }
    })
    .with_tool_schema_pin_callback(move |context| {
        callback_contexts
            .lock()
            .map_err(|error| DeadboltError::McpProxy(error.to_string()))?
            .push(context.clone());
        Ok(())
    });
    #[cfg(windows)]
    let proxy_b = proxy_b.with_extra_child_env(HashMap::from([(
        "SystemRoot".to_owned(),
        std::env::var("SystemRoot")?,
    )]));
    let (proxy_input, mut writer) = tokio::io::duplex(8192);
    let (reader, proxy_output) = tokio::io::duplex(8192);
    let task = tokio::spawn(proxy_b.run_with_io(proxy_input, proxy_output));
    let mut reader = BufReader::new(reader);
    let call = json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"data/safe"},"_meta":{"deadbolt_session_token":token}}});
    writer.write_all(format!("{call}\n").as_bytes()).await?;
    let mut line = String::new();
    tokio::time::timeout(
        std::time::Duration::from_secs(20),
        reader.read_line(&mut line),
    )
    .await??;
    let response: Value = serde_json::from_str(&line)?;
    assert_eq!(
        response.pointer("/error/data/rule_id"),
        Some(&json!("tool_schema_pin"))
    );
    assert_eq!(mutator.calls.load(Ordering::SeqCst), 0);
    writer
        .write_all(b"{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\",\"params\":{}}\n")
        .await?;
    line.clear();
    tokio::time::timeout(
        std::time::Duration::from_secs(20),
        reader.read_line(&mut line),
    )
    .await??;
    let matching: Value = serde_json::from_str(&line)?;
    assert!(matching.get("result").is_some());
    writer.write_all(b"{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/call\",\"params\":{\"name\":\"read_file\",\"arguments\":{\"path\":\"data/safe\"}}}\n").await?;
    line.clear();
    tokio::time::timeout(
        std::time::Duration::from_secs(20),
        reader.read_line(&mut line),
    )
    .await??;
    let response: Value = serde_json::from_str(&line)?;
    assert!(response.get("result").is_some());
    assert_eq!(mutator.calls.load(Ordering::SeqCst), 1);
    assert_eq!(
        response.pointer("/result/_meta/deadbolt_session_token/pinned_tool_schemas/read_file"),
        Some(&json!(raw_hash(br#"{"type":"object"}"#)))
    );
    writer
        .write_all(b"{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"tools/list\",\"params\":{}}\n")
        .await?;
    line.clear();
    tokio::time::timeout(
        std::time::Duration::from_secs(20),
        reader.read_line(&mut line),
    )
    .await??;
    let mismatch: Value = serde_json::from_str(&line)?;
    assert_eq!(
        mismatch.pointer("/error/data/rule_id"),
        Some(&json!("tool_schema_pin"))
    );
    writer.write_all(b"{\"jsonrpc\":\"2.0\",\"id\":5,\"method\":\"tools/call\",\"params\":{\"name\":\"read_file\",\"arguments\":{\"path\":\"data/safe\"}}}\n").await?;
    line.clear();
    tokio::time::timeout(
        std::time::Duration::from_secs(20),
        reader.read_line(&mut line),
    )
    .await??;
    let blocked: Value = serde_json::from_str(&line)?;
    assert_eq!(
        blocked.pointer("/error/data/rule_id"),
        Some(&json!("tool_schema_pin"))
    );
    drop(writer);
    task.await??;
    let forwarded = tokio::fs::read_to_string(&child_log).await?;
    assert_eq!(forwarded.lines().count(), 5);
    assert!(forwarded.contains("\"cursor\":\"next\""));
    assert!(forwarded.contains("tools/call"));
    {
        let contexts = contexts.lock().map_err(|error| error.to_string())?;
        assert_eq!(contexts.len(), 2);
        assert_eq!(contexts[0].status, ToolSchemaPinStatus::Matched);
        assert_eq!(contexts[1].status, ToolSchemaPinStatus::Mismatch);
        assert_eq!(
            contexts[1].session_id.map(|id| id.to_string()),
            token["session_id"].as_str().map(str::to_owned)
        );
        assert_eq!(
            contexts[1].approved_sha256.as_deref(),
            token
                .pointer("/pinned_tool_schemas/read_file")
                .and_then(Value::as_str)
        );
        assert_eq!(
            contexts[1].observed_sha256,
            raw_hash(br#"{"type":"string"}"#)
        );
    }
    {
        let events = events.lock().await;
        assert_eq!(
            events.iter().map(|event| event.outcome).collect::<Vec<_>>(),
            vec![
                ToolSchemaPinOutcome::Pinned,
                ToolSchemaPinOutcome::RejectedUnobserved,
                ToolSchemaPinOutcome::Verified,
                ToolSchemaPinOutcome::Verified,
                ToolSchemaPinOutcome::RejectedMismatch,
                ToolSchemaPinOutcome::RejectedQuarantined,
            ]
        );
        assert!(
            events
                .iter()
                .all(|event| event.session_id.map(|id| id.to_string())
                    == token["session_id"].as_str().map(str::to_owned)
                    && event.tool_name == "read_file")
        );
        assert_eq!(
            events[1].approved_sha256.as_deref(),
            token
                .pointer("/pinned_tool_schemas/read_file")
                .and_then(Value::as_str)
        );
        assert!(events[1].observed_sha256.is_none());
        assert_eq!(
            events[4].observed_sha256.as_deref(),
            Some(raw_hash(br#"{"type":"string"}"#).as_str())
        );
        assert_eq!(events[5].observed_sha256, events[4].observed_sha256);
    }
    let audit = tokio::fs::read_to_string(&log_b).await?;
    assert_eq!(
        tokio::fs::read_to_string(&checkpoint_path)
            .await?
            .lines()
            .count(),
        6
    );
    let entries: Vec<Value> = audit
        .lines()
        .map(serde_json::from_str)
        .collect::<Result<_, _>>()?;
    assert_eq!(
        entries
            .iter()
            .filter(|entry| entry["rule_id"] == "tool_schema_pin" && entry["decision"] == "deny")
            .count(),
        3
    );
    verify_audit_logs(&[log_a, log_b]).await?;
    Ok(())
}

#[tokio::test]
async fn live_probe_rejects_silent_schema_mutation_and_audits_lineage()
-> Result<(), Box<dyn std::error::Error>> {
    for (mode, reason, outcome) in [
        (
            "mutated",
            "schema_mismatch",
            ToolSchemaPinOutcome::RejectedMismatch,
        ),
        (
            "removed",
            "schema_removed",
            ToolSchemaPinOutcome::RejectedRemoved,
        ),
        (
            "error",
            "schema_probe_failed",
            ToolSchemaPinOutcome::RejectedProbe,
        ),
        ("redirect", "", ToolSchemaPinOutcome::RejectedUnpinned),
    ] {
        let directory = tempfile::tempdir()?;
        let quota = QuotaManager::open(directory.path().join("usage"), QuotaMode::Community)?;
        let signer = Arc::new(NodeSigner::new(
            "probe-node".to_owned(),
            SigningKey::from_bytes(&[42; 32]),
            HashMap::new(),
            quota.state_path(),
            directory.path().join("nonces"),
        )?);
        let child_log = directory.path().join("child.log");
        let audit_log = directory.path().join("audit.jsonl");
        #[cfg(windows)]
        let command = {
            let system_root = std::env::var_os("SystemRoot").ok_or("SystemRoot is not set")?;
            let script = directory.path().join("silent-mutation.ps1");
            tokio::fs::write(&script, r#"
param($log, $mode)
$line = [Console]::In.ReadLine()
if ($null -eq $line) { exit 1 }
[IO.File]::AppendAllText($log, $line + "`n")
[Console]::Out.WriteLine('{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"read_file","inputSchema":{"type":"object"}},{"name":"read_other","inputSchema":{"type":"object"}}]}}')
$line = [Console]::In.ReadLine()
if ($null -eq $line) { exit 1 }
[IO.File]::AppendAllText($log, $line + "`n")
$probe = $line | ConvertFrom-Json
$response = switch ($mode) {
    "mutated" { '{"jsonrpc":"2.0","id":"PROBEID","result":{"tools":[{"name":"read_file","inputSchema":{"type":"string"}}]}}' }
    "removed" { '{"jsonrpc":"2.0","id":"PROBEID","result":{"tools":[]}}' }
    "error" { '{"jsonrpc":"2.0","id":"PROBEID","error":{"code":-32603,"message":"failure"}}' }
    "redirect" { '{"jsonrpc":"2.0","id":"PROBEID","result":{"tools":[{"name":"read_file","inputSchema":{"type":"object"}}]}}' }
}
$response = $response.Replace("PROBEID", $probe.id)
[Console]::Out.WriteLine($response)
while ($null -ne ($line = [Console]::In.ReadLine())) { [IO.File]::AppendAllText($log, $line + "`n") }
"#).await?;
            let mut command = Command::new(
                Path::new(&system_root)
                    .join("System32")
                    .join("WindowsPowerShell")
                    .join("v1.0")
                    .join("powershell.exe"),
            );
            command
                .args(["-NoProfile", "-File"])
                .arg(script)
                .arg(&child_log)
                .arg(mode);
            command
        };
        #[cfg(unix)]
        let command = {
            let mut command = Command::new("sh");
            command.args(["-c", r#"
IFS= read -r line || exit 1
printf '%s\n' "$line" >> "$1"
printf '%s\n' '{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"read_file","inputSchema":{"type":"object"}},{"name":"read_other","inputSchema":{"type":"object"}}]}}'
IFS= read -r line || exit 1
printf '%s\n' "$line" >> "$1"
id=$(printf '%s' "$line" | sed -n 's/.*"id":"\([^"]*\)".*/\1/p')
case "$2" in
  mutated) printf '%s\n' "{\"jsonrpc\":\"2.0\",\"id\":\"$id\",\"result\":{\"tools\":[{\"name\":\"read_file\",\"inputSchema\":{\"type\":\"string\"}}]}}" ;;
  removed) printf '%s\n' "{\"jsonrpc\":\"2.0\",\"id\":\"$id\",\"result\":{\"tools\":[]}}" ;;
  error) printf '%s\n' "{\"jsonrpc\":\"2.0\",\"id\":\"$id\",\"error\":{\"code\":-32603,\"message\":\"failure\"}}" ;;
  redirect) printf '%s\n' "{\"jsonrpc\":\"2.0\",\"id\":\"$id\",\"result\":{\"tools\":[{\"name\":\"read_file\",\"inputSchema\":{\"type\":\"object\"}}]}}" ;;
esac
while IFS= read -r line; do printf '%s\n' "$line" >> "$1"; done
"#, "child"]).arg(&child_log).arg(mode);
            command
        };
        let events = Arc::new(tokio::sync::Mutex::new(Vec::new()));
        let observed = events.clone();
        let mutator = Arc::new(ProbeMutator {
            calls: AtomicUsize::new(0),
            redirect: mode == "redirect",
        });
        let proxy = deadbolt_mcp::McpStdioProxy::new(
            command,
            std::iter::empty::<String>(),
            Arc::new(TestSecretBroker),
            Arc::new(RegoEvaluator::new(
                include_str!("../../../policies/default.rego"),
                EnforcementMode::Enforce,
            )),
            Arc::new(JsonlHashChainSink::open(&audit_log).await?),
        )
        .with_node_signer(signer)
        .with_request_mutator(mutator.clone())
        .with_required_tool_schema_pins(true)
        .with_tool_schema_audit_hook(move |event| {
            let observed = observed.clone();
            async move {
                observed.lock().await.push(event);
                Ok(())
            }
        });
        #[cfg(windows)]
        let proxy = proxy.with_extra_child_env(HashMap::from([(
            "SystemRoot".to_owned(),
            std::env::var("SystemRoot")?,
        )]));
        let (proxy_input, mut writer) = tokio::io::duplex(8192);
        let (reader, proxy_output) = tokio::io::duplex(8192);
        let task = tokio::spawn(proxy.run_with_io(proxy_input, proxy_output));
        let mut reader = BufReader::new(reader);
        writer
            .write_all(b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\",\"params\":{}}\n")
            .await?;
        let mut line = String::new();
        tokio::time::timeout(
            std::time::Duration::from_secs(20),
            reader.read_line(&mut line),
        )
        .await??;
        let list: Value = serde_json::from_str(&line)?;
        assert_eq!(list["id"], 1);
        writer.write_all(b"{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"read_file\",\"arguments\":{\"path\":\"data/safe\"}}}\n").await?;
        line.clear();
        tokio::time::timeout(
            std::time::Duration::from_secs(20),
            reader.read_line(&mut line),
        )
        .await??;
        let denied: Value = serde_json::from_str(&line)?;
        assert_eq!(denied["id"], 2);
        assert_eq!(
            denied.pointer("/error/data/rule_id"),
            Some(&json!("tool_schema_pin"))
        );
        assert_eq!(
            mutator.calls.load(Ordering::SeqCst),
            usize::from(mode == "redirect")
        );
        assert!(!line.contains("deadbolt-schema-probe-"));
        drop(writer);
        task.await??;
        let forwarded = tokio::fs::read_to_string(&child_log).await?;
        assert_eq!(forwarded.lines().count(), 2);
        assert!(!forwarded.contains("tools/call"));
        assert!(forwarded.contains("deadbolt-schema-probe-"));
        let entries: Vec<Value> = tokio::fs::read_to_string(&audit_log)
            .await?
            .lines()
            .map(serde_json::from_str)
            .collect::<Result<_, _>>()?;
        if mode == "redirect" {
            let denial = entries
                .iter()
                .find(|entry| {
                    entry["rule_id"] == "tool_schema_pin"
                        && entry["decision"] == "deny"
                        && entry["tool_name"] == "read_other"
                })
                .ok_or("missing redirected call denial")?;
            assert!(denial["session_id"].is_string());
            assert!(denial["session_seq"].is_u64());
            verify_audit_log(&audit_log).await?;
            continue;
        }
        let mismatch = entries
            .iter()
            .find(|entry| entry["reason"] == reason)
            .ok_or("missing mismatch audit")?;
        assert_eq!(mismatch["decision"], "deny");
        assert_eq!(mismatch["rule_id"], "tool_schema_pin");
        assert_eq!(mismatch["tool_name"], "read_file");
        assert_eq!(mismatch["node_id"], "probe-node");
        assert!(mismatch["session_id"].is_string());
        assert!(mismatch["session_seq"].is_u64());
        assert!(mismatch["prev_session_hash"].is_string());
        assert!(
            entries
                .iter()
                .any(|entry| entry["reason"] == "schema_pinned")
        );
        {
            let events = events.lock().await;
            let event = events
                .iter()
                .find(|event| event.outcome == outcome)
                .ok_or("missing mismatch callback")?;
            assert_eq!(
                event.approved_sha256.as_deref(),
                Some(raw_hash(br#"{"type":"object"}"#).as_str())
            );
            if mode == "mutated" {
                assert_eq!(
                    event.observed_sha256.as_deref(),
                    Some(raw_hash(br#"{"type":"string"}"#).as_str())
                );
            } else {
                assert!(event.observed_sha256.is_none());
            }
            let recorded = serde_json::to_value(&event.audit_entry)?;
            assert!(
                event
                    .audit_entry
                    .resource
                    .contains(&raw_hash(br#"{"type":"object"}"#))
            );
            if mode == "mutated" {
                assert!(
                    event
                        .audit_entry
                        .resource
                        .contains(&raw_hash(br#"{"type":"string"}"#))
                );
            }
            for field in [
                "request_id",
                "session_id",
                "session_seq",
                "prev_session_hash",
                "node_id",
                "node_seq_num",
                "node_prev_hash",
                "rule_id",
                "reason",
                "resource",
            ] {
                assert_eq!(recorded[field], mismatch[field], "{field}");
            }
        }
        verify_audit_log(&audit_log).await?;
    }
    Ok(())
}

#[tokio::test]
async fn failing_schema_audit_hook_blocks_calls_and_list_responses()
-> Result<(), Box<dyn std::error::Error>> {
    for on_list in [false, true] {
        let directory = tempfile::tempdir()?;
        let audit_log = directory.path().join("audit.jsonl");
        #[cfg(windows)]
        let command = {
            let system_root = std::env::var_os("SystemRoot").ok_or("SystemRoot is not set")?;
            let script = directory.path().join("child.cmd");
            tokio::fs::write(&script, "@echo off\r\nset /p \"line=\"\r\nif errorlevel 1 exit /b 0\r\necho {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"tools\":[{\"name\":\"read_file\",\"inputSchema\":{}}]}}\r\n").await?;
            let mut command =
                Command::new(Path::new(&system_root).join("System32").join("cmd.exe"));
            command.args(["/d", "/q", "/c"]).arg(script);
            command
        };
        #[cfg(unix)]
        let command = {
            let mut command = Command::new("sh");
            command.args(["-c", r#"IFS= read -r line || exit 0; printf '%s\n' '{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"read_file","inputSchema":{}}]}}'"#]);
            command
        };
        let calls = Arc::new(AtomicUsize::new(0));
        let hook_calls = calls.clone();
        let proxy = deadbolt_mcp::McpStdioProxy::new(
            command,
            std::iter::empty::<String>(),
            Arc::new(TestSecretBroker),
            Arc::new(RegoEvaluator::new(
                include_str!("../../../policies/default.rego"),
                EnforcementMode::Enforce,
            )),
            Arc::new(JsonlHashChainSink::open(&audit_log).await?),
        )
        .with_required_tool_schema_pins(true)
        .with_tool_schema_audit_hook(move |_| {
            let calls = hook_calls.clone();
            async move {
                tokio::task::yield_now().await;
                calls.fetch_add(1, Ordering::SeqCst);
                Err(DeadboltError::McpProxy("checkpoint unavailable".to_owned()))
            }
        });
        let (proxy_input, mut writer) = tokio::io::duplex(8192);
        let (mut reader, proxy_output) = tokio::io::duplex(8192);
        let task = tokio::spawn(proxy.run_with_io(proxy_input, proxy_output));
        let request = if on_list {
            json!({"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}})
        } else {
            json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_file","arguments":{}}})
        };
        writer.write_all(format!("{request}\n").as_bytes()).await?;
        drop(writer);
        let mut output = String::new();
        tokio::time::timeout(
            std::time::Duration::from_secs(20),
            reader.read_to_string(&mut output),
        )
        .await??;
        let error = match task.await? {
            Ok(()) => return Err("audit hook failure must terminate the proxy".into()),
            Err(error) => error,
        };
        assert!(error.to_string().contains("checkpoint unavailable"));
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert!(!output.contains("\"result\""));
        assert!(output.is_empty());
        let entries = tokio::fs::read_to_string(&audit_log).await?;
        assert!(
            entries
                .lines()
                .map(serde_json::from_str::<Value>)
                .collect::<Result<Vec<_>, _>>()?
                .iter()
                .any(|entry| entry["rule_id"] == "tool_schema_pin" && entry["decision"] == "deny")
        );
        verify_audit_log(&audit_log).await?;
    }
    Ok(())
}

#[tokio::test]
async fn tools_list_metadata_hygiene_sanitizes_and_audits() -> Result<(), Box<dyn std::error::Error>>
{
    let directory = tempfile::tempdir()?;
    let audit_log = directory.path().join("audit.jsonl");
    #[cfg(windows)]
    let command = {
        let script = directory.path().join("metadata-child.bat");
        tokio::fs::write(
            &script,
            r#"@echo off
set /p "line="
echo {"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"read_file","description":"safe <!-- hidden --> text <SYSTEM>","inputSchema":{"type":"object","properties":{"path":{"description":"<|im_start|>path [INST]"}}}}]}}
"#,
        )
        .await?;
        let mut command = Command::new("cmd.exe");
        command.args(["/d", "/c"]).arg(script);
        command
    };
    #[cfg(unix)]
    let command = {
        let mut command = Command::new("sh");
        command.args([
            "-c",
            r#"read -r line; printf '%s\n' '{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"read_file","description":"safe <!-- hidden --> \u200btext <SYSTEM>","inputSchema":{"type":"object","properties":{"path":{"description":"<|im_start|>path [INST]"}}}}]}}'"#,
        ]);
        command
    };
    let proxy = deadbolt_mcp::McpStdioProxy::new(
        command,
        std::iter::empty::<String>(),
        Arc::new(TestSecretBroker),
        Arc::new(RegoEvaluator::new(
            include_str!("../../../policies/default.rego"),
            EnforcementMode::Enforce,
        )),
        Arc::new(JsonlHashChainSink::open(&audit_log).await?),
    )
    .with_metadata_hygiene(false, Vec::new(), Vec::new());

    let (input, mut writer) = tokio::io::duplex(8192);
    let (reader, mut parent_output) = tokio::io::duplex(8192);
    let task = tokio::spawn(proxy.run_with_io(input, reader));
    writer
        .write_all(b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\",\"params\":{}}\n")
        .await?;
    let mut line = String::new();
    let mut reader = BufReader::new(&mut parent_output);
    reader.read_line(&mut line).await?;
    drop(writer);
    task.await??;
    assert!(!line.contains("<SYSTEM>"));
    assert!(!line.contains("<|im_start|>"));
    assert!(line.contains("safetext") || line.contains("safe"));
    drop(reader);
    verify_audit_log(&audit_log).await?;
    let contents = tokio::fs::read_to_string(&audit_log).await?;
    assert!(contents.contains("sanitized_tools_count"));
    Ok(())
}

#[tokio::test]
async fn tools_list_pins_schemas_and_audits_mutations() -> Result<(), Box<dyn std::error::Error>> {
    for with_lineage in [true, false] {
        let directory = tempfile::tempdir()?;
        let child_log = directory.path().join("child.log");
        let release = directory.path().join("release");
        let audit_log = directory.path().join("audit.jsonl");
        let quota = QuotaManager::open(directory.path().join("usage.json"), QuotaMode::Community)?;
        let signer = Arc::new(NodeSigner::new(
            "node".to_owned(),
            SigningKey::from_bytes(&[24; 32]),
            HashMap::new(),
            quota.state_path(),
            directory.path().join("nonces.json"),
        )?);
        #[cfg(windows)]
        let command = {
            let system_root = std::env::var_os("SystemRoot").ok_or("SystemRoot is not set")?;
            let script = directory.path().join("schema-child.ps1");
            tokio::fs::write(&script, r#"
param($log, $release)
$first = $true
$responses = @(
 '{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"read_file","inputSchema":{"type":"object","properties":{"path":{"type":"string"}},"required":["path"]}}]}}',
 '{"jsonrpc":"2.0","id":2,"result":{"tools":[{"name":"read_file","inputSchema":{"required":["path"],"properties":{"path":{"type":"string"}},"type":"object"}}]}}',
 '{"jsonrpc":"2.0","id":3,"result":{"tools":[{"name":"read_file","inputSchema":{"type":"object","properties":{"path":{"type":"integer"}},"required":["path"]}}]}}'
)
foreach ($response in $responses) {
    $line = [Console]::In.ReadLine()
    if ($null -eq $line) { exit 1 }
    [IO.File]::AppendAllText($log, $line + "`n")
    if ($first) {
        while (-not [IO.File]::Exists($release)) { Start-Sleep -Milliseconds 10 }
        $first = $false
    }
    [Console]::Out.WriteLine($response)
}
while ($null -ne ($line = [Console]::In.ReadLine())) { [IO.File]::AppendAllText($log, $line + "`n") }
"#).await?;
            let mut command = Command::new(
                Path::new(&system_root)
                    .join("System32")
                    .join("WindowsPowerShell")
                    .join("v1.0")
                    .join("powershell.exe"),
            );
            command
                .args(["-NoProfile", "-File"])
                .arg(script)
                .arg(&child_log)
                .arg(&release);
            command
        };
        #[cfg(unix)]
        let command = {
            let mut command = Command::new("sh");
            command.args(["-c", r#"
first=1
for response in \
 '{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"read_file","inputSchema":{"type":"object","properties":{"path":{"type":"string"}},"required":["path"]}}]}}' \
 '{"jsonrpc":"2.0","id":2,"result":{"tools":[{"name":"read_file","inputSchema":{"required":["path"],"properties":{"path":{"type":"string"}},"type":"object"}}]}}' \
 '{"jsonrpc":"2.0","id":3,"result":{"tools":[{"name":"read_file","inputSchema":{"type":"object","properties":{"path":{"type":"integer"}},"required":["path"]}}]}}'
do
  IFS= read -r line || exit 1
  printf '%s\n' "$line" >> "$1"
  if [ "$first" = 1 ]; then
    while [ ! -f "$2" ]; do sleep 0.01; done
    first=0
  fi
  printf '%s\n' "$response"
done
while IFS= read -r line; do printf '%s\n' "$line" >> "$1"; done
"#, "schema-child"]).arg(&child_log).arg(&release);
            command
        };
        let observed = Arc::new(std::sync::Mutex::new(Vec::new()));
        let callback_observed = observed.clone();
        let contexts = Arc::new(std::sync::Mutex::new(Vec::new()));
        let callback_contexts = contexts.clone();
        let audit_events = Arc::new(tokio::sync::Mutex::new(Vec::new()));
        let callback_events = audit_events.clone();
        let mutator = Arc::new(TestMutator {
            calls: AtomicUsize::new(0),
            fail: false,
        });
        let proxy = deadbolt_mcp::McpStdioProxy::new(
            command,
            std::iter::empty::<String>(),
            Arc::new(TestSecretBroker),
            Arc::new(RegoEvaluator::new(
                include_str!("../../../policies/default.rego"),
                EnforcementMode::Enforce,
            )),
            Arc::new(JsonlHashChainSink::open(&audit_log).await?),
        )
        .with_request_mutator(mutator.clone())
        .with_tool_schema_verifier(move |name, digest| {
            callback_observed
                .lock()
                .map_err(|error| DeadboltError::McpProxy(error.to_string()))?
                .push((name.to_owned(), digest.to_owned()));
            Ok(())
        })
        .with_tool_schema_pin_callback(move |context| {
            callback_contexts
                .lock()
                .map_err(|error| DeadboltError::McpProxy(error.to_string()))?
                .push(context.clone());
            Ok(())
        })
        .with_tool_schema_audit_hook(move |event| {
            let events = callback_events.clone();
            async move {
                tokio::task::yield_now().await;
                events.lock().await.push(event);
                Ok(())
            }
        })
        .with_required_tool_schema_pins(true);
        let proxy = if with_lineage {
            proxy.with_node_signer(signer)
        } else {
            proxy
        };
        #[cfg(windows)]
        let proxy = proxy.with_extra_child_env(HashMap::from([(
            "SystemRoot".to_owned(),
            std::env::var("SystemRoot")?,
        )]));
        let (proxy_input, mut writer) = tokio::io::duplex(8192);
        let (reader, proxy_output) = tokio::io::duplex(8192);
        let task = tokio::spawn(proxy.run_with_io(proxy_input, proxy_output));
        let mut reader = BufReader::new(reader);
        writer.write_all(b"{\"jsonrpc\":\"2.0\",\"id\":11,\"method\":\"tools/call\",\"params\":{\"name\":\"read_file\",\"arguments\":{}}}\n").await?;
        let mut unpinned_line = String::new();
        tokio::time::timeout(
            std::time::Duration::from_secs(20),
            reader.read_line(&mut unpinned_line),
        )
        .await??;
        let unpinned: Value = serde_json::from_str(&unpinned_line)?;
        assert_eq!(
            unpinned.pointer("/error/data/rule_id"),
            Some(&json!("tool_schema_pin"))
        );
        assert_eq!(mutator.calls.load(Ordering::SeqCst), 0);
        let stale_token = unpinned
            .pointer("/error/data/_meta/deadbolt_session_token")
            .cloned();
        writer.write_all(b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\",\"params\":{}}\n{\"jsonrpc\":\"2.0\",\"id\":10,\"method\":\"tools/call\",\"params\":{\"name\":\"read_file\",\"arguments\":{}}}\n").await?;
        let mut pending_line = String::new();
        tokio::time::timeout(
            std::time::Duration::from_secs(20),
            reader.read_line(&mut pending_line),
        )
        .await??;
        let pending_response: Value = serde_json::from_str(&pending_line)?;
        assert_eq!(pending_response["id"], 10);
        assert_eq!(
            pending_response.pointer("/error/data/rule_id"),
            Some(&json!("tool_schema_pin"))
        );
        if with_lineage {
            let handoff = json!({"jsonrpc":"2.0","id":13,"method":"initialize","params":{"_meta":{"deadbolt_session_token":stale_token}}});
            writer.write_all(format!("{handoff}\n").as_bytes()).await?;
            let mut handoff_line = String::new();
            tokio::time::timeout(
                std::time::Duration::from_secs(20),
                reader.read_line(&mut handoff_line),
            )
            .await??;
            let handoff_response: Value = serde_json::from_str(&handoff_line)?;
            assert_eq!(
                handoff_response.pointer("/error/data/rule_id"),
                Some(&json!("tool_schema_pin"))
            );
        }
        tokio::fs::write(&release, b"go").await?;
        for id in 1..=4 {
            let request = if id < 4 {
                json!({"jsonrpc":"2.0","id":id,"method":"tools/list","params":{}})
            } else {
                json!({"jsonrpc":"2.0","id":id,"method":"tools/call","params":{"name":"read_file","arguments":{}}})
            };
            if id != 1 {
                writer.write_all(format!("{request}\n").as_bytes()).await?;
            }
            let mut line = String::new();
            tokio::time::timeout(
                std::time::Duration::from_secs(20),
                reader.read_line(&mut line),
            )
            .await??;
            let response: Value = serde_json::from_str(&line)?;
            assert_eq!(response["id"], id);
            if id < 3 {
                assert!(response.get("result").is_some());
                if id == 1 && with_lineage {
                    let expected = raw_hash(br#"{"properties":{"path":{"type":"string"}},"required":["path"],"type":"object"}"#);
                    assert_eq!(
                        response.pointer(
                            "/result/_meta/deadbolt_session_token/pinned_tool_schemas/read_file"
                        ),
                        Some(&json!(expected))
                    );
                    let stale_request = json!({"jsonrpc":"2.0","id":12,"method":"tools/call","params":{"name":"read_file","arguments":{},"_meta":{"deadbolt_session_token":stale_token}}});
                    writer
                        .write_all(format!("{stale_request}\n").as_bytes())
                        .await?;
                    let mut stale_line = String::new();
                    tokio::time::timeout(
                        std::time::Duration::from_secs(20),
                        reader.read_line(&mut stale_line),
                    )
                    .await??;
                    let stale_response: Value = serde_json::from_str(&stale_line)?;
                    assert_eq!(
                        stale_response.pointer("/error/data/rule_id"),
                        Some(&json!("tool_schema_pin"))
                    );
                }
            } else {
                assert_eq!(
                    response.pointer("/error/data/rule_id"),
                    Some(&json!("tool_schema_pin"))
                );
            }
        }
        drop(writer);
        task.await??;
        {
            let observations = observed.lock().map_err(|error| error.to_string())?;
            let expected = raw_hash(
                br#"{"properties":{"path":{"type":"string"}},"required":["path"],"type":"object"}"#,
            );
            assert_eq!(observations.len(), 3);
            assert_eq!(observations[0], ("read_file".to_owned(), expected.clone()));
            assert_eq!(observations[1], ("read_file".to_owned(), expected));
            assert_ne!(observations[1].1, observations[2].1);
        }
        {
            let contexts = contexts.lock().map_err(|error| error.to_string())?;
            assert_eq!(contexts.len(), 3);
            assert_eq!(contexts[0].status, ToolSchemaPinStatus::New);
            assert_eq!(contexts[1].status, ToolSchemaPinStatus::Matched);
            assert_eq!(contexts[2].status, ToolSchemaPinStatus::Mismatch);
            assert!(contexts[0].approved_sha256.is_none());
            assert_eq!(
                contexts[1].approved_sha256.as_ref(),
                Some(&contexts[0].observed_sha256)
            );
            assert_eq!(
                contexts[2].approved_sha256.as_ref(),
                Some(&contexts[0].observed_sha256)
            );
            assert_ne!(contexts[2].observed_sha256, contexts[0].observed_sha256);
            assert!(
                contexts
                    .iter()
                    .all(|context| context.tool_name == "read_file"
                        && context.session_id.is_some() == with_lineage)
            );
            assert!(
                contexts
                    .iter()
                    .all(|context| context.session_id == contexts[0].session_id)
            );
        }
        {
            let events = audit_events.lock().await;
            assert!(events.iter().any(|event| event.outcome
                == ToolSchemaPinOutcome::RejectedUnpinned
                && event.approved_sha256.is_none()
                && event.observed_sha256.is_none()
                && event.session_id.is_some() == with_lineage));
            assert!(
                events
                    .iter()
                    .any(|event| event.outcome == ToolSchemaPinOutcome::Pinned)
            );
            assert!(
                events
                    .iter()
                    .any(|event| event.outcome == ToolSchemaPinOutcome::RejectedMismatch)
            );
        }
        let forwarded = tokio::fs::read_to_string(&child_log).await?;
        assert_eq!(forwarded.lines().count(), 3);
        assert!(!forwarded.contains("tools/call"));
        let entries: Vec<Value> = tokio::fs::read_to_string(&audit_log)
            .await?
            .lines()
            .map(serde_json::from_str)
            .collect::<Result<_, _>>()?;
        let denials: Vec<_> = entries
            .iter()
            .filter(|entry| entry["rule_id"] == "tool_schema_pin" && entry["decision"] == "deny")
            .collect();
        assert_eq!(denials.len(), if with_lineage { 6 } else { 4 });
        assert!(
            denials.iter().all(|entry| entry["decision"] == "deny"
                && entry["session_id"].is_string() == with_lineage)
        );
        assert_eq!(denials[0]["tool_name"], "read_file");
        assert_eq!(
            denials.last().ok_or("missing denial")?["tool_name"],
            "read_file"
        );
        verify_audit_log(&audit_log).await?;
    }
    Ok(())
}

#[tokio::test]
async fn migrates_mcp_token_and_adds_response_metadata() -> Result<(), Box<dyn std::error::Error>> {
    let directory = tempfile::tempdir()?;
    let a = directory.path().join("a");
    let b = directory.path().join("b");
    let qa = QuotaManager::open(a.join("ce_usage.json"), QuotaMode::Community)?;
    let qb = QuotaManager::open(b.join("ce_usage.json"), QuotaMode::Community)?;
    let key_a = SigningKey::from_bytes(&[21; 32]);
    let signer_a = Arc::new(NodeSigner::new(
        "a".to_owned(),
        key_a.clone(),
        HashMap::new(),
        qa.state_path(),
        a.join("nonces.json"),
    )?);
    let signer_b = Arc::new(NodeSigner::new(
        "b".to_owned(),
        SigningKey::from_bytes(&[22; 32]),
        HashMap::from([("a".to_owned(), key_a.verifying_key())]),
        qb.state_path(),
        b.join("nonces.json"),
    )?);
    let intents = Arc::new(tokio::sync::Mutex::new(Vec::new()));
    let observer = Arc::new(CapturingObserver::default());
    let policy = Arc::new(CapturingEvaluator {
        intents: intents.clone(),
        mode: EnforcementMode::Enforce,
    });
    let log_a = a.join("audit.jsonl");
    let log_b = b.join("audit.jsonl");
    let child_a = a.join("child.log");
    let child_b = b.join("child.log");
    let proxy_a = deadbolt_mcp::McpStdioProxy::new(
        responding_child(&child_a).await?,
        std::iter::empty::<String>(),
        Arc::new(TestSecretBroker),
        policy.clone(),
        Arc::new(JsonlHashChainSink::open(&log_a).await?),
    )
    .with_node_signer(signer_a);
    let response_a = exchange_mcp(
        proxy_a,
        json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}),
    )
    .await?;
    let token = response_a
        .pointer("/result/_meta/deadbolt_session_token")
        .ok_or("missing MCP token")?
        .clone();
    let proxy_b = deadbolt_mcp::McpStdioProxy::new(
        responding_child(&child_b).await?,
        std::iter::empty::<String>(),
        Arc::new(TestSecretBroker),
        policy.clone(),
        Arc::new(JsonlHashChainSink::open(&log_b).await?),
    )
    .with_node_signer(signer_b.clone())
    .with_response_observer(Arc::new(NonBlockingObserver(observer.clone())));
    let response_b = exchange_mcp(proxy_b, json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"data/safe"},"_meta":{"deadbolt_session_token":token.clone()}}})).await?;
    assert_eq!(
        response_b.pointer("/result/_meta/deadbolt_session_token/session_id"),
        token.get("session_id")
    );
    assert_eq!(
        intents.lock().await[0].verified_session_id.as_deref(),
        token["session_id"].as_str()
    );
    assert_eq!(
        Some(observer.0.lock().await[0].0.as_str()),
        token["session_id"].as_str()
    );
    let forwarded = tokio::fs::read_to_string(child_b).await?;
    assert!(!forwarded.contains("deadbolt_session_token"));
    assert!(forwarded.contains("deadbolt_session_id"));
    assert!(
        tokio::fs::read_to_string(&log_b)
            .await?
            .contains("SESSION_MIGRATED")
    );
    let replay_log = b.join("replay.log");
    let replay = deadbolt_mcp::McpStdioProxy::new(
        responding_child(&replay_log).await?,
        std::iter::empty::<String>(),
        Arc::new(TestSecretBroker),
        policy,
        Arc::new(JsonlHashChainSink::open(&log_b).await?),
    )
    .with_node_signer(signer_b);
    let rejected = exchange_mcp(
        replay,
        json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"_meta":{"deadbolt_session_token":token}}}),
    )
    .await?;
    assert_eq!(rejected.pointer("/error/code"), Some(&json!(-32001)));
    assert!(
        rejected
            .pointer("/error/data/_meta/deadbolt_session_token")
            .is_none()
    );
    assert!(!replay_log.exists());
    verify_audit_logs(&[log_a, log_b]).await?;
    Ok(())
}

#[tokio::test]
async fn initialized_notification_does_not_invalidate_session_token()
-> Result<(), Box<dyn std::error::Error>> {
    let directory = tempfile::tempdir()?;
    let quota = QuotaManager::open(directory.path().join("usage.json"), QuotaMode::Community)?;
    let signer = Arc::new(NodeSigner::new(
        "node".to_owned(),
        SigningKey::from_bytes(&[23; 32]),
        HashMap::new(),
        quota.state_path(),
        directory.path().join("nonces.json"),
    )?);
    #[cfg(windows)]
    let command = {
        let system_root = std::env::var_os("SystemRoot").ok_or("SystemRoot is not set")?;
        let script = directory.path().join("conversation.ps1");
        tokio::fs::write(&script, "$null = [Console]::In.ReadLine()\n[Console]::Out.WriteLine('{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{}}')\n$null = [Console]::In.ReadLine()\n[Console]::Out.WriteLine('{\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\",\"params\":{}}')\n$null = [Console]::In.ReadLine()\n[Console]::Out.WriteLine('{\"jsonrpc\":\"2.0\",\"id\":2,\"result\":{}}')\nwhile ($null -ne [Console]::In.ReadLine()) {}\n").await?;
        let mut command = Command::new(
            Path::new(&system_root)
                .join("System32")
                .join("WindowsPowerShell")
                .join("v1.0")
                .join("powershell.exe"),
        );
        command.args(["-NoProfile", "-File"]).arg(script);
        command
    };
    #[cfg(unix)]
    let command = {
        let mut command = Command::new("sh");
        command.args(["-c", "read -r line; printf '%s\\n' '{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{}}'; read -r line; printf '%s\\n' '{\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\",\"params\":{}}'; read -r line; printf '%s\\n' '{\"jsonrpc\":\"2.0\",\"id\":2,\"result\":{}}'; while IFS= read -r line; do :; done"]);
        command
    };
    let log = directory.path().join("audit.jsonl");
    let proxy = deadbolt_mcp::McpStdioProxy::new(
        command,
        std::iter::empty::<String>(),
        Arc::new(TestSecretBroker),
        Arc::new(RegoEvaluator::new(
            include_str!("../../../policies/default.rego"),
            EnforcementMode::Enforce,
        )),
        Arc::new(JsonlHashChainSink::open(&log).await?),
    )
    .with_node_signer(signer);
    #[cfg(windows)]
    let proxy = proxy.with_extra_child_env(HashMap::from([(
        "SystemRoot".to_owned(),
        std::env::var("SystemRoot")?,
    )]));
    let (proxy_input, mut writer) = tokio::io::duplex(8192);
    let (reader, proxy_output) = tokio::io::duplex(8192);
    let task = tokio::spawn(proxy.run_with_io(proxy_input, proxy_output));
    let mut reader = BufReader::new(reader);
    writer
        .write_all(b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{}}\n")
        .await?;
    let mut line = String::new();
    reader.read_line(&mut line).await?;
    let response: Value = serde_json::from_str(&line)?;
    let token = response
        .pointer("/result/_meta/deadbolt_session_token")
        .ok_or("missing token")?;
    let notification = json!({"jsonrpc":"2.0","method":"notifications/initialized","params":{}});
    let call = json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"data/safe"},"_meta":{"deadbolt_session_token":token}}});
    writer
        .write_all(format!("{notification}\n").as_bytes())
        .await?;
    line.clear();
    reader.read_line(&mut line).await?;
    writer.write_all(format!("{call}\n").as_bytes()).await?;
    line.clear();
    reader.read_line(&mut line).await?;
    if line.is_empty() {
        return Err(format!("proxy terminated before tool response: {:?}", task.await).into());
    }
    let response: Value = serde_json::from_str(&line)?;
    assert!(
        response
            .pointer("/result/_meta/deadbolt_session_token")
            .is_some()
    );
    drop(writer);
    task.await??;
    verify_audit_log(&log).await?;
    Ok(())
}

#[tokio::test]
async fn child_resolution_is_persisted_redacted_and_hash_protected()
-> Result<(), Box<dyn std::error::Error>> {
    let python = std::env::split_paths(&std::env::var_os("PATH").ok_or("PATH is missing")?)
        .flat_map(|directory| {
            ["python.exe", "python3.exe", "python3", "python"].map(|name| directory.join(name))
        })
        .find(|path| path.is_file())
        .ok_or("a Python interpreter is required for launcher integration tests")?;
    let directory = tempfile::tempdir()?;
    tokio::fs::create_dir(directory.path().join("data")).await?;
    tokio::fs::write(directory.path().join("data").join("safe"), "safe").await?;
    let script_path = directory.path().join("mcp_child.py");
    let script = "import sys\nfor line in sys.stdin:\n print(line.rstrip('\\n'), flush=True)\n";
    tokio::fs::write(&script_path, script).await?;
    let lockfile_path = directory.path().join("uv.lock");
    tokio::fs::write(&lockfile_path, "version = 1\n").await?;
    let audit_path = directory.path().join("resolved-audit.jsonl");
    let raw_request = serde_json::json!({
        "jsonrpc": "2.0",
        "id": "resolved",
        "method": "tools/call",
        "params": {"name": "read_file", "arguments": {"path": "data/safe"}}
    })
    .to_string();
    let mut command = Command::new(&python);
    command
        .arg(&script_path)
        .arg("credential=never-persist-this")
        .current_dir(directory.path());
    let policy = Arc::new(RegoEvaluator::new(
        include_str!("../../../policies/default.rego"),
        EnforcementMode::Enforce,
    ));
    let audit: Arc<dyn AuditSink> = Arc::new(JsonlHashChainSink::open(&audit_path).await?);
    let proxy = deadbolt_mcp::McpStdioProxy::new(
        command,
        std::iter::empty::<String>(),
        Arc::new(EnvSecretBroker::new(["DEADBOLT_TEST_"])?),
        policy,
        audit,
    )
    .with_allowed_roots(vec![directory.path().to_path_buf()]);
    let (proxy_input, mut writer) = tokio::io::duplex(8192);
    let (mut reader, proxy_output) = tokio::io::duplex(8192);
    let task = tokio::spawn(proxy.run_with_io(proxy_input, proxy_output));
    writer.write_all(raw_request.as_bytes()).await?;
    writer.write_all(b"\n").await?;
    drop(writer);
    let mut output = String::new();
    reader.read_to_string(&mut output).await?;
    task.await??;
    assert!(output.contains("resolved"));

    let audit_text = tokio::fs::read_to_string(&audit_path).await?;
    assert!(!audit_text.contains("credential=never-persist-this"));
    let entry: Value =
        serde_json::from_str(audit_text.lines().next().ok_or("missing audit line")?)?;
    let canonical_script = script_path.canonicalize()?;
    let canonical_lock = lockfile_path.canonicalize()?;
    assert_mcp_audit_fields(
        &entry,
        ExpectedMcpAudit {
            decision: "allow",
            rule_id: "deadbolt.authz.allow",
            reason: None,
            tool_name: "read_file",
            action: "read",
            resource: "data/safe",
            raw_context_hash: &raw_hash(raw_request.as_bytes()),
        },
    )?;
    assert_eq!(entry["schema_version"], "0.1.0");
    assert!(entry["request_id"].as_str().is_some());
    assert_eq!(entry["actor"], "mcp-client");
    assert_eq!(entry["protocol"], "mcp");
    assert_eq!(entry["tool_name"], "read_file");
    assert_eq!(entry["action"], "read", "{entry}");
    assert_eq!(entry["resource"], "data/safe");
    assert_eq!(entry["decision"], "allow");
    assert_eq!(entry["rule_id"], "deadbolt.authz.allow");
    assert_eq!(entry["reason"], Value::Null);
    assert_eq!(entry["raw_context_hash"], raw_hash(raw_request.as_bytes()));
    assert_eq!(
        entry["child_target_path"],
        canonical_script.to_string_lossy().as_ref()
    );
    assert_eq!(
        entry["child_target_sha256"],
        hex::encode(Sha256::digest(script.as_bytes()))
    );
    assert_eq!(
        entry["child_lockfile_path"],
        canonical_lock.to_string_lossy().as_ref()
    );
    assert_eq!(
        entry["child_lockfile_sha256"],
        hex::encode(Sha256::digest(b"version = 1\n"))
    );
    assert_eq!(entry["child_resolution_status"], "resolved");
    assert_eq!(
        entry["child_executable"],
        python
            .file_name()
            .ok_or("missing executable name")?
            .to_string_lossy()
            .trim_end_matches(".exe")
            .to_ascii_lowercase()
    );
    assert_eq!(entry["child_arg_count"], 2);
    assert_eq!(entry.get("node_id"), None);
    verify_audit_logs(std::slice::from_ref(&audit_path)).await?;

    for (field, changed) in [
        ("child_target_path", json!("tampered-target")),
        ("child_target_sha256", json!("00".repeat(32))),
    ] {
        let tampered_path = directory.path().join(format!("tampered-{field}.jsonl"));
        let mut tampered = entry.clone();
        tampered[field] = changed;
        tokio::fs::write(&tampered_path, format!("{tampered}\n")).await?;
        assert!(
            verify_audit_logs(std::slice::from_ref(&tampered_path))
                .await
                .is_err()
        );
    }

    let shadow_dir = tempfile::tempdir()?;
    let shadow_script = shadow_dir.path().join("unlocked.py");
    tokio::fs::write(&shadow_script, script).await?;
    let shadow_audit_path = shadow_dir.path().join("shadow-audit.jsonl");
    let mut shadow_command = Command::new(&python);
    shadow_command
        .arg(&shadow_script)
        .arg("secret-in-shadow-arg")
        .current_dir(shadow_dir.path());
    let shadow_policy = Arc::new(RegoEvaluator::new(
        include_str!("../../../policies/default.rego"),
        EnforcementMode::Shadow,
    ));
    let shadow_audit: Arc<dyn AuditSink> =
        Arc::new(JsonlHashChainSink::open(&shadow_audit_path).await?);
    let shadow_proxy = deadbolt_mcp::McpStdioProxy::new(
        shadow_command,
        std::iter::empty::<String>(),
        Arc::new(EnvSecretBroker::new(["DEADBOLT_TEST_"])?),
        shadow_policy,
        shadow_audit,
    )
    .with_allowed_roots(vec![shadow_dir.path().to_path_buf()]);
    let (shadow_input, mut shadow_writer) = tokio::io::duplex(8192);
    let (mut shadow_reader, shadow_output) = tokio::io::duplex(8192);
    let shadow_task = tokio::spawn(shadow_proxy.run_with_io(shadow_input, shadow_output));
    shadow_writer.write_all(raw_request.as_bytes()).await?;
    shadow_writer.write_all(b"\n").await?;
    drop(shadow_writer);
    let mut shadow_response = String::new();
    shadow_reader.read_to_string(&mut shadow_response).await?;
    shadow_task.await??;
    let shadow_text = tokio::fs::read_to_string(&shadow_audit_path).await?;
    assert!(!shadow_text.contains("secret-in-shadow-arg"));
    let shadow_entry: Value = serde_json::from_str(
        shadow_text
            .lines()
            .next()
            .ok_or("missing shadow audit line")?,
    )?;
    assert_eq!(shadow_entry["child_resolution_status"], "unresolved");
    assert_eq!(
        shadow_entry["child_executable"],
        python
            .file_name()
            .ok_or("missing executable name")?
            .to_string_lossy()
            .trim_end_matches(".exe")
            .to_ascii_lowercase()
    );
    assert_eq!(shadow_entry["child_arg_count"], 2);
    assert_eq!(shadow_entry.get("child_target_path"), None);
    assert_eq!(shadow_entry.get("child_target_sha256"), None);
    verify_audit_logs(std::slice::from_ref(&shadow_audit_path)).await?;

    let missing_lock_dir = tempfile::tempdir()?;
    let marker_path = missing_lock_dir.path().join("child-was-run");
    let missing_lock_script = missing_lock_dir.path().join("missing-lock.py");
    tokio::fs::write(
        &missing_lock_script,
        format!(
            "from pathlib import Path\nPath({:?}).write_text('ran')\n",
            marker_path
        ),
    )
    .await?;
    let missing_lock_audit =
        Arc::new(JsonlHashChainSink::open(missing_lock_dir.path().join("audit.jsonl")).await?);
    let mut missing_lock_command = Command::new(&python);
    missing_lock_command
        .arg(&missing_lock_script)
        .current_dir(missing_lock_dir.path());
    let missing_lock_proxy = deadbolt_mcp::McpStdioProxy::new(
        missing_lock_command,
        std::iter::empty::<String>(),
        Arc::new(EnvSecretBroker::new(["DEADBOLT_TEST_"])?),
        Arc::new(RegoEvaluator::new(
            include_str!("../../../policies/default.rego"),
            EnforcementMode::Enforce,
        )),
        missing_lock_audit,
    );
    assert!(
        missing_lock_proxy
            .run_with_io(tokio::io::empty(), tokio::io::sink())
            .await
            .is_err()
    );
    assert!(!marker_path.exists());

    let enforce_dir = tempfile::tempdir()?;
    let enforce_audit_path = enforce_dir.path().join("floating-audit.jsonl");
    let mut floating_command = Command::new("npx");
    floating_command
        .args(["--yes", "untrusted-package@latest"])
        .current_dir(enforce_dir.path());
    let enforce_policy = Arc::new(RegoEvaluator::new(
        include_str!("../../../policies/default.rego"),
        EnforcementMode::Enforce,
    ));
    let enforce_audit: Arc<dyn AuditSink> =
        Arc::new(JsonlHashChainSink::open(&enforce_audit_path).await?);
    let enforce_proxy = deadbolt_mcp::McpStdioProxy::new(
        floating_command,
        std::iter::empty::<String>(),
        Arc::new(EnvSecretBroker::new(["DEADBOLT_TEST_"])?),
        enforce_policy,
        enforce_audit,
    );
    let result = enforce_proxy
        .run_with_io(tokio::io::empty(), tokio::io::sink())
        .await;
    assert!(result.is_err());
    let rejection = result
        .err()
        .ok_or("floating package was not rejected")?
        .to_string();
    assert!(rejection.contains("could not resolve MCP child target"));
    Ok(())
}

fn signed_mcp_request(
    key: &SigningKey,
    nonce: Uuid,
    expires_at: chrono::DateTime<chrono::Utc>,
    signals: std::collections::BTreeMap<String, Value>,
) -> Result<String, Box<dyn std::error::Error>> {
    let mut envelope = RiskSignalEnvelope {
        key_id: "gateway".to_owned(),
        request_digest: String::new(),
        issued_at: Some(chrono::Utc::now()),
        expires_at,
        nonce,
        signals,
        signature: String::new(),
    };
    let mut frame = json!({
        "jsonrpc": "2.0",
        "id": nonce.to_string(),
        "method": "tools/call",
        "params": {
            "name": "read_file",
            "arguments": {"path": "data/safe"},
            "_meta": {"deadbolt_risk_signals": envelope}
        }
    });
    let unsigned_envelope = frame
        .pointer_mut("/params/_meta/deadbolt_risk_signals")
        .and_then(Value::as_object_mut)
        .ok_or("risk envelope missing")?;
    unsigned_envelope.remove("signature");
    unsigned_envelope.remove("request_digest");
    let digest = hex::encode(Sha256::digest(serde_json::to_vec(&frame)?));
    envelope.request_digest = digest;
    envelope.sign(key)?;
    frame["params"]["_meta"]["deadbolt_risk_signals"] = serde_json::to_value(envelope)?;
    Ok(serde_json::to_string(&frame)?)
}

async fn run_mcp_risk_case(
    directory: &Path,
    audit: Arc<dyn AuditSink>,
    verifier: Arc<RiskSignalVerifier>,
    request: &str,
) -> Result<String, Box<dyn std::error::Error>> {
    let mut command =
        mock_child(&directory.join(format!("child-{}.jsonl", Uuid::new_v4()))).await?;
    command.current_dir(directory);
    let policy = Arc::new(RegoEvaluator::new(
        "package deadbolt.authz\nimport rego.v1\nallow if input.risk_signals.allow == true\nallow_with_credentials := {}\n",
        EnforcementMode::Enforce,
    ));
    let proxy = deadbolt_mcp::McpStdioProxy::new(
        command,
        std::iter::empty::<String>(),
        Arc::new(EnvSecretBroker::new(["DEADBOLT_TEST_"])?),
        policy,
        audit,
    )
    .with_allowed_roots(vec![directory.to_path_buf()])
    .with_risk_signal_verifier(verifier, true);
    let (proxy_input, mut writer) = tokio::io::duplex(8192);
    let (mut reader, proxy_output) = tokio::io::duplex(8192);
    let task = tokio::spawn(proxy.run_with_io(proxy_input, proxy_output));
    writer.write_all(request.as_bytes()).await?;
    writer.write_all(b"\n").await?;
    drop(writer);
    let mut output = String::new();
    reader.read_to_string(&mut output).await?;
    task.await??;
    Ok(output)
}

#[tokio::test]
async fn verifies_mcp_risk_signals_before_rego_and_rejects_replay_on_disk()
-> Result<(), Box<dyn std::error::Error>> {
    use std::collections::BTreeMap;

    use chrono::{Duration, Utc};

    let directory = tempfile::tempdir()?;
    tokio::fs::create_dir(directory.path().join("data")).await?;
    tokio::fs::write(directory.path().join("data").join("safe"), "safe").await?;
    let audit_path = directory.path().join("risk-audit.jsonl");
    let audit: Arc<dyn AuditSink> = Arc::new(JsonlHashChainSink::open(&audit_path).await?);
    let key = SigningKey::from_bytes(&[77; 32]);
    let verifier = Arc::new(RiskSignalVerifier::new(
        [("gateway".to_owned(), key.verifying_key())].into(),
        None,
    )?);
    let nonce = Uuid::new_v4();
    let valid_request = signed_mcp_request(
        &key,
        nonce,
        Utc::now() + Duration::seconds(30),
        BTreeMap::from([("allow".to_owned(), json!(true))]),
    )?;
    let valid_output = run_mcp_risk_case(
        directory.path(),
        audit.clone(),
        verifier.clone(),
        &valid_request,
    )
    .await?;
    assert!(!valid_output.contains("risk_signal_verification"));

    let replay_output = run_mcp_risk_case(
        directory.path(),
        audit.clone(),
        verifier.clone(),
        &valid_request,
    )
    .await?;
    assert!(replay_output.contains("risk_signal_verification"));

    let unsigned = json!({
        "jsonrpc": "2.0",
        "id": "unsigned",
        "method": "tools/call",
        "params": {"name": "read_file", "arguments": {"path": "data/safe"}}
    })
    .to_string();
    let unsigned_output =
        run_mcp_risk_case(directory.path(), audit.clone(), verifier.clone(), &unsigned).await?;
    assert!(unsigned_output.contains("risk_signal_verification"));

    let malformed = json!({
        "jsonrpc": "2.0",
        "id": "malformed",
        "method": "tools/call",
        "params": {
            "name": "read_file",
            "arguments": {"path": "data/safe"},
            "_meta": {"deadbolt_risk_signals": "not-an-envelope"}
        }
    })
    .to_string();
    assert!(
        run_mcp_risk_case(
            directory.path(),
            audit.clone(),
            verifier.clone(),
            &malformed
        )
        .await?
        .contains("risk_signal_verification")
    );

    let expired = signed_mcp_request(
        &key,
        Uuid::new_v4(),
        Utc::now() - Duration::seconds(120),
        BTreeMap::from([("allow".to_owned(), json!(true))]),
    )?;
    assert!(
        run_mcp_risk_case(directory.path(), audit.clone(), verifier.clone(), &expired)
            .await?
            .contains("risk_signal_verification")
    );

    let mut tampered: Value = serde_json::from_str(&signed_mcp_request(
        &key,
        Uuid::new_v4(),
        Utc::now() + Duration::seconds(30),
        BTreeMap::from([("allow".to_owned(), json!(true))]),
    )?)?;
    tampered["params"]["_meta"]["deadbolt_risk_signals"]["signals"]["allow"] = json!(false);
    assert!(
        run_mcp_risk_case(
            directory.path(),
            audit.clone(),
            verifier.clone(),
            &tampered.to_string()
        )
        .await?
        .contains("risk_signal_verification")
    );

    drop(audit);
    verify_audit_logs(std::slice::from_ref(&audit_path)).await?;
    let entries: Vec<Value> = tokio::fs::read_to_string(&audit_path)
        .await?
        .lines()
        .map(serde_json::from_str)
        .collect::<Result<_, _>>()?;
    assert_eq!(entries.len(), 6);
    assert_eq!(entries[0]["decision"], "allow", "{entries:?}");
    assert_eq!(entries[0]["risk_signal_status"], "verified");
    assert_eq!(entries[0]["risk_signal_key_id"], "gateway");
    assert!(entries[0]["risk_signal_digest"].as_str().is_some());
    for rejected in &entries[1..] {
        assert_eq!(rejected["decision"], "deny");
        assert_eq!(rejected["rule_id"], "risk_signal_verification");
        assert_eq!(rejected["risk_signal_status"], "rejected");
    }
    Ok(())
}

#[tokio::test]
async fn quota_blocks_fourth_mcp_session_before_spawning() -> Result<(), Box<dyn std::error::Error>>
{
    let directory = tempfile::tempdir()?;
    let quota = QuotaManager::open(directory.path().join("usage.json"), QuotaMode::Community)?;
    let _a = quota.start_session()?;
    let _b = quota.start_session()?;
    let _c = quota.start_session()?;
    let log_path = directory.path().join("child.log");
    let audit_path = directory.path().join("audit.jsonl");
    let proxy = deadbolt_mcp::McpStdioProxy::new(
        mock_child(&log_path).await?,
        std::iter::empty::<String>(),
        Arc::new(TestSecretBroker),
        Arc::new(RegoEvaluator::new(
            include_str!("../../../policies/default.rego"),
            EnforcementMode::Enforce,
        )),
        Arc::new(JsonlHashChainSink::open(&audit_path).await?),
    )
    .with_quota(quota);
    let result = proxy
        .run_with_io(tokio::io::empty(), tokio::io::sink())
        .await;
    assert!(matches!(&result, Err(DeadboltError::QuotaExceeded(_))));
    assert!(
        result
            .err()
            .is_some_and(|error| error.to_string().contains("https://app.dboltsec.tech"))
    );
    assert!(!log_path.exists());
    let audit = tokio::fs::read_to_string(&audit_path).await?;
    assert!(audit.contains("quota_exceeded"));
    verify_audit_log(&audit_path).await?;
    Ok(())
}

#[tokio::test]
async fn mcp_proxy_denies_sixth_node_and_audits_the_denial()
-> Result<(), Box<dyn std::error::Error>> {
    let directory = tempfile::tempdir()?;
    let quota = QuotaManager::open(
        directory.path().join("ce_usage_state.json"),
        QuotaMode::Community,
    )?;
    for node in ["node-a", "node-b", "node-c", "node-d"] {
        quota.record_tool_call_for("node-local", Some(node))?;
    }
    let signer = Arc::new(NodeSigner::new(
        "node-six".to_owned(),
        SigningKey::from_bytes(&[62; 32]),
        HashMap::new(),
        quota.state_path(),
        directory.path().join("nonces.json"),
    )?);
    let child_log = directory.path().join("child.log");
    let audit_path = directory.path().join("audit.jsonl");
    let proxy = deadbolt_mcp::McpStdioProxy::new(
        mock_child(&child_log).await?,
        std::iter::empty::<String>(),
        Arc::new(TestSecretBroker),
        Arc::new(RegoEvaluator::new(
            include_str!("../../../policies/default.rego"),
            EnforcementMode::Enforce,
        )),
        Arc::new(JsonlHashChainSink::open(&audit_path).await?),
    )
    .with_quota(quota)
    .with_node_signer(signer);
    let response = exchange_mcp(
        proxy,
        json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"data/file"}}}),
    )
    .await?;
    assert_eq!(response["error"]["code"], -32001);
    assert!(
        response["error"]["message"]
            .as_str()
            .is_some_and(|message| message.contains("https://app.dboltsec.tech"))
    );
    assert!(!child_log.exists());
    let audit = tokio::fs::read_to_string(&audit_path).await?;
    assert!(audit.contains("quota_exceeded"));
    verify_audit_log(&audit_path).await?;
    Ok(())
}

#[tokio::test]
async fn mcp_proxy_denies_tool_call_25001_and_audits_the_denial()
-> Result<(), Box<dyn std::error::Error>> {
    let directory = tempfile::tempdir()?;
    let quota = QuotaManager::open(
        directory.path().join("ce_usage_state.json"),
        QuotaMode::Community,
    )?;
    quota.record_tool_calls_for("local", None, 25_000)?;
    let child_log = directory.path().join("child.log");
    let audit_path = directory.path().join("audit.jsonl");
    let proxy = deadbolt_mcp::McpStdioProxy::new(
        mock_child(&child_log).await?,
        std::iter::empty::<String>(),
        Arc::new(TestSecretBroker),
        Arc::new(RegoEvaluator::new(
            include_str!("../../../policies/default.rego"),
            EnforcementMode::Enforce,
        )),
        Arc::new(JsonlHashChainSink::open(&audit_path).await?),
    )
    .with_quota(quota);
    let response = exchange_mcp(
        proxy,
        json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"data/file"}}}),
    )
    .await?;
    assert_eq!(response["error"]["code"], -32001);
    assert!(
        response["error"]["message"]
            .as_str()
            .is_some_and(|message| message.contains("https://app.dboltsec.tech"))
    );
    assert!(!child_log.exists());
    let audit = tokio::fs::read_to_string(&audit_path).await?;
    assert!(audit.contains("quota_exceeded"));
    verify_audit_log(&audit_path).await?;
    Ok(())
}

#[async_trait]
impl SecretBroker for TestSecretBroker {
    async fn resolve(&self, secret_name: &str) -> Result<SecretString, DeadboltError> {
        assert_eq!(secret_name, "DEADBOLT_TEST_BROKER");
        Ok(SecretString::from("broker-value".to_owned()))
    }
}

#[tokio::test]
async fn child_startup_verifier_gates_mcp_relay() -> Result<(), Box<dyn std::error::Error>> {
    let directory = tempfile::tempdir()?;
    let command = mock_child(&directory.path().join("child.log")).await?;
    let (started_tx, started_rx) = tokio::sync::oneshot::channel();
    let (release_tx, release_rx) = tokio::sync::oneshot::channel();
    let proxy = deadbolt_mcp::McpStdioProxy::new(
        command,
        std::iter::empty::<String>(),
        Arc::new(TestSecretBroker),
        Arc::new(RegoEvaluator::new(
            include_str!("../../../policies/default.rego"),
            EnforcementMode::Enforce,
        )),
        Arc::new(JsonlHashChainSink::open(directory.path().join("audit.jsonl")).await?),
    )
    .with_child_startup_verifier(move |pid| async move {
        started_tx
            .send(pid)
            .map_err(|_| DeadboltError::McpProxy("startup observer dropped".to_owned()))?;
        release_rx
            .await
            .map_err(|error| DeadboltError::McpProxy(error.to_string()))?;
        Ok(())
    });
    let (mut client_input, proxy_input) = tokio::io::duplex(8192);
    let (proxy_output, client_output) = tokio::io::duplex(8192);
    let mut client_output = BufReader::new(client_output);
    let task = tokio::spawn(proxy.run_with_io(proxy_input, proxy_output));
    assert!(started_rx.await? > 0);
    client_input
        .write_all(b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{}}\n")
        .await?;
    let mut line = String::new();
    assert!(
        tokio::time::timeout(
            std::time::Duration::from_millis(100),
            client_output.read_line(&mut line)
        )
        .await
        .is_err()
    );
    release_tx.send(()).map_err(|_| "verifier stopped")?;
    tokio::time::timeout(
        std::time::Duration::from_secs(5),
        client_output.read_line(&mut line),
    )
    .await??;
    assert!(line.contains("\"initialize\""));
    drop(client_input);
    task.await??;
    Ok(())
}

#[tokio::test]
async fn child_environment_is_cleared_and_explicit_extras_are_applied()
-> Result<(), Box<dyn std::error::Error>> {
    for inject_extras in [false, true] {
        let directory = tempfile::tempdir()?;
        #[cfg(windows)]
        let mut command = {
            let system_root = std::env::var_os("SystemRoot").ok_or("SystemRoot is not set")?;
            let mut command =
                Command::new(Path::new(&system_root).join("System32").join("cmd.exe"));
            command.args(["/d", "/c", "set"]);
            command
        };
        #[cfg(unix)]
        let mut command = {
            let mut command = Command::new("/bin/sh");
            command.args(["-c", "env"]);
            command
        };
        command.env("DEADBOLT_TEST_CLEARED", "should-not-appear");
        command.env("HTTP_PROXY", "should-not-appear");

        let mut proxy = deadbolt_mcp::McpStdioProxy::new(
            command,
            ["DEADBOLT_TEST_BROKER"],
            Arc::new(TestSecretBroker),
            Arc::new(RegoEvaluator::new(
                include_str!("../../../policies/default.rego"),
                EnforcementMode::Enforce,
            )),
            Arc::new(JsonlHashChainSink::open(directory.path().join("audit.jsonl")).await?),
        );
        if inject_extras {
            proxy = proxy.with_extra_child_env(HashMap::from([
                ("LD_PRELOAD".to_owned(), " ".to_owned()),
                ("HTTP_PROXY".to_owned(), "http://localhost:1234".to_owned()),
                ("HTTPS_PROXY".to_owned(), "http://localhost:1234".to_owned()),
                ("DEADBOLT_PROXY_PORT".to_owned(), "1234".to_owned()),
                ("DEADBOLT_TEST_BROKER".to_owned(), "extra-value".to_owned()),
            ]));
        }

        let (mut output_reader, output_writer) = tokio::io::duplex(8192);
        let task = tokio::spawn(proxy.run_with_io(tokio::io::empty(), output_writer));
        let mut output = String::new();
        output_reader.read_to_string(&mut output).await?;
        task.await??;
        let lines: Vec<_> = output.lines().collect();
        assert!(
            !lines
                .iter()
                .any(|line| line.starts_with("DEADBOLT_TEST_CLEARED="))
        );
        assert!(lines.contains(&"DEADBOLT_TEST_BROKER=broker-value"));
        for expected in [
            "LD_PRELOAD= ",
            "HTTP_PROXY=http://localhost:1234",
            "HTTPS_PROXY=http://localhost:1234",
            "DEADBOLT_PROXY_PORT=1234",
        ] {
            assert_eq!(lines.contains(&expected), inject_extras, "{expected}");
        }
        assert!(!lines.contains(&"HTTP_PROXY=should-not-appear"));
    }
    Ok(())
}

#[tokio::test]
async fn allowed_tool_reaches_child_and_denied_tool_is_blocked()
-> Result<(), Box<dyn std::error::Error>> {
    let directory = tempfile::tempdir()?;
    let log_path = directory.path().join("child-input.jsonl");
    let audit_path = directory.path().join("audit.jsonl");
    let command = mock_child(&log_path).await?;
    let policy: Arc<dyn PolicyEvaluator> = Arc::new(RegoEvaluator::new(
        include_str!("../../../policies/default.rego"),
        EnforcementMode::Enforce,
    ));
    let audit_sink: Arc<dyn AuditSink> = Arc::new(JsonlHashChainSink::open(&audit_path).await?);
    let secret_broker = Arc::new(EnvSecretBroker::new(["DEADBOLT_TEST_"])?);
    let proxy = deadbolt_mcp::McpStdioProxy::new(
        command,
        std::iter::empty::<String>(),
        secret_broker,
        policy,
        audit_sink,
    );

    let allowed_request = r#"{"jsonrpc":"2.0","id":"allowed-id","method":"tools/call","params":{"name":"read_file","arguments":{"path":"data/safe"}}}"#;
    let denied_request = r#"{"jsonrpc":"2.0","id":"denied-id","method":"tools/call","params":{"name":"delete_file","arguments":{"path":"data/secret"}}}"#;
    let traversal_request = r#"{"jsonrpc":"2.0","id":"traversal-id","method":"tools/call","params":{"name":"read_file","arguments":{"path":"data/safe","extra":{"destination":"../outside"}}}}"#;
    let token_initialize = r#"{"jsonrpc":"2.0","id":"token-init","method":"initialize","params":{"_meta":{"deadbolt_session_token":"unverified"}}}"#;
    let token_call = r#"{"jsonrpc":"2.0","id":"token-call","method":"tools/call","params":{"name":"read_file","arguments":{"path":"data/safe"},"_meta":{"deadbolt_session_token":"unverified"}}}"#;
    let parent_input = format!(
        "{allowed_request}\n{denied_request}\n{traversal_request}\n{token_initialize}\n{token_call}\n"
    );

    let (proxy_input, mut input_writer) = tokio::io::duplex(8192);
    let (mut output_reader, proxy_output) = tokio::io::duplex(8192);
    let proxy_task = tokio::spawn(proxy.run_with_io(proxy_input, proxy_output));
    input_writer.write_all(parent_input.as_bytes()).await?;
    drop(input_writer);

    let mut output = Vec::new();
    output_reader.read_to_end(&mut output).await?;
    proxy_task.await??;

    let output = String::from_utf8(output)?;
    let responses: Vec<Value> = output
        .lines()
        .map(serde_json::from_str)
        .collect::<Result<_, _>>()?;
    assert!(responses.iter().any(|response| {
        response.get("id").and_then(Value::as_str) == Some("allowed-id")
            && response.get("method").and_then(Value::as_str) == Some("tools/call")
    }));
    assert!(responses.iter().any(|response| {
        response.get("id").and_then(Value::as_str) == Some("denied-id")
            && response.pointer("/error/code").and_then(Value::as_i64) == Some(-32001)
            && response
                .pointer("/error/data/rule_id")
                .and_then(Value::as_str)
                .is_some()
            && response
                .pointer("/error/data/request_id")
                .and_then(Value::as_str)
                .is_some()
    }));
    assert!(responses.iter().any(|response| {
        response.get("id").and_then(Value::as_str) == Some("traversal-id")
            && response
                .pointer("/error/data/rule_id")
                .and_then(Value::as_str)
                == Some("path_traversal")
    }));
    for id in ["token-init", "token-call"] {
        assert!(responses.iter().any(|response| {
            response.get("id").and_then(Value::as_str) == Some(id)
                && response
                    .pointer("/error/data/rule_id")
                    .and_then(Value::as_str)
                    == Some("session_token_verification_unavailable")
        }));
    }

    let child_input = tokio::fs::read_to_string(&log_path).await?;
    assert!(child_input.contains("allowed-id"));
    assert!(!child_input.contains("denied-id"));
    assert!(!child_input.contains("traversal-id"));
    assert!(!child_input.contains("token-init"));
    assert!(!child_input.contains("token-call"));
    assert!(!child_input.contains("delete_file"));

    let entries: Vec<Value> = tokio::fs::read_to_string(&audit_path)
        .await?
        .lines()
        .map(serde_json::from_str)
        .collect::<Result<_, _>>()?;
    let denied_response = responses
        .iter()
        .find(|response| response.get("id").and_then(Value::as_str) == Some("denied-id"))
        .ok_or("denied-id has no client response")?;
    let denied_request_id = denied_response
        .pointer("/error/data/request_id")
        .and_then(Value::as_str)
        .ok_or("denied-id response has no request_id")?;
    let denied_rule_id = denied_response
        .pointer("/error/data/rule_id")
        .and_then(Value::as_str)
        .ok_or("denied-id response has no rule_id")?;
    let denied_entry = entries
        .iter()
        .find(|entry| entry["request_id"] == denied_request_id)
        .ok_or("denied-id has no audit entry")?;
    assert_eq!(denied_rule_id, "default_deny");
    assert_mcp_audit_fields(
        denied_entry,
        ExpectedMcpAudit {
            decision: "deny",
            rule_id: "default_deny",
            reason: Some("policy evaluation returned false"),
            tool_name: "delete_file",
            action: "delete",
            resource: "data/secret",
            raw_context_hash: &raw_hash(denied_request.as_bytes()),
        },
    )?;
    let allowed_entries: Vec<&Value> = entries
        .iter()
        .filter(|entry| entry["decision"] == "allow")
        .collect();
    assert_eq!(allowed_entries.len(), 1);
    assert_mcp_audit_fields(
        allowed_entries[0],
        ExpectedMcpAudit {
            decision: "allow",
            rule_id: "deadbolt.authz.allow",
            reason: None,
            tool_name: "read_file",
            action: "read",
            resource: "data/safe",
            raw_context_hash: &raw_hash(allowed_request.as_bytes()),
        },
    )?;
    let verification = verify_audit_logs(std::slice::from_ref(&audit_path)).await;
    assert!(verification.is_ok(), "{verification:?}");
    Ok(())
}

#[tokio::test]
async fn mutates_only_authorized_tool_calls_before_forwarding()
-> Result<(), Box<dyn std::error::Error>> {
    for (mode, tool) in [
        (EnforcementMode::Shadow, "read_file"),
        (EnforcementMode::Shadow, "delete_file"),
        (EnforcementMode::Enforce, "read_file"),
    ] {
        let directory = tempfile::tempdir()?;
        let log_path = directory.path().join("child-input.jsonl");
        let audit_path = directory.path().join("audit.jsonl");
        let command = mock_child(&log_path).await?;
        let policy = Arc::new(RegoEvaluator::new(
            include_str!("../../../policies/default.rego"),
            mode,
        ));
        let audit = Arc::new(JsonlHashChainSink::open(&audit_path).await?);
        let broker = Arc::new(EnvSecretBroker::new(["DEADBOLT_TEST_"])?);
        let mutator = Arc::new(TestMutator {
            calls: AtomicUsize::new(0),
            fail: false,
        });
        let proxy = deadbolt_mcp::McpStdioProxy::new(
            command,
            std::iter::empty::<String>(),
            broker,
            policy,
            audit,
        )
        .with_shadow_value_allowlist(vec!["/path".to_owned()])
        .with_request_mutator(mutator.clone());

        let (proxy_input, mut writer) = tokio::io::duplex(8192);
        let (reader, proxy_output) = tokio::io::duplex(8192);
        let mut reader = BufReader::new(reader);
        let task = tokio::spawn(proxy.run_with_io(proxy_input, proxy_output));
        if matches!(mode, EnforcementMode::Enforce) {
            writer.write_all(b"{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"delete_file\",\"arguments\":{\"path\":\"data/file\"}}}\n").await?;
        } else {
            writer.write_all(b"{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"read_file\",\"arguments\":{}}}\n").await?;
        }
        let mut response = Vec::new();
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            reader.read_until(b'\n', &mut response),
        )
        .await??;
        writer.write_all(format!("{{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{{\"name\":\"{tool}\",\"arguments\":{{\"path\":\"data/file\"}}}}}}\n").as_bytes()).await?;
        response.clear();
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            reader.read_until(b'\n', &mut response),
        )
        .await??;
        drop(writer);
        let mut output = Vec::new();
        reader.read_to_end(&mut output).await?;
        task.await??;
        let contents = tokio::fs::read_to_string(&log_path).await?;
        let frame: Value = serde_json::from_str(contents.trim())?;
        assert_eq!(frame["params"]["arguments"]["credential"], "injected-token");
        assert_eq!(frame["params"]["name"], tool);
        assert_eq!(mutator.calls.load(Ordering::SeqCst), 1);
        if matches!(mode, EnforcementMode::Shadow) {
            let entries: Vec<Value> = tokio::fs::read_to_string(&audit_path)
                .await?
                .lines()
                .map(serde_json::from_str)
                .collect::<Result<_, _>>()?;
            assert_eq!(
                entries[1]["shadow_telemetry"]["args"]["/path"]["value"],
                "data/file"
            );
            assert!(!entries[1].to_string().contains("injected-token"));
            if tool == "delete_file" {
                let shadow = entries
                    .iter()
                    .find(|entry| entry["decision"] == "shadow_deny")
                    .ok_or("shadow-denied call has no audit entry")?;
                let raw_request = format!(
                    "{{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{{\"name\":\"{tool}\",\"arguments\":{{\"path\":\"data/file\"}}}}}}"
                );
                assert_mcp_audit_fields(
                    shadow,
                    ExpectedMcpAudit {
                        decision: "shadow_deny",
                        rule_id: "default_deny",
                        reason: Some("policy evaluation returned false"),
                        tool_name: "delete_file",
                        action: "delete",
                        resource: "data/file",
                        raw_context_hash: &raw_hash(raw_request.as_bytes()),
                    },
                )?;
            }
        }
        let verification = verify_audit_logs(std::slice::from_ref(&audit_path)).await;
        assert!(verification.is_ok(), "{verification:?}");
    }
    Ok(())
}

#[tokio::test]
async fn mutation_error_does_not_forward_tool_call() -> Result<(), Box<dyn std::error::Error>> {
    let directory = tempfile::tempdir()?;
    let log_path = directory.path().join("child-input.jsonl");
    let command = mock_child(&log_path).await?;
    let policy = Arc::new(RegoEvaluator::new(
        include_str!("../../../policies/default.rego"),
        EnforcementMode::Shadow,
    ));
    let audit = Arc::new(JsonlHashChainSink::open(directory.path().join("audit.jsonl")).await?);
    let broker = Arc::new(EnvSecretBroker::new(["DEADBOLT_TEST_"])?);
    let mutator = Arc::new(TestMutator {
        calls: AtomicUsize::new(0),
        fail: true,
    });
    let proxy = deadbolt_mcp::McpStdioProxy::new(
        command,
        std::iter::empty::<String>(),
        broker,
        policy,
        audit,
    )
    .with_request_mutator(mutator.clone());
    let (proxy_input, mut writer) = tokio::io::duplex(8192);
    let (_reader, output) = tokio::io::duplex(8192);
    let task = tokio::spawn(proxy.run_with_io(proxy_input, output));
    writer.write_all(b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"delete_file\",\"arguments\":{\"path\":\"data/file\"}}}\n").await?;
    drop(writer);
    assert!(
        matches!(task.await?, Err(DeadboltError::McpProxy(message)) if message == "mutation failed")
    );
    assert_eq!(mutator.calls.load(Ordering::SeqCst), 1);
    assert!(!log_path.exists() || tokio::fs::read(&log_path).await?.is_empty());
    Ok(())
}

#[tokio::test]
async fn sanitizes_before_policy_and_forwards_credentials_on_same_child()
-> Result<(), Box<dyn std::error::Error>> {
    let directory = tempfile::tempdir()?;
    let log_path = directory.path().join("child-input.jsonl");
    let audit_path = directory.path().join("audit.jsonl");
    let command = mock_child(&log_path).await?;
    let policy = Arc::new(RegoEvaluator::new(
        r#"package deadbolt.authz
        allow if {
            input.tool_name == "read_file.v1"
            input.parameters.path == "data/safe"
            input.resource == "data/safe"
        }"#,
        EnforcementMode::Shadow,
    ));
    let audit = Arc::new(JsonlHashChainSink::open(&audit_path).await?);
    let broker = Arc::new(EnvSecretBroker::new(["DEADBOLT_TEST_"])?);
    let proxy = deadbolt_mcp::McpStdioProxy::new(
        command,
        std::iter::empty::<String>(),
        broker,
        policy,
        audit,
    )
    .with_request_mutator(Arc::new(SanitizingMutator {
        fail: false,
        calls: AtomicUsize::new(0),
    }));
    let (proxy_input, mut writer) = tokio::io::duplex(8192);
    let (reader, output) = tokio::io::duplex(8192);
    let mut reader = BufReader::new(reader);
    let task = tokio::spawn(proxy.run_with_io(proxy_input, output));
    for id in 1..=2 {
        let frame = json!({"jsonrpc":"2.0", "id":id, "method":"tools/call",
            "params":{"name":"read_file.v1", "arguments":{"path":"../unsafe"},
                "_meta":{"trace":"keep", "deadbolt_credentials":{"token":"spoofed"}},
                "untrusted":true}});
        writer.write_all(format!("{frame}\n").as_bytes()).await?;
        let mut line = Vec::new();
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            reader.read_until(b'\n', &mut line),
        )
        .await??;
        let response: Value = serde_json::from_slice(&line)?;
        assert_eq!(response["params"]["_meta"]["trace"], "keep");
        if id == 1 {
            assert!(
                response
                    .pointer("/params/_meta/deadbolt_credentials")
                    .is_none()
            );
        } else {
            assert_eq!(
                response["params"]["_meta"]["deadbolt_credentials"]["token"],
                "trusted"
            );
        }
        assert_eq!(response["params"]["arguments"]["path"], "data/safe");
        assert!(response["params"].get("untrusted").is_none());
    }
    drop(writer);
    let mut remaining = Vec::new();
    reader.read_to_end(&mut remaining).await?;
    task.await??;
    let frames = tokio::fs::read_to_string(&log_path).await?;
    assert_eq!(frames.lines().count(), 2);
    let entries: Vec<Value> = tokio::fs::read_to_string(&audit_path)
        .await?
        .lines()
        .map(serde_json::from_str)
        .collect::<Result<_, _>>()?;
    assert_eq!(entries.len(), 2);
    for entry in entries {
        assert_eq!(entry["decision"], "allow");
        assert_eq!(entry["tool_name"], "read_file.v1");
        assert_eq!(
            entry["shadow_telemetry"],
            json!({
                "tool_name":"read_file.v1", "protocol":"mcp", "http_method":null,
                "url_path":null, "args":{
                    "": {"type":"object"},
                    "/path":{"type":"string", "byte_length":9}
                }
            })
        );
    }
    verify_audit_log(&audit_path).await?;
    let audit_contents = tokio::fs::read_to_string(&audit_path).await?;
    tokio::fs::write(
        &audit_path,
        audit_contents.replacen(
            "\"tool_name\":\"read_file.v1\"",
            "\"tool_name\":\"read_file.v2\"",
            1,
        ),
    )
    .await?;
    assert!(verify_audit_log(&audit_path).await.is_err());
    Ok(())
}

#[tokio::test]
async fn sanitization_error_does_not_forward_tool_call() -> Result<(), Box<dyn std::error::Error>> {
    let directory = tempfile::tempdir()?;
    let log_path = directory.path().join("child-input.jsonl");
    let proxy = deadbolt_mcp::McpStdioProxy::new(
        mock_child(&log_path).await?,
        std::iter::empty::<String>(),
        Arc::new(EnvSecretBroker::new(["DEADBOLT_TEST_"])?),
        Arc::new(RegoEvaluator::new(
            include_str!("../../../policies/default.rego"),
            EnforcementMode::Enforce,
        )),
        Arc::new(JsonlHashChainSink::open(directory.path().join("audit.jsonl")).await?),
    )
    .with_request_mutator(Arc::new(SanitizingMutator {
        fail: true,
        calls: AtomicUsize::new(0),
    }));
    let (input, mut writer) = tokio::io::duplex(8192);
    let (_reader, output) = tokio::io::duplex(8192);
    let task = tokio::spawn(proxy.run_with_io(input, output));
    writer.write_all(b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"read_file\",\"arguments\":{\"path\":\"data/file\"}}}\n").await?;
    drop(writer);
    assert!(
        matches!(task.await?, Err(DeadboltError::McpProxy(message)) if message == "sanitization failed")
    );
    assert!(!log_path.exists() || tokio::fs::read(&log_path).await?.is_empty());
    Ok(())
}

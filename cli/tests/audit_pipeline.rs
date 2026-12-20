use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    process::Command,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};

use async_trait::async_trait;
use axum::{
    Router,
    body::Body,
    extract::State,
    http::{Request, StatusCode},
    routing::any,
};
use deadbolt_core::{
    AuditSink, DeadboltError, EnforcementMode, JsonlHashChainSink, PolicyEvaluator, RegoEvaluator,
    SecretBroker, verify_audit_logs,
};
use deadbolt_http::{HttpProxyConfig, HttpReverseProxy, SecretHeaderMapping};
use secrecy::SecretString;
use sha2::{Digest, Sha256};
use tokio::net::TcpListener;
use tower::ServiceExt;
use uuid::Uuid;

struct TestSecretBroker;

#[async_trait]
impl SecretBroker for TestSecretBroker {
    async fn resolve(&self, _secret_name: &str) -> Result<SecretString, DeadboltError> {
        Ok(SecretString::from("do-not-persist-this-secret"))
    }
}

async fn count_upstream(State(requests): State<Arc<AtomicUsize>>) -> StatusCode {
    requests.fetch_add(1, Ordering::SeqCst);
    StatusCode::NO_CONTENT
}

fn raw_hash(method: &str, path_and_query: &str, body: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(method.as_bytes());
    hasher.update([0]);
    hasher.update(path_and_query.as_bytes());
    hasher.update([0]);
    hasher.update(body);
    hex::encode(hasher.finalize())
}

#[tokio::test]
async fn compiles_policy_proxies_requests_and_verifies_disk_audit()
-> Result<(), Box<dyn std::error::Error>> {
    let directory = tempfile::tempdir()?;
    let yaml_path = directory.path().join("policy.yaml");
    let yaml = r#"
apiVersion: deadbolt.io/v1alpha1
kind: AgentPolicy
metadata:
  name: cli-e2e
  version: "1"
spec:
  defaultAction: deny
  tools:
    - name: safe_http
      protocol: http
      httpRules:
        methods: [GET]
        urlPattern: "^/safe$"
"#;
    tokio::fs::write(&yaml_path, yaml).await?;
    let yaml = tokio::fs::read_to_string(&yaml_path).await?;
    let direct_rego = deadbolt_compiler::compile_yaml(&yaml)?;
    let policy_path = directory.path().join("compiled.rego");
    let cli_output = Command::new(env!("CARGO_BIN_EXE_deadbolt"))
        .args([
            "policy",
            "compile",
            "--in",
            yaml_path.to_str().ok_or("YAML path is not UTF-8")?,
            "--out",
            policy_path.to_str().ok_or("policy path is not UTF-8")?,
        ])
        .output()?;
    assert!(
        cli_output.status.success(),
        "{}",
        String::from_utf8_lossy(&cli_output.stderr)
    );
    let rego = tokio::fs::read_to_string(&policy_path).await?;
    assert_eq!(rego, direct_rego);
    let yaml_hash = rego
        .lines()
        .next()
        .and_then(|line| line.strip_prefix("# yaml_sha256: "))
        .ok_or("compiled policy is missing its YAML hash")?;
    assert_eq!(yaml_hash, hex::encode(Sha256::digest(yaml.as_bytes())));
    let bundle_hash = rego
        .lines()
        .nth(1)
        .and_then(|line| line.strip_prefix("# rego_bundle_sha256: "))
        .ok_or("compiled policy is missing its bundle hash")?;
    let body = rego
        .splitn(3, '\n')
        .nth(2)
        .ok_or("compiled policy is missing its Rego body")?;
    assert_eq!(bundle_hash, hex::encode(Sha256::digest(body.as_bytes())));
    assert!(body.contains("# policy_name: \"cli-e2e\""));
    assert!(body.contains("# policy_default_action: deny"));

    let upstream_requests = Arc::new(AtomicUsize::new(0));
    let upstream_listener =
        TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)).await?;
    let upstream_address = upstream_listener.local_addr()?;
    let upstream = Router::new()
        .fallback(any(count_upstream))
        .with_state(upstream_requests.clone());
    let upstream_task = tokio::spawn(async move { axum::serve(upstream_listener, upstream).await });

    let audit_path = directory.path().join("audit.jsonl");
    let audit: Arc<dyn AuditSink> = Arc::new(JsonlHashChainSink::open(&audit_path).await?);
    let policy: Arc<dyn PolicyEvaluator> =
        Arc::new(RegoEvaluator::new(rego, EnforcementMode::Enforce));
    let proxy_config = HttpProxyConfig {
        upstream_url: reqwest::Url::parse(&format!("http://{upstream_address}"))?,
        bind_address: "127.0.0.1:0".parse()?,
        max_body_bytes: 4096,
        upstream_secret_header: SecretHeaderMapping::new("token", "authorization", "Bearer ")?,
        allowed_private_hosts: vec!["127.0.0.1".to_owned()],
    };
    let proxy = HttpReverseProxy::new(
        proxy_config,
        policy,
        audit.clone(),
        Arc::new(TestSecretBroker),
    )?
    .router();
    let allowed = proxy
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/safe")
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(allowed.status(), StatusCode::NO_CONTENT);
    let denied = proxy
        .clone()
        .oneshot(
            Request::builder()
                .method("DELETE")
                .uri("/safe")
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(denied.status(), StatusCode::FORBIDDEN);
    assert_eq!(upstream_requests.load(Ordering::SeqCst), 1);

    drop(proxy);
    drop(audit);
    let lines = tokio::fs::read_to_string(&audit_path).await?;
    assert!(!lines.contains("do-not-persist-this-secret"));
    let entries: Vec<serde_json::Value> = lines
        .lines()
        .map(serde_json::from_str)
        .collect::<Result<_, _>>()?;
    assert_eq!(entries.len(), 2);
    for (entry, method, decision, rule_id, reason) in [
        (&entries[0], "get", "allow", "deadbolt.authz.allow", None),
        (
            &entries[1],
            "delete",
            "deny",
            "default_deny",
            Some("policy evaluation returned false"),
        ),
    ] {
        let timestamp = entry["timestamp"].as_str().ok_or("missing timestamp")?;
        let parsed = chrono::DateTime::parse_from_rfc3339(timestamp)?;
        assert_eq!(
            parsed.to_rfc3339_opts(chrono::SecondsFormat::AutoSi, true),
            timestamp
        );
        let request_id =
            Uuid::parse_str(entry["request_id"].as_str().ok_or("missing request_id")?)?;
        assert_eq!(entry["request_id"], request_id.to_string());
        assert_eq!(entry["actor"], "http-client");
        assert_eq!(entry["protocol"], "http");
        assert_eq!(entry.get("tool_name"), None);
        assert_eq!(entry["action"], method);
        assert_eq!(entry["resource"], "/safe");
        assert_eq!(entry["decision"], decision);
        assert_eq!(entry["rule_id"], rule_id);
        assert_eq!(entry["reason"].as_str(), reason);
        assert_eq!(
            entry["raw_context_hash"],
            raw_hash(method.to_ascii_uppercase().as_str(), "/safe", b"")
        );
        assert_eq!(entry["schema_version"], "0.1.0");
        assert_eq!(entry.get("shadow_telemetry"), None);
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
            assert_eq!(entry.get(field), None, "{field}");
        }
    }

    let verification = verify_audit_logs(std::slice::from_ref(&audit_path)).await;
    assert!(verification.is_ok(), "{verification:?}");
    let tampered_path = directory.path().join("tampered.jsonl");
    let mut tampered = entries;
    tampered[1]["rule_id"] = serde_json::json!("tampered");
    let tampered_content = tampered
        .iter()
        .map(serde_json::Value::to_string)
        .collect::<Vec<_>>()
        .join("\n")
        + "\n";
    tokio::fs::write(&tampered_path, tampered_content).await?;
    assert!(verify_audit_logs(&[tampered_path]).await.is_err());

    upstream_task.abort();
    Ok(())
}

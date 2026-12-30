use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};

use async_trait::async_trait;
use axum::{
    Router,
    body::Body,
    extract::{State, connect_info::ConnectInfo},
    http::{HeaderValue, Request, StatusCode},
    response::IntoResponse,
    routing::any,
};
use deadbolt_core::{
    AuditSink, CanonicalIntent, DeadboltError, EnforcementMode, HttpMutationContext,
    JsonlHashChainSink, NodeSigner, NoopRequestMutator, PolicyDecision, PolicyEvaluator,
    QuotaManager, QuotaMode, RegoEvaluator, RequestMutator, ResponseContext, ResponseObserver,
    RiskSignalEnvelope, RiskSignalVerifier, SecretBroker, SessionHandoffToken, verify_audit_log,
    verify_audit_logs,
};
use deadbolt_http::{HttpProxyConfig, HttpReverseProxy, SecretHeaderMapping};
use ed25519_dalek::SigningKey;
use reqwest::Url;
use secrecy::SecretString;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
    sync::oneshot,
    time::{Duration, sleep, timeout},
};
use tower::ServiceExt;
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
async fn caller_authorization_reaches_policy_but_not_upstream_or_audit()
-> Result<(), Box<dyn std::error::Error>> {
    let address: SocketAddr = "127.0.0.1:0".parse()?;
    let listener = TcpListener::bind(address).await?;
    let upstream_address = listener.local_addr()?;
    let upstream = UpstreamState {
        requests: Arc::new(AtomicUsize::new(0)),
        expected_authorization: HeaderValue::from_static("Bearer upstream-secret"),
    };
    let requests = upstream.requests.clone();
    let (shutdown, signal) = oneshot::channel::<()>();
    let task = tokio::spawn(async move {
        axum::serve(
            listener,
            Router::new()
                .fallback(any(mock_upstream))
                .with_state(upstream),
        )
        .with_graceful_shutdown(async {
            let _ = signal.await;
        })
        .await
    });
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("audit.jsonl");
    let captured = Arc::new(tokio::sync::Mutex::new(Vec::new()));
    let proxy = HttpReverseProxy::new(
        HttpProxyConfig {
            upstream_url: Url::parse(&format!("http://{upstream_address}"))?,
            bind_address: address,
            max_body_bytes: 4096,
            allowed_private_hosts: vec!["127.0.0.1".to_owned()],
            upstream_secret_header: SecretHeaderMapping::new("token", "authorization", "Bearer ")?,
        },
        Arc::new(AuthEchoEvaluator(captured.clone())),
        Arc::new(JsonlHashChainSink::open(&path).await?),
        Arc::new(TestSecretBroker {
            expected_name: "token".to_owned(),
            token: "upstream-secret".to_owned(),
        }),
    )?;
    for authorization in [Some("Bearer caller-test-token"), None] {
        let mut builder = Request::builder()
            .uri("/resource")
            .header("x-trusted-user-claims", r#"{"sub":"spoofed"}"#);
        if let Some(value) = authorization {
            builder = builder.header("authorization", value);
        }
        let response = proxy
            .router()
            .oneshot(builder.body(Body::from(
                r#"{"user":{"sub":"spoofed"},"trusted_user_claims":{"sub":"spoofed"}}"#,
            ))?)
            .await?;
        assert_eq!(response.status(), StatusCode::OK);
    }
    let duplicate = Request::builder()
        .uri("/resource")
        .header("authorization", "Bearer first")
        .header("authorization", "Bearer second")
        .body(Body::empty())?;
    assert_eq!(
        proxy.router().oneshot(duplicate).await?.status(),
        StatusCode::BAD_REQUEST
    );
    let invalid = Request::builder()
        .uri("/resource")
        .header("authorization", HeaderValue::from_bytes(&[0xff])?)
        .body(Body::empty())?;
    assert_eq!(
        proxy.router().oneshot(invalid).await?.status(),
        StatusCode::BAD_REQUEST
    );
    let captured = captured.lock().await;
    assert_eq!(captured.len(), 2);
    assert_eq!(
        captured[0].caller_auth_header.as_deref(),
        Some("Bearer caller-test-token")
    );
    assert_eq!(captured[1].caller_auth_header, None);
    for intent in captured.iter() {
        assert_eq!(intent.trusted_user_claims, None);
        assert_eq!(intent.parameters["trusted_user_claims"]["sub"], "spoofed");
    }
    assert_eq!(requests.load(Ordering::SeqCst), 2);
    let audit = tokio::fs::read_to_string(&path).await?;
    assert!(!audit.contains("caller-test-token"));
    assert!(!audit.contains("caller_auth_header"));
    verify_audit_log(&path).await?;
    let _ = shutdown.send(());
    task.await??;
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
        Err(DeadboltError::HttpProxy("observer failed".to_owned()))
    }
}

#[tokio::test]
async fn response_observer_reports_bytes_and_respects_shadow_and_http_methods()
-> Result<(), Box<dyn std::error::Error>> {
    let address: SocketAddr = "127.0.0.1:0".parse()?;
    let listener = TcpListener::bind(address).await?;
    let upstream_address = listener.local_addr()?;
    let (shutdown, signal) = oneshot::channel::<()>();
    let task = tokio::spawn(async move {
        axum::serve(listener, Router::new().fallback(any(|| async { "abcdef" })))
            .with_graceful_shutdown(async {
                let _ = signal.await;
            })
            .await
    });
    let directory = tempfile::tempdir()?;
    let audit_path = directory.path().join("audit.jsonl");
    let audit = Arc::new(JsonlHashChainSink::open(&audit_path).await?);
    let config = HttpProxyConfig {
        upstream_url: Url::parse(&format!("http://{upstream_address}"))?,
        bind_address: address,
        max_body_bytes: 4096,
        allowed_private_hosts: vec!["127.0.0.1".to_owned()],
        upstream_secret_header: SecretHeaderMapping::new("token", "authorization", "Bearer ")?,
    };
    let broker = Arc::new(TestSecretBroker {
        expected_name: "token".to_owned(),
        token: "secret".to_owned(),
    });
    let intents = Arc::new(tokio::sync::Mutex::new(Vec::new()));
    let observer = Arc::new(CapturingObserver::default());
    for (mode, method, mutation) in [
        (EnforcementMode::Shadow, "GET", false),
        (EnforcementMode::Shadow, "HEAD", false),
        (EnforcementMode::Shadow, "OPTIONS", false),
        (EnforcementMode::Shadow, "POST", true),
        (EnforcementMode::Enforce, "POST", true),
    ] {
        let proxy = HttpReverseProxy::new(
            config.clone(),
            Arc::new(CapturingEvaluator {
                intents: intents.clone(),
                mode,
            }),
            audit.clone(),
            broker.clone(),
        )?
        .with_response_observer(observer.clone());
        let request = Request::builder()
            .method(method)
            .uri("/resource")
            .header("x-deadbolt-session-id", "untrusted")
            .body(Body::from("abc"))?;
        let response = proxy.router().oneshot(request).await?;
        assert_eq!(
            response.status(),
            if mode == EnforcementMode::Shadow {
                StatusCode::OK
            } else {
                StatusCode::FORBIDDEN
            }
        );
        let captured = intents.lock().await;
        let intent = captured.last().ok_or("missing intent")?;
        assert_eq!(
            intent.verified_session_id.as_deref(),
            Some("process-scoped")
        );
        assert_eq!(intent.is_mutation, Some(mutation));
        assert_eq!(
            intent
                .circuit_observation
                .as_ref()
                .map(|value| value.window_mutation_count),
            Some(u64::from(mutation))
        );
    }
    let proxy = HttpReverseProxy::new(
        config.clone(),
        Arc::new(CapturingEvaluator {
            intents: intents.clone(),
            mode: EnforcementMode::Shadow,
        }),
        audit.clone(),
        broker.clone(),
    )?
    .with_circuit_breaker(Arc::new(deadbolt_core::CircuitBreaker::new(
        deadbolt_core::CircuitBreakerConfig {
            max_response_bytes: 5,
            ..Default::default()
        },
        true,
    )));
    let response = proxy
        .router()
        .oneshot(Request::builder().uri("/resource").body(Body::empty())?)
        .await?;
    assert_eq!(response.status(), StatusCode::OK);
    let proxy = HttpReverseProxy::new(
        config,
        Arc::new(CapturingEvaluator {
            intents: intents.clone(),
            mode: EnforcementMode::Enforce,
        }),
        audit.clone(),
        broker,
    )?
    .with_response_observer(Arc::new(FailingObserver));
    let response = proxy
        .router()
        .oneshot(Request::builder().uri("/resource").body(Body::empty())?)
        .await?;
    assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
    let observed = observer.0.lock().await;
    assert_eq!(observed.len(), 5);
    assert_eq!(
        observed[0],
        ("process-scoped".to_owned(), 3, 6, EnforcementMode::Shadow)
    );
    assert_eq!(
        observed[4],
        ("process-scoped".to_owned(), 3, 6, EnforcementMode::Enforce)
    );
    drop(observed);
    let entries: Vec<Value> = tokio::fs::read_to_string(&audit_path)
        .await?
        .lines()
        .map(serde_json::from_str)
        .collect::<Result<_, _>>()?;
    assert_eq!(
        entries
            .iter()
            .filter(|entry| entry["rule_id"] == "CIRCUIT_BREAKER_VOLUME"
                && entry["decision"] == "shadow_deny"
                && entry["reason"] == "would_block")
            .count(),
        5
    );
    assert!(
        entries.iter().any(
            |entry| entry["rule_id"] == "CIRCUIT_BREAKER_VOLUME" && entry["decision"] == "deny"
        )
    );
    verify_audit_log(&audit_path).await?;
    shutdown.send(()).map_err(|_| "upstream stopped")?;
    task.await??;
    Ok(())
}

fn http_raw_hash(method: &str, path_and_query: &str, body: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(method.as_bytes());
    hasher.update([0]);
    hasher.update(path_and_query.as_bytes());
    hasher.update([0]);
    hasher.update(body);
    hex::encode(hasher.finalize())
}

fn assert_http_audit_fields(
    entry: &serde_json::Value,
    decision: &str,
    rule_id: &str,
    reason: Option<&str>,
    action: &str,
    resource: &str,
    raw_context_hash: &str,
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
    assert_eq!(entry["actor"], "http-client");
    assert_eq!(entry["protocol"], "http");
    assert_eq!(entry.get("tool_name"), None);
    assert_eq!(entry["action"], action);
    assert_eq!(entry["resource"], resource);
    assert_eq!(entry["decision"], decision);
    assert_eq!(entry["rule_id"], rule_id);
    assert_eq!(entry["reason"].as_str(), reason);
    assert_eq!(entry["raw_context_hash"], raw_context_hash);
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

#[async_trait]
impl RequestMutator for TestMutator {
    async fn mutate_mcp_call(
        &self,
        _params: &mut serde_json::Value,
        _meta: &serde_json::Value,
    ) -> Result<(), DeadboltError> {
        Err(DeadboltError::HttpProxy("unexpected MCP call".to_owned()))
    }

    async fn mutate_http_request(
        &self,
        headers: &mut axum::http::HeaderMap,
        meta: &serde_json::Value,
    ) -> Result<(), DeadboltError> {
        assert_eq!(meta["decision"], "shadow_deny");
        assert_eq!(meta["rule_id"], "default_deny");
        assert!(meta["reason"].as_str().is_some());
        assert!(meta["request_id"].as_str().is_some());
        self.calls.fetch_add(1, Ordering::SeqCst);
        if self.fail {
            return Err(DeadboltError::HttpProxy("mutation failed".to_owned()));
        }
        headers.insert("authorization", HeaderValue::from_static("Bearer mutated"));
        Ok(())
    }
}

struct SanitizingMutator {
    stage: Arc<AtomicUsize>,
    fail: bool,
}

#[async_trait]
impl RequestMutator for SanitizingMutator {
    async fn sanitize_http_request(
        &self,
        headers: &mut axum::http::HeaderMap,
    ) -> Result<(), DeadboltError> {
        self.stage.fetch_add(1, Ordering::SeqCst);
        if self.fail {
            return Err(DeadboltError::HttpProxy("sanitization failed".to_owned()));
        }
        headers.remove("x-spoofed");
        Ok(())
    }

    async fn mutate_mcp_call(
        &self,
        _params: &mut serde_json::Value,
        _meta: &serde_json::Value,
    ) -> Result<(), DeadboltError> {
        Err(DeadboltError::HttpProxy("unexpected MCP call".to_owned()))
    }

    async fn mutate_http_request(
        &self,
        headers: &mut axum::http::HeaderMap,
        _meta: &serde_json::Value,
    ) -> Result<(), DeadboltError> {
        assert!(headers.get("x-spoofed").is_none());
        assert_eq!(self.stage.load(Ordering::SeqCst), 2);
        self.stage.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
}

struct StagedEvaluator {
    stage: Arc<AtomicUsize>,
    inner: RegoEvaluator,
}

#[async_trait]
impl PolicyEvaluator for StagedEvaluator {
    async fn evaluate(&self, intent: &CanonicalIntent) -> Result<PolicyDecision, DeadboltError> {
        assert_eq!(self.stage.load(Ordering::SeqCst), 1);
        self.stage.fetch_add(1, Ordering::SeqCst);
        self.inner.evaluate(intent).await
    }

    fn shadow_mode(&self) -> bool {
        self.inner.shadow_mode()
    }
}

#[derive(Clone)]
struct UpstreamState {
    requests: Arc<AtomicUsize>,
    expected_authorization: HeaderValue,
}

struct TestSecretBroker {
    expected_name: String,
    token: String,
}

#[async_trait]
impl SecretBroker for TestSecretBroker {
    async fn resolve(&self, secret_name: &str) -> Result<SecretString, DeadboltError> {
        if secret_name != self.expected_name {
            return Err(DeadboltError::SecretResolution(
                "test broker received an unexpected secret name".to_owned(),
            ));
        }
        Ok(SecretString::from(self.token.clone()))
    }
}

async fn mock_upstream(
    State(state): State<UpstreamState>,
    request: Request<Body>,
) -> impl IntoResponse {
    state.requests.fetch_add(1, Ordering::SeqCst);
    if request.headers().get("authorization") == Some(&state.expected_authorization) {
        (
            StatusCode::OK,
            [("x-upstream-result", "received-token")],
            "upstream response",
        )
            .into_response()
    } else {
        (StatusCode::UNAUTHORIZED, "missing or invalid token").into_response()
    }
}

fn signed_http_risk_header(
    key: &SigningKey,
    nonce: Uuid,
    expires_at: chrono::DateTime<chrono::Utc>,
    request_digest: &str,
    allow: bool,
) -> Result<String, Box<dyn std::error::Error>> {
    let mut envelope = RiskSignalEnvelope {
        key_id: "gateway".to_owned(),
        request_digest: request_digest.to_owned(),
        issued_at: None,
        expires_at,
        nonce,
        signals: [("allow".to_owned(), json!(allow))].into(),
        signature: String::new(),
    };
    envelope.sign(key)?;
    Ok(serde_json::to_string(&envelope)?)
}

async fn send_risk_http_request(
    router: Router,
    risk_header: Option<&str>,
) -> Result<StatusCode, Box<dyn std::error::Error>> {
    let mut request = Request::builder().method("GET").uri("/resource");
    if let Some(header) = risk_header {
        request = request.header("x-deadbolt-risk-signals", header);
    }
    let response = router.oneshot(request.body(Body::empty())?).await?;
    Ok(response.status())
}

#[tokio::test]
async fn verifies_http_risk_signals_and_audits_unsigned_expired_tampered_and_replayed()
-> Result<(), Box<dyn std::error::Error>> {
    use chrono::{Duration, Utc};

    let upstream_listener = TcpListener::bind("127.0.0.1:0").await?;
    let upstream_address = upstream_listener.local_addr()?;
    let expected_authorization = HeaderValue::from_static("Bearer risk-test-token");
    let upstream_requests = Arc::new(AtomicUsize::new(0));
    let upstream_router = Router::new()
        .fallback(any(mock_upstream))
        .with_state(UpstreamState {
            requests: upstream_requests.clone(),
            expected_authorization,
        });
    let (upstream_shutdown, upstream_shutdown_signal) = oneshot::channel::<()>();
    let upstream_task = tokio::spawn(async move {
        axum::serve(upstream_listener, upstream_router)
            .with_graceful_shutdown(async {
                let _ = upstream_shutdown_signal.await;
            })
            .await
    });

    let directory = tempfile::tempdir()?;
    let audit_path = directory.path().join("risk-audit.jsonl");
    let audit: Arc<dyn AuditSink> = Arc::new(JsonlHashChainSink::open(&audit_path).await?);
    let key = SigningKey::from_bytes(&[78; 32]);
    let verifier = Arc::new(RiskSignalVerifier::new(
        [("gateway".to_owned(), key.verifying_key())].into(),
        None,
    )?);
    let policy = Arc::new(RegoEvaluator::new(
        "package deadbolt.authz\nimport rego.v1\nallow if input.risk_signals.allow == true\nallow_with_credentials := {}\n",
        EnforcementMode::Enforce,
    ));
    let config = HttpProxyConfig {
        upstream_url: Url::parse(&format!("http://{upstream_address}"))?,
        bind_address: "127.0.0.1:0".parse()?,
        max_body_bytes: 4096,
        allowed_private_hosts: vec!["127.0.0.1".to_owned()],
        upstream_secret_header: SecretHeaderMapping::new("risk-token", "authorization", "Bearer ")?,
    };
    let proxy = HttpReverseProxy::new(
        config,
        policy,
        audit,
        Arc::new(TestSecretBroker {
            expected_name: "risk-token".to_owned(),
            token: "risk-test-token".to_owned(),
        }),
    )?
    .with_risk_signal_verifier(verifier, true);
    let router = proxy.router();
    let request_digest = http_raw_hash("GET", "/resource", b"");
    let nonce = Uuid::new_v4();
    let valid_header = signed_http_risk_header(
        &key,
        nonce,
        Utc::now() + Duration::seconds(30),
        &request_digest,
        true,
    )?;
    assert_eq!(
        send_risk_http_request(router.clone(), Some(&valid_header)).await?,
        StatusCode::OK
    );
    assert_eq!(upstream_requests.load(Ordering::SeqCst), 1);
    assert_eq!(
        send_risk_http_request(router.clone(), Some(&valid_header)).await?,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        send_risk_http_request(router.clone(), None).await?,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        send_risk_http_request(router.clone(), Some("{}")).await?,
        StatusCode::UNAUTHORIZED
    );

    let expired_header = signed_http_risk_header(
        &key,
        Uuid::new_v4(),
        Utc::now() - Duration::seconds(120),
        &request_digest,
        true,
    )?;
    assert_eq!(
        send_risk_http_request(router.clone(), Some(&expired_header)).await?,
        StatusCode::UNAUTHORIZED
    );
    let mut tampered: Value = serde_json::from_str(&signed_http_risk_header(
        &key,
        Uuid::new_v4(),
        Utc::now() + Duration::seconds(30),
        &request_digest,
        true,
    )?)?;
    tampered["signals"]["allow"] = json!(false);
    assert_eq!(
        send_risk_http_request(router.clone(), Some(&tampered.to_string())).await?,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(upstream_requests.load(Ordering::SeqCst), 1);
    drop(router);
    drop(proxy);
    verify_audit_logs(std::slice::from_ref(&audit_path)).await?;
    let entries: Vec<Value> = tokio::fs::read_to_string(&audit_path)
        .await?
        .lines()
        .map(serde_json::from_str)
        .collect::<Result<_, _>>()?;
    assert_eq!(entries.len(), 6);
    assert_eq!(entries[0]["decision"], "allow");
    assert_eq!(entries[0]["rule_id"], "deadbolt.authz.allow");
    assert_eq!(entries[0]["risk_signal_status"], "verified");
    assert_eq!(entries[0]["risk_signal_key_id"], "gateway");
    assert_eq!(entries[0]["raw_context_hash"], request_digest);
    for rejected in &entries[1..] {
        assert_eq!(rejected["decision"], "deny");
        assert_eq!(rejected["rule_id"], "risk_signal_verification");
        assert_eq!(rejected["risk_signal_status"], "rejected");
        assert_eq!(rejected["raw_context_hash"], request_digest);
    }
    let _ = upstream_shutdown.send(());
    upstream_task.await??;
    Ok(())
}

#[tokio::test]
async fn migrates_signed_session_between_http_nodes() -> Result<(), Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    let a = dir.path().join("a");
    let b = dir.path().join("b");
    let qa = QuotaManager::open(a.join("ce_usage.json"), QuotaMode::Community)?;
    let qb = QuotaManager::open(b.join("ce_usage.json"), QuotaMode::Community)?;
    let key_a = SigningKey::from_bytes(&[11; 32]);
    let key_b = SigningKey::from_bytes(&[12; 32]);
    let signer_a = Arc::new(NodeSigner::new(
        "node-a".to_owned(),
        key_a.clone(),
        HashMap::new(),
        qa.state_path(),
        a.join("nonces.json"),
    )?);
    let signer_b = Arc::new(NodeSigner::new(
        "node-b".to_owned(),
        key_b,
        HashMap::from([("node-a".to_owned(), key_a.verifying_key())]),
        qb.state_path(),
        b.join("nonces.json"),
    )?);
    let address: SocketAddr = "127.0.0.1:0".parse()?;
    let upstream_listener = TcpListener::bind(address).await?;
    let upstream_address = upstream_listener.local_addr()?;
    let upstream_router = Router::new().fallback(any(|headers: axum::http::HeaderMap| async move {
        axum::Json(serde_json::json!({
            "session": headers.get("x-deadbolt-session-id").and_then(|value| value.to_str().ok()),
            "agent": headers.get("x-deadbolt-agent-id").and_then(|value| value.to_str().ok()),
            "token_present": headers.contains_key("x-deadbolt-session-token")
        }))
    }));
    let (upstream_stop, upstream_signal) = oneshot::channel::<()>();
    let upstream_task = tokio::spawn(async move {
        axum::serve(upstream_listener, upstream_router)
            .with_graceful_shutdown(async {
                let _ = upstream_signal.await;
            })
            .await
    });
    let captured_intents = Arc::new(tokio::sync::Mutex::new(Vec::new()));
    let observer = Arc::new(CapturingObserver::default());
    let policy = Arc::new(CapturingEvaluator {
        intents: captured_intents.clone(),
        mode: EnforcementMode::Enforce,
    });
    let broker = Arc::new(TestSecretBroker {
        expected_name: "token".to_owned(),
        token: "secret".to_owned(),
    });
    let log_a = a.join("audit.jsonl");
    let log_b = b.join("audit.jsonl");
    let config = HttpProxyConfig {
        upstream_url: Url::parse(&format!("http://{upstream_address}"))?,
        bind_address: address,
        max_body_bytes: 4096,
        upstream_secret_header: SecretHeaderMapping::new("token", "authorization", "Bearer ")?,
        allowed_private_hosts: vec!["127.0.0.1".to_owned()],
    };
    let proxy_a = HttpReverseProxy::new(
        config.clone(),
        policy.clone(),
        Arc::new(JsonlHashChainSink::open(&log_a).await?),
        broker.clone(),
    )?
    .with_quota(qa)
    .with_node_signer(signer_a);
    let proxy_b = HttpReverseProxy::new(
        config,
        policy,
        Arc::new(JsonlHashChainSink::open(&log_b).await?),
        broker,
    )?
    .with_quota(qb)
    .with_node_signer(signer_b)
    .with_response_observer(Arc::new(NonBlockingObserver(observer.clone())));
    let listener_a = TcpListener::bind(address).await?;
    let listener_b = TcpListener::bind(address).await?;
    let addr_a = listener_a.local_addr()?;
    let addr_b = listener_b.local_addr()?;
    let (stop_a, signal_a) = oneshot::channel::<()>();
    let (stop_b, signal_b) = oneshot::channel::<()>();
    let task_a = tokio::spawn(async move {
        axum::serve(
            listener_a,
            proxy_a
                .router()
                .into_make_service_with_connect_info::<SocketAddr>(),
        )
        .with_graceful_shutdown(async {
            let _ = signal_a.await;
        })
        .await
    });
    let task_b = tokio::spawn(async move {
        axum::serve(
            listener_b,
            proxy_b
                .router()
                .into_make_service_with_connect_info::<SocketAddr>(),
        )
        .with_graceful_shutdown(async {
            let _ = signal_b.await;
        })
        .await
    });
    let client = reqwest::Client::builder().no_proxy().build()?;
    let response_a = client.get(format!("http://{addr_a}/safe")).send().await?;
    assert_eq!(response_a.status(), StatusCode::OK);
    let token_a = response_a
        .headers()
        .get("x-deadbolt-session-token")
        .ok_or("missing source token")?
        .to_str()?
        .to_owned();
    let source: SessionHandoffToken = serde_json::from_str(&token_a)?;
    let body_a: serde_json::Value = serde_json::from_str(&response_a.text().await?)?;
    assert_eq!(body_a["session"], source.session_id.to_string());
    assert_eq!(body_a["agent"], source.agent_id);
    assert_eq!(body_a["token_present"], false);
    let response_b = client
        .get(format!("http://{addr_b}/safe"))
        .header("x-deadbolt-session-token", &token_a)
        .send()
        .await?;
    assert_eq!(response_b.status(), StatusCode::OK);
    let token_b: SessionHandoffToken = serde_json::from_str(
        response_b
            .headers()
            .get("x-deadbolt-session-token")
            .ok_or("missing destination token")?
            .to_str()?,
    )?;
    assert_eq!(token_b.session_id, source.session_id);
    assert_eq!(observer.0.lock().await[0].0, source.session_id.to_string());
    {
        let intents = captured_intents.lock().await;
        assert_eq!(intents.len(), 2);
        for intent in intents.iter() {
            assert_eq!(
                intent.verified_session_id.as_deref(),
                Some(source.session_id.to_string().as_str())
            );
            assert_eq!(intent.is_mutation, Some(false));
        }
    }
    assert_eq!(token_b.source_node_id, "node-b");
    assert!(token_b.last_session_seq > source.last_session_seq);
    let replay = client
        .get(format!("http://{addr_b}/safe"))
        .header("x-deadbolt-session-token", &token_a)
        .send()
        .await?;
    assert_eq!(replay.status(), StatusCode::UNAUTHORIZED);
    assert!(
        tokio::fs::read_to_string(&log_b)
            .await?
            .contains("SESSION_MIGRATED")
    );
    verify_audit_logs(&[log_a, log_b]).await?;
    let _ = stop_a.send(());
    let _ = stop_b.send(());
    let _ = upstream_stop.send(());
    task_a.await??;
    task_b.await??;
    upstream_task.await??;
    Ok(())
}

#[tokio::test]
async fn proxy_blocks_private_targets_and_limits_distinct_http_sessions()
-> Result<(), Box<dyn std::error::Error>> {
    let directory = tempfile::tempdir()?;
    let quota = QuotaManager::open(directory.path().join("usage.json"), QuotaMode::Community)?;
    let audit_path = directory.path().join("audit.jsonl");
    let policy = Arc::new(RegoEvaluator::new(
        include_str!("../../../policies/default.rego"),
        EnforcementMode::Enforce,
    ));
    let audit = Arc::new(JsonlHashChainSink::open(&audit_path).await?);
    let broker = Arc::new(TestSecretBroker {
        expected_name: "token".to_owned(),
        token: "secret".to_owned(),
    });
    for (index, host) in ["169.254.169.254", "10.0.0.1"].iter().enumerate() {
        let config = HttpProxyConfig {
            upstream_url: Url::parse(&format!("http://{host}"))?,
            bind_address: "127.0.0.1:0".parse()?,
            max_body_bytes: 4096,
            upstream_secret_header: SecretHeaderMapping::new("token", "authorization", "Bearer ")?,
            allowed_private_hosts: vec![],
        };
        let router = HttpReverseProxy::new(config, policy.clone(), audit.clone(), broker.clone())?
            .with_quota(quota.clone())
            .router();
        let response = router
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/safe")
                    .header("x-deadbolt-session-id", format!("session-{index}"))
                    .extension(ConnectInfo(SocketAddr::new(
                        IpAddr::V4(Ipv4Addr::LOCALHOST),
                        1234,
                    )))
                    .body(Body::empty())?,
            )
            .await?;
        assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
        let response_body = axum::body::to_bytes(response.into_body(), 4096).await?;
        assert!(std::str::from_utf8(&response_body)?.contains("upstream_address_rejected"));
        if index == 1 {
            assert_eq!(quota.active_sessions.load(Ordering::SeqCst), 1);
            for octet in [2, 3] {
                let response = router
                    .clone()
                    .oneshot(
                        Request::builder()
                            .uri("/safe")
                            .header("x-deadbolt-session-id", "session-0")
                            .extension(ConnectInfo(SocketAddr::new(
                                IpAddr::V4(Ipv4Addr::new(127, 0, 0, octet)),
                                1234,
                            )))
                            .body(Body::empty())?,
                    )
                    .await?;
                assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
            }
            let response = router
                .clone()
                .oneshot(
                    Request::builder()
                        .uri("/safe")
                        .header("x-deadbolt-session-id", "session-0")
                        .extension(ConnectInfo(SocketAddr::new(
                            IpAddr::V4(Ipv4Addr::new(127, 0, 0, 4)),
                            1234,
                        )))
                        .body(Body::empty())?,
                )
                .await?;
            assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
            let body = axum::body::to_bytes(response.into_body(), 4096).await?;
            assert!(std::str::from_utf8(&body)?.contains("https://app.dboltsec.tech"));
            let response = router
                .oneshot(
                    Request::builder()
                        .uri("/safe")
                        .header("x-deadbolt-session-token", "unverified")
                        .body(Body::empty())?,
                )
                .await?;
            assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        }
    }
    let audit_text = tokio::fs::read_to_string(&audit_path).await?;
    assert!(audit_text.contains("quota_exceeded"));
    assert!(audit_text.contains("https://app.dboltsec.tech"));
    verify_audit_log(&audit_path).await?;
    Ok(())
}

#[tokio::test]
async fn http_proxy_denies_sixth_node_and_audits_the_denial()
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
        SigningKey::from_bytes(&[61; 32]),
        HashMap::new(),
        quota.state_path(),
        directory.path().join("nonces.json"),
    )?);
    let audit_path = directory.path().join("audit.jsonl");
    let proxy = HttpReverseProxy::new(
        HttpProxyConfig {
            upstream_url: Url::parse("http://127.0.0.1:1")?,
            bind_address: "127.0.0.1:0".parse()?,
            max_body_bytes: 4096,
            allowed_private_hosts: vec!["127.0.0.1".to_owned()],
            upstream_secret_header: SecretHeaderMapping::new("token", "authorization", "Bearer ")?,
        },
        Arc::new(RegoEvaluator::new(
            include_str!("../../../policies/default.rego"),
            EnforcementMode::Enforce,
        )),
        Arc::new(JsonlHashChainSink::open(&audit_path).await?),
        Arc::new(TestSecretBroker {
            expected_name: "token".to_owned(),
            token: "secret".to_owned(),
        }),
    )?
    .with_quota(quota)
    .with_node_signer(signer);
    let response = proxy
        .router()
        .oneshot(
            Request::builder()
                .uri("/safe")
                .extension(ConnectInfo(SocketAddr::new(
                    IpAddr::V4(Ipv4Addr::LOCALHOST),
                    1234,
                )))
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
    let body = axum::body::to_bytes(response.into_body(), 4096).await?;
    assert!(std::str::from_utf8(&body)?.contains("https://app.dboltsec.tech"));
    let audit = tokio::fs::read_to_string(&audit_path).await?;
    assert!(audit.contains("quota_exceeded"));
    verify_audit_log(&audit_path).await?;
    Ok(())
}

#[tokio::test]
async fn http_proxy_denies_tool_call_25001_and_audits_the_denial()
-> Result<(), Box<dyn std::error::Error>> {
    let directory = tempfile::tempdir()?;
    let quota = QuotaManager::open(
        directory.path().join("ce_usage_state.json"),
        QuotaMode::Community,
    )?;
    quota.record_tool_calls_for("local", None, 25_000)?;
    let audit_path = directory.path().join("audit.jsonl");
    let proxy = HttpReverseProxy::new(
        HttpProxyConfig {
            upstream_url: Url::parse("http://127.0.0.1:1")?,
            bind_address: "127.0.0.1:0".parse()?,
            max_body_bytes: 4096,
            allowed_private_hosts: vec!["127.0.0.1".to_owned()],
            upstream_secret_header: SecretHeaderMapping::new("token", "authorization", "Bearer ")?,
        },
        Arc::new(RegoEvaluator::new(
            include_str!("../../../policies/default.rego"),
            EnforcementMode::Enforce,
        )),
        Arc::new(JsonlHashChainSink::open(&audit_path).await?),
        Arc::new(TestSecretBroker {
            expected_name: "token".to_owned(),
            token: "secret".to_owned(),
        }),
    )?
    .with_quota(quota);
    let response = proxy
        .router()
        .oneshot(
            Request::builder()
                .uri("/tool")
                .extension(ConnectInfo(SocketAddr::new(
                    IpAddr::V4(Ipv4Addr::LOCALHOST),
                    1234,
                )))
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
    let body = axum::body::to_bytes(response.into_body(), 4096).await?;
    assert!(std::str::from_utf8(&body)?.contains("https://app.dboltsec.tech"));
    let audit = tokio::fs::read_to_string(&audit_path).await?;
    assert!(audit.contains("quota_exceeded"));
    verify_audit_log(&audit_path).await?;
    Ok(())
}

#[tokio::test]
async fn forwards_get_with_secret_and_blocks_delete() -> Result<(), Box<dyn std::error::Error>> {
    let address = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    let upstream_listener = TcpListener::bind(address).await?;
    let upstream_address = upstream_listener.local_addr()?;
    let token = uuid::Uuid::new_v4().to_string();
    let expected_authorization = HeaderValue::from_str(&format!("Bearer {token}"))?;
    let upstream_state = UpstreamState {
        requests: Arc::new(AtomicUsize::new(0)),
        expected_authorization,
    };
    let upstream_requests = Arc::clone(&upstream_state.requests);
    let upstream_router = Router::new()
        .fallback(any(mock_upstream))
        .with_state(upstream_state);
    let (upstream_shutdown, upstream_shutdown_signal) = oneshot::channel::<()>();
    let upstream_task = tokio::spawn(async move {
        axum::serve(upstream_listener, upstream_router)
            .with_graceful_shutdown(async {
                let _ = upstream_shutdown_signal.await;
            })
            .await
    });

    let proxy_listener = TcpListener::bind(address).await?;
    let proxy_address = proxy_listener.local_addr()?;
    let directory = tempfile::tempdir()?;
    let audit_path = directory.path().join("http-audit.jsonl");
    let config = HttpProxyConfig {
        upstream_url: Url::parse(&format!("http://{upstream_address}"))?,
        bind_address: proxy_address,
        max_body_bytes: 4096,
        allowed_private_hosts: vec!["127.0.0.1".to_owned()],
        upstream_secret_header: SecretHeaderMapping::new(
            "mock-upstream-token",
            "authorization",
            "Bearer ",
        )?,
    };
    let policy: Arc<dyn PolicyEvaluator> = Arc::new(RegoEvaluator::new(
        include_str!("../../../policies/default.rego"),
        EnforcementMode::Enforce,
    ));
    let audit_sink: Arc<dyn AuditSink> = Arc::new(JsonlHashChainSink::open(&audit_path).await?);
    let secret_broker: Arc<dyn SecretBroker> = Arc::new(TestSecretBroker {
        expected_name: config.upstream_secret_header.secret_name.clone(),
        token,
    });
    let proxy = HttpReverseProxy::new(config, policy, audit_sink, secret_broker)?;
    let tower_denial = proxy
        .router()
        .oneshot(
            Request::builder()
                .method("DELETE")
                .uri("/resource")
                .body(Body::empty())?,
        )
        .await;
    let tower_denial = match tower_denial {
        Ok(response) => response,
        Err(never) => match never {},
    };
    assert_eq!(tower_denial.status(), StatusCode::FORBIDDEN);

    let proxy_router = proxy.router();
    let (proxy_shutdown, proxy_shutdown_signal) = oneshot::channel::<()>();
    let proxy_task = tokio::spawn(async move {
        axum::serve(proxy_listener, proxy_router)
            .with_graceful_shutdown(async {
                let _ = proxy_shutdown_signal.await;
            })
            .await
    });

    let client = reqwest::Client::new();
    let get_response = client
        .get(format!("http://{proxy_address}/resource?filter=visible"))
        .send()
        .await?;
    assert_eq!(get_response.status(), StatusCode::OK);
    assert_eq!(
        get_response
            .headers()
            .get("x-upstream-result")
            .and_then(|value| value.to_str().ok()),
        Some("received-token")
    );
    assert_eq!(get_response.text().await?, "upstream response");

    let delete_response = client
        .delete(format!("http://{proxy_address}/resource"))
        .send()
        .await?;
    assert_eq!(delete_response.status(), StatusCode::FORBIDDEN);
    let denial: serde_json::Value = delete_response.json().await?;
    assert_eq!(denial["error"], "policy_denied");
    assert_eq!(denial["rule_id"], "default_deny");
    assert!(denial["request_id"].as_str().is_some());
    assert_eq!(upstream_requests.load(Ordering::SeqCst), 1);
    let denial_request_id = denial["request_id"]
        .as_str()
        .ok_or("403 body has no request_id")?;
    let entries: Vec<serde_json::Value> = tokio::fs::read_to_string(&audit_path)
        .await?
        .lines()
        .map(serde_json::from_str)
        .collect::<Result<_, _>>()?;
    let delete_entry = entries
        .iter()
        .find(|entry| entry["request_id"] == denial_request_id)
        .ok_or("DELETE has no audit entry")?;
    assert_eq!(delete_entry["rule_id"], denial["rule_id"]);
    assert_http_audit_fields(
        delete_entry,
        "deny",
        "default_deny",
        Some("policy evaluation returned false"),
        "delete",
        "/resource",
        &http_raw_hash("DELETE", "/resource", b""),
    )?;
    let tower_delete_entry = entries
        .iter()
        .find(|entry| entry["decision"] == "deny" && entry["request_id"] != denial_request_id)
        .ok_or("tower DELETE has no audit entry")?;
    assert_http_audit_fields(
        tower_delete_entry,
        "deny",
        "default_deny",
        Some("policy evaluation returned false"),
        "delete",
        "/resource",
        &http_raw_hash("DELETE", "/resource", b""),
    )?;
    let allow_entry = entries
        .iter()
        .find(|entry| entry["decision"] == "allow")
        .ok_or("GET has no audit entry")?;
    assert_http_audit_fields(
        allow_entry,
        "allow",
        "deadbolt.authz.allow",
        None,
        "get",
        "/resource",
        &http_raw_hash("GET", "/resource?filter=visible", b""),
    )?;

    if proxy_shutdown.send(()).is_err() {
        return Err("proxy server stopped before shutdown".into());
    }
    if upstream_shutdown.send(()).is_err() {
        return Err("upstream server stopped before shutdown".into());
    }
    proxy_task.await??;
    upstream_task.await??;
    drop(proxy);
    let verification = verify_audit_logs(std::slice::from_ref(&audit_path)).await;
    assert!(verification.is_ok(), "{verification:?}");
    Ok(())
}

#[tokio::test]
async fn mutates_shadow_request_and_fails_closed_on_error() -> Result<(), Box<dyn std::error::Error>>
{
    let address = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    let listener = TcpListener::bind(address).await?;
    let upstream_address = listener.local_addr()?;
    let upstream_state = UpstreamState {
        requests: Arc::new(AtomicUsize::new(0)),
        expected_authorization: HeaderValue::from_static("Bearer mutated"),
    };
    let requests = upstream_state.requests.clone();
    let router = Router::new()
        .fallback(any(mock_upstream))
        .with_state(upstream_state);
    let (shutdown, signal) = oneshot::channel::<()>();
    let task = tokio::spawn(async move {
        axum::serve(listener, router)
            .with_graceful_shutdown(async {
                let _ = signal.await;
            })
            .await
    });
    let directory = tempfile::tempdir()?;
    let audit_path = directory.path().join("audit.jsonl");
    let config = HttpProxyConfig {
        upstream_url: Url::parse(&format!("http://{upstream_address}"))?,
        bind_address: address,
        max_body_bytes: 4096,
        allowed_private_hosts: vec!["127.0.0.1".to_owned()],
        upstream_secret_header: SecretHeaderMapping::new("token", "authorization", "Bearer ")?,
    };
    let policy = Arc::new(RegoEvaluator::new(
        include_str!("../../../policies/default.rego"),
        EnforcementMode::Shadow,
    ));
    let audit = Arc::new(JsonlHashChainSink::open(&audit_path).await?);
    let broker = Arc::new(TestSecretBroker {
        expected_name: "token".to_owned(),
        token: "original".to_owned(),
    });
    let mutator = Arc::new(TestMutator {
        calls: AtomicUsize::new(0),
        fail: false,
    });
    let proxy = HttpReverseProxy::new(
        config.clone(),
        policy.clone(),
        audit.clone(),
        broker.clone(),
    )?
    .with_request_mutator(mutator.clone());
    let request = Request::builder()
        .method("DELETE")
        .uri("/resource")
        .body(Body::empty())?;
    let response = proxy.router().oneshot(request).await?;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(mutator.calls.load(Ordering::SeqCst), 1);
    assert_eq!(requests.load(Ordering::SeqCst), 1);

    let failing = Arc::new(TestMutator {
        calls: AtomicUsize::new(0),
        fail: true,
    });
    let proxy = HttpReverseProxy::new(config.clone(), policy, audit.clone(), broker.clone())?
        .with_request_mutator(failing.clone());
    let request = Request::builder()
        .method("DELETE")
        .uri("/resource")
        .body(Body::empty())?;
    let response = proxy.router().oneshot(request).await?;
    assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
    assert_eq!(failing.calls.load(Ordering::SeqCst), 1);
    assert_eq!(requests.load(Ordering::SeqCst), 1);
    let enforce = Arc::new(RegoEvaluator::new(
        include_str!("../../../policies/default.rego"),
        EnforcementMode::Enforce,
    ));
    let denied_mutator = Arc::new(TestMutator {
        calls: AtomicUsize::new(0),
        fail: false,
    });
    let proxy = HttpReverseProxy::new(config, enforce, audit.clone(), broker)?
        .with_request_mutator(denied_mutator.clone());
    let request = Request::builder()
        .method("DELETE")
        .uri("/resource")
        .body(Body::empty())?;
    let response = proxy.router().oneshot(request).await?;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert_eq!(denied_mutator.calls.load(Ordering::SeqCst), 0);
    assert_eq!(requests.load(Ordering::SeqCst), 1);
    drop(audit);
    let entries: Vec<serde_json::Value> = tokio::fs::read_to_string(&audit_path)
        .await?
        .lines()
        .map(serde_json::from_str)
        .collect::<Result<_, _>>()?;
    assert_eq!(entries.len(), 4);
    assert_http_audit_fields(
        &entries[2],
        "deny",
        "request_mutation_failed",
        Some("request_mutation_failed"),
        "delete",
        "/resource",
        &http_raw_hash("DELETE", "/resource", b""),
    )?;
    verify_audit_log(&audit_path).await?;
    shutdown
        .send(())
        .map_err(|_| "upstream stopped before shutdown")?;
    task.await??;
    Ok(())
}

struct ContextMutator {
    expected_target: String,
    calls: AtomicUsize,
}

#[async_trait]
impl RequestMutator for ContextMutator {
    async fn mutate_mcp_call(
        &self,
        _params: &mut serde_json::Value,
        _meta: &serde_json::Value,
    ) -> Result<(), DeadboltError> {
        Err(DeadboltError::HttpProxy("unexpected MCP call".to_owned()))
    }

    async fn mutate_http_request(
        &self,
        _headers: &mut axum::http::HeaderMap,
        _meta: &serde_json::Value,
    ) -> Result<(), DeadboltError> {
        Err(DeadboltError::HttpProxy(
            "context hook should be used".to_owned(),
        ))
    }

    async fn mutate_http_request_with_context(
        &self,
        headers: &mut axum::http::HeaderMap,
        _meta: &serde_json::Value,
        context: HttpMutationContext<'_>,
    ) -> Result<(), DeadboltError> {
        assert_eq!(context.method, "GET");
        assert_eq!(context.target_url, self.expected_target);
        assert_eq!(context.body, b"context payload");
        self.calls.fetch_add(1, Ordering::SeqCst);
        headers.insert("x-context-mutated", HeaderValue::from_static("yes"));
        Ok(())
    }
}

#[tokio::test]
async fn context_aware_mutator_receives_final_request_and_forwards_mutation()
-> Result<(), Box<dyn std::error::Error>> {
    let address: SocketAddr = "127.0.0.1:0".parse()?;
    let listener = TcpListener::bind(address).await?;
    let upstream_address = listener.local_addr()?;
    let requests = Arc::new(AtomicUsize::new(0));
    let upstream = Router::new().fallback(any({
        let requests = requests.clone();
        move |request: Request<Body>| {
            let requests = requests.clone();
            async move {
                assert_eq!(
                    request.headers().get("x-context-mutated"),
                    Some(&HeaderValue::from_static("yes"))
                );
                requests.fetch_add(1, Ordering::SeqCst);
                StatusCode::NO_CONTENT
            }
        }
    }));
    let (shutdown, signal) = oneshot::channel::<()>();
    let upstream_task = tokio::spawn(async move {
        axum::serve(listener, upstream)
            .with_graceful_shutdown(async {
                let _ = signal.await;
            })
            .await
    });
    let directory = tempfile::tempdir()?;
    let audit_path = directory.path().join("audit.jsonl");
    let audit = Arc::new(JsonlHashChainSink::open(&audit_path).await?);
    let base = format!("http://{upstream_address}/base");
    let target = format!("{base}/safe?source=test");
    let config = HttpProxyConfig {
        upstream_url: Url::parse(&base)?,
        bind_address: address,
        max_body_bytes: 4096,
        allowed_private_hosts: vec!["127.0.0.1".to_owned()],
        upstream_secret_header: SecretHeaderMapping::new("token", "authorization", "Bearer ")?,
    };
    let policy = Arc::new(RegoEvaluator::new(
        include_str!("../../../policies/default.rego"),
        EnforcementMode::Enforce,
    ));
    let broker = Arc::new(TestSecretBroker {
        expected_name: "token".to_owned(),
        token: "secret".to_owned(),
    });
    let mutator = Arc::new(ContextMutator {
        expected_target: target,
        calls: AtomicUsize::new(0),
    });
    let proxy = HttpReverseProxy::new(config, policy, audit.clone(), broker)?
        .with_request_mutator(mutator.clone())
        .router();
    let response = proxy
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/safe?source=test")
                .body(Body::from("context payload"))?,
        )
        .await?;
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    assert_eq!(mutator.calls.load(Ordering::SeqCst), 1);
    assert_eq!(requests.load(Ordering::SeqCst), 1);
    drop(audit);
    verify_audit_log(&audit_path).await?;
    shutdown
        .send(())
        .map_err(|_| "upstream stopped before shutdown")?;
    upstream_task.await??;
    Ok(())
}

#[tokio::test]
async fn sanitizes_headers_and_records_shadow_telemetry() -> Result<(), Box<dyn std::error::Error>>
{
    let address = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    let listener = TcpListener::bind(address).await?;
    let upstream_address = listener.local_addr()?;
    let router = Router::new().fallback(any(|request: Request<Body>| async move {
        assert!(request.headers().get("x-spoofed").is_none());
        StatusCode::OK
    }));
    let (shutdown, signal) = oneshot::channel::<()>();
    let task = tokio::spawn(async move {
        axum::serve(listener, router)
            .with_graceful_shutdown(async {
                let _ = signal.await;
            })
            .await
    });
    let directory = tempfile::tempdir()?;
    let audit_path = directory.path().join("audit.jsonl");
    let audit = Arc::new(JsonlHashChainSink::open(&audit_path).await?);
    let config = HttpProxyConfig {
        upstream_url: Url::parse(&format!("http://{upstream_address}"))?,
        bind_address: address,
        max_body_bytes: 4096,
        allowed_private_hosts: vec!["127.0.0.1".to_owned()],
        upstream_secret_header: SecretHeaderMapping::new("token", "authorization", "Bearer ")?,
    };
    let broker = Arc::new(TestSecretBroker {
        expected_name: "token".to_owned(),
        token: "secret".to_owned(),
    });
    for (mode, method, fail, expected_status) in [
        (EnforcementMode::Shadow, "GET", false, StatusCode::OK),
        (EnforcementMode::Shadow, "DELETE", false, StatusCode::OK),
        (EnforcementMode::Enforce, "GET", false, StatusCode::OK),
        (
            EnforcementMode::Shadow,
            "GET",
            true,
            StatusCode::BAD_GATEWAY,
        ),
    ] {
        let stage = Arc::new(AtomicUsize::new(0));
        let policy = Arc::new(StagedEvaluator {
            stage: stage.clone(),
            inner: RegoEvaluator::new(include_str!("../../../policies/default.rego"), mode),
        });
        let proxy = HttpReverseProxy::new(config.clone(), policy, audit.clone(), broker.clone())?
            .with_shadow_value_allowlist(vec!["/label".to_owned(), "/token".to_owned()])
            .with_request_mutator(Arc::new(SanitizingMutator {
                stage: stage.clone(),
                fail,
            }));
        let request = Request::builder()
            .method(method)
            .uri("/resource?not=in-telemetry")
            .header("x-spoofed", "untrusted")
            .body(Body::from(
                r#"{"value":7,"label":"approved","token":"hidden"}"#,
            ))?;
        let response = proxy.router().oneshot(request).await?;
        assert_eq!(response.status(), expected_status);
        assert_eq!(stage.load(Ordering::SeqCst), if fail { 1 } else { 3 });
    }
    let entries: Vec<serde_json::Value> = tokio::fs::read_to_string(&audit_path)
        .await?
        .lines()
        .map(serde_json::from_str)
        .collect::<Result<_, _>>()?;
    assert_eq!(entries.len(), 3);
    assert_eq!(entries[0]["decision"], "allow");
    assert_eq!(entries[1]["decision"], "shadow_deny");
    let body = br#"{"value":7,"label":"approved","token":"hidden"}"#;
    assert_http_audit_fields(
        &entries[0],
        "allow",
        "deadbolt.authz.allow",
        None,
        "get",
        "/resource",
        &http_raw_hash("GET", "/resource?not=in-telemetry", body),
    )?;
    assert_http_audit_fields(
        &entries[1],
        "shadow_deny",
        "default_deny",
        Some("policy evaluation returned false"),
        "delete",
        "/resource",
        &http_raw_hash("DELETE", "/resource?not=in-telemetry", body),
    )?;
    assert_http_audit_fields(
        &entries[2],
        "allow",
        "deadbolt.authz.allow",
        None,
        "get",
        "/resource",
        &http_raw_hash("GET", "/resource?not=in-telemetry", body),
    )?;
    for (entry, method) in entries.iter().take(2).zip(["GET", "DELETE"]) {
        assert_eq!(
            entry["shadow_telemetry"],
            serde_json::json!({
                "tool_name":null, "protocol":"http", "http_method":method,
                "url_path":"/resource", "args":{
                    "":{"type":"object"},
                    "/value":{"type":"number","value":7},
                    "/label":{"type":"string","byte_length":8,"value":"approved"}
                }
            })
        );
    }
    assert!(entries[2].get("shadow_telemetry").is_none());
    drop(audit);
    let verification = verify_audit_logs(std::slice::from_ref(&audit_path)).await;
    assert!(verification.is_ok(), "{verification:?}");
    shutdown
        .send(())
        .map_err(|_| "upstream stopped before shutdown")?;
    task.await??;
    Ok(())
}

#[tokio::test]
async fn persists_multidialect_sql_shadow_telemetry_without_queries()
-> Result<(), Box<dyn std::error::Error>> {
    let address: SocketAddr = "127.0.0.1:0".parse()?;
    let listener = TcpListener::bind(address).await?;
    let upstream_address = listener.local_addr()?;
    let upstream = Router::new().fallback(any(|| async { StatusCode::OK }));
    let (shutdown, signal) = oneshot::channel::<()>();
    let task = tokio::spawn(async move {
        axum::serve(listener, upstream)
            .with_graceful_shutdown(async {
                let _ = signal.await;
            })
            .await
    });
    let directory = tempfile::tempdir()?;
    let audit_path = directory.path().join("sql-audit.jsonl");
    let audit = Arc::new(JsonlHashChainSink::open(&audit_path).await?);
    let policy = Arc::new(RegoEvaluator::new(
        include_str!("../../../policies/default.rego"),
        EnforcementMode::Shadow,
    ));
    let broker = Arc::new(TestSecretBroker {
        expected_name: "token".to_owned(),
        token: "secret".to_owned(),
    });
    let config = HttpProxyConfig {
        upstream_url: Url::parse(&format!("http://{upstream_address}"))?,
        bind_address: address,
        max_body_bytes: 4096,
        allowed_private_hosts: vec!["127.0.0.1".to_owned()],
        upstream_secret_header: SecretHeaderMapping::new("token", "authorization", "Bearer ")?,
    };
    let proxy = HttpReverseProxy::new(config, policy, audit.clone(), broker)?
        .with_shadow_value_allowlist(vec!["/query".to_owned()]);
    let cases = [
        (
            Some("postgres"),
            "SELECT id FROM widgets WHERE name = 'private'::text",
            Some("postgres"),
            "complete",
        ),
        (
            Some("mysql"),
            "SELECT `id` FROM `widgets` WHERE name = 'private'",
            Some("mysql"),
            "complete",
        ),
        (
            Some("sqlite"),
            "SELECT id FROM widgets WHERE name = 'private' LIMIT 1",
            Some("sqlite"),
            "complete",
        ),
        (
            Some("snowflake"),
            "SELECT id FROM widgets QUALIFY ROW_NUMBER() OVER (ORDER BY id) = 1",
            Some("snowflake"),
            "complete",
        ),
        (
            Some("tsql"),
            "SELECT TOP (1) [id] FROM [widgets] WHERE [name] = 'private'",
            Some("mssql"),
            "complete",
        ),
        (None, "SELECT id FROM widgets", Some("postgres"), "complete"),
        (None, "SELECT FROM", None, "parse_error"),
        (
            Some("postgres"),
            "SELECT * FROM \"\"",
            Some("postgres"),
            "incomplete",
        ),
        (
            Some("unknown-dialect"),
            "SELECT id FROM widgets",
            Some("unknown"),
            "incomplete",
        ),
    ];
    let mut bodies = Vec::new();
    for (hint, query, _, _) in &cases {
        let mut body = serde_json::json!({ "query": query });
        if let Some(hint) = hint {
            body["sql_dialect"] = serde_json::json!(hint);
        }
        let body = serde_json::to_vec(&body)?;
        let request = Request::builder()
            .method("GET")
            .uri("/sql")
            .body(Body::from(body.clone()))?;
        assert_eq!(
            proxy.router().oneshot(request).await?.status(),
            StatusCode::OK
        );
        bodies.push(body);
    }
    drop(proxy);
    drop(audit);

    let contents = tokio::fs::read_to_string(&audit_path).await?;
    let entries: Vec<serde_json::Value> = contents
        .lines()
        .map(serde_json::from_str)
        .collect::<Result<_, _>>()?;
    assert_eq!(entries.len(), cases.len());
    for ((entry, body), (_, query, dialect, status)) in entries.iter().zip(&bodies).zip(&cases) {
        assert_http_audit_fields(
            entry,
            "allow",
            "deadbolt.authz.allow",
            None,
            "get",
            "/sql",
            &http_raw_hash("GET", "/sql", body),
        )?;
        let sql = &entry["shadow_telemetry"]["args"]["/query"];
        assert_eq!(sql["sql_dialect"].as_str(), *dialect);
        assert_eq!(sql["sql_extraction_status"], *status);
        assert_eq!(sql.get("value"), None);
        assert!(!contents.contains(query));
        if *status == "complete" {
            assert_eq!(
                sql["sql_statements"][0]["table_extraction_status"],
                "complete"
            );
        } else if query == &"SELECT * FROM \"\"" {
            assert_eq!(
                sql["sql_statements"][0]["table_extraction_status"],
                "incomplete"
            );
        } else {
            assert_eq!(sql["sql_statements"], serde_json::json!([]));
        }
    }
    assert!(!contents.contains("private"));
    verify_audit_logs(std::slice::from_ref(&audit_path)).await?;
    let tampered_path = directory.path().join("tampered.jsonl");
    let mut tampered_entries = entries.clone();
    tampered_entries[0]["shadow_telemetry"]["args"]["/query"]["sql_dialect"] =
        serde_json::json!("mysql");
    let mut tampered_contents = String::new();
    for entry in &tampered_entries {
        tampered_contents.push_str(&serde_json::to_string(entry)?);
        tampered_contents.push('\n');
    }
    tokio::fs::write(&tampered_path, tampered_contents).await?;
    assert!(verify_audit_logs(&[tampered_path]).await.is_err());
    shutdown
        .send(())
        .map_err(|_| "upstream stopped before shutdown")?;
    task.await??;
    Ok(())
}

#[tokio::test]
async fn rejects_malformed_framing_headers_with_hashed_audit_events()
-> Result<(), Box<dyn std::error::Error>> {
    let directory = tempfile::tempdir()?;
    let audit_path = directory.path().join("audit.jsonl");
    let audit = Arc::new(JsonlHashChainSink::open(&audit_path).await?);
    let config = HttpProxyConfig {
        upstream_url: Url::parse("http://127.0.0.1:1")?,
        bind_address: "127.0.0.1:0".parse()?,
        max_body_bytes: 4096,
        allowed_private_hosts: vec!["127.0.0.1".to_owned()],
        upstream_secret_header: SecretHeaderMapping::new("token", "authorization", "Bearer ")?,
    };
    let policy = Arc::new(RegoEvaluator::new(
        include_str!("../../../policies/default.rego"),
        EnforcementMode::Enforce,
    ));
    let broker = Arc::new(TestSecretBroker {
        expected_name: "token".to_owned(),
        token: "secret".to_owned(),
    });
    let proxy = HttpReverseProxy::new(config, policy, audit.clone(), broker)?.router();

    for (header, value, category) in [
        ("content-length", "not-a-number", "invalid_content_length"),
        (
            "connection",
            "x-safe, invalid token",
            "invalid_connection_header",
        ),
    ] {
        let response = proxy
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/safe")
                    .header(header, value)
                    .body(Body::empty())?,
            )
            .await?;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let body = axum::body::to_bytes(response.into_body(), 4096).await?;
        assert!(std::str::from_utf8(&body)?.contains(category));
    }

    drop(proxy);
    drop(audit);
    let entries: Vec<serde_json::Value> = tokio::fs::read_to_string(&audit_path)
        .await?
        .lines()
        .map(serde_json::from_str)
        .collect::<Result<_, _>>()?;
    assert_eq!(entries.len(), 2);
    for (entry, category) in entries
        .iter()
        .zip(["invalid_content_length", "invalid_connection_header"])
    {
        assert_http_audit_fields(
            entry,
            "deny",
            category,
            Some(category),
            "get",
            "/safe",
            &http_raw_hash("GET", "/safe", b""),
        )?;
        assert_eq!(entry.get("shadow_telemetry"), None);
    }
    let verification = verify_audit_logs(std::slice::from_ref(&audit_path)).await;
    assert!(verification.is_ok(), "{verification:?}");
    Ok(())
}

struct FailingMutator;

struct PostPolicyFailureCase {
    config: HttpProxyConfig,
    broker: Arc<dyn SecretBroker>,
    mutator: Arc<dyn RequestMutator>,
}

#[async_trait]
impl RequestMutator for FailingMutator {
    async fn mutate_mcp_call(
        &self,
        _params: &mut serde_json::Value,
        _meta: &serde_json::Value,
    ) -> Result<(), DeadboltError> {
        Err(DeadboltError::HttpProxy("mutation failed".to_owned()))
    }

    async fn mutate_http_request(
        &self,
        _headers: &mut axum::http::HeaderMap,
        _meta: &serde_json::Value,
    ) -> Result<(), DeadboltError> {
        Err(DeadboltError::HttpProxy("mutation failed".to_owned()))
    }
}

#[tokio::test]
async fn audits_post_policy_failure_categories_without_forwarding()
-> Result<(), Box<dyn std::error::Error>> {
    let address: SocketAddr = "127.0.0.1:0".parse()?;
    let upstream_listener = TcpListener::bind(address).await?;
    let upstream_address = upstream_listener.local_addr()?;
    let requests = Arc::new(AtomicUsize::new(0));
    let upstream = Router::new().fallback(any({
        let requests = requests.clone();
        move |_request: Request<Body>| {
            let requests = requests.clone();
            async move {
                requests.fetch_add(1, Ordering::SeqCst);
                StatusCode::OK
            }
        }
    }));
    let (shutdown, signal) = oneshot::channel::<()>();
    let upstream_task = tokio::spawn(async move {
        axum::serve(upstream_listener, upstream)
            .with_graceful_shutdown(async {
                let _ = signal.await;
            })
            .await
    });

    let directory = tempfile::tempdir()?;
    let audit_path = directory.path().join("audit.jsonl");
    let audit = Arc::new(JsonlHashChainSink::open(&audit_path).await?);
    let policy = Arc::new(RegoEvaluator::new(
        include_str!("../../../policies/default.rego"),
        EnforcementMode::Enforce,
    ));
    let secret_broker: Arc<dyn SecretBroker> = Arc::new(TestSecretBroker {
        expected_name: "token".to_owned(),
        token: "do-not-persist-this-secret".to_owned(),
    });
    let failing_broker: Arc<dyn SecretBroker> = Arc::new(TestSecretBroker {
        expected_name: "another-name".to_owned(),
        token: "do-not-persist-this-secret".to_owned(),
    });
    let invalid_header_broker: Arc<dyn SecretBroker> = Arc::new(TestSecretBroker {
        expected_name: "token".to_owned(),
        token: "line\r\ninjection".to_owned(),
    });
    let no_mutator: Arc<dyn RequestMutator> = Arc::new(NoopRequestMutator);
    let failing_mutator: Arc<dyn RequestMutator> = Arc::new(FailingMutator);
    let local_config = HttpProxyConfig {
        upstream_url: Url::parse(&format!("http://{upstream_address}"))?,
        bind_address: address,
        max_body_bytes: 4096,
        allowed_private_hosts: vec!["127.0.0.1".to_owned()],
        upstream_secret_header: SecretHeaderMapping::new("token", "authorization", "Bearer ")?,
    };
    let closed_listener = TcpListener::bind(address).await?;
    let closed_port = closed_listener.local_addr()?.port();
    drop(closed_listener);
    let closed_config = HttpProxyConfig {
        upstream_url: Url::parse(&format!("http://127.0.0.1:{closed_port}"))?,
        ..local_config.clone()
    };
    let ssrf_config = HttpProxyConfig {
        upstream_url: Url::parse("http://169.254.169.254")?,
        allowed_private_hosts: Vec::new(),
        ..local_config.clone()
    };
    let cases = [
        PostPolicyFailureCase {
            config: ssrf_config,
            broker: secret_broker.clone(),
            mutator: no_mutator.clone(),
        },
        PostPolicyFailureCase {
            config: local_config.clone(),
            broker: failing_broker,
            mutator: no_mutator.clone(),
        },
        PostPolicyFailureCase {
            config: local_config.clone(),
            broker: secret_broker.clone(),
            mutator: failing_mutator,
        },
        PostPolicyFailureCase {
            config: local_config.clone(),
            broker: invalid_header_broker,
            mutator: no_mutator.clone(),
        },
        PostPolicyFailureCase {
            config: closed_config,
            broker: secret_broker,
            mutator: no_mutator,
        },
    ];

    for case in cases {
        let proxy = HttpReverseProxy::new(case.config, policy.clone(), audit.clone(), case.broker)?
            .with_request_mutator(case.mutator)
            .router();
        let response = proxy
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/safe")
                    .body(Body::empty())?,
            )
            .await?;
        assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
    }
    assert_eq!(requests.load(Ordering::SeqCst), 0);

    drop(audit);
    let contents = tokio::fs::read_to_string(&audit_path).await?;
    assert!(!contents.contains("do-not-persist-this-secret"));
    let entries: Vec<serde_json::Value> = contents
        .lines()
        .map(serde_json::from_str)
        .collect::<Result<_, _>>()?;
    assert_eq!(entries.len(), 10);
    for (index, category) in [
        "upstream_address_rejected",
        "secret_resolution_failed",
        "request_mutation_failed",
        "invalid_outbound_secret_header",
        "upstream_transport_failed",
    ]
    .iter()
    .enumerate()
    {
        let pair = [&entries[index * 2], &entries[index * 2 + 1]];
        assert_http_audit_fields(
            pair[0],
            "allow",
            "deadbolt.authz.allow",
            None,
            "get",
            "/safe",
            &http_raw_hash("GET", "/safe", b""),
        )?;
        assert_eq!(pair[0].get("shadow_telemetry"), None);
        assert_http_audit_fields(
            pair[1],
            "deny",
            category,
            Some(category),
            "get",
            "/safe",
            &http_raw_hash("GET", "/safe", b""),
        )?;
        assert_eq!(pair[1].get("shadow_telemetry"), None);
    }
    let verification = verify_audit_logs(std::slice::from_ref(&audit_path)).await;
    assert!(verification.is_ok(), "{verification:?}");
    shutdown
        .send(())
        .map_err(|_| "upstream stopped before shutdown")?;
    upstream_task.await??;
    Ok(())
}

#[tokio::test]
async fn audits_upstream_response_stream_failure() -> Result<(), Box<dyn std::error::Error>> {
    let address: SocketAddr = "127.0.0.1:0".parse()?;
    let listener = TcpListener::bind(address).await?;
    let upstream_address = listener.local_addr()?;
    let upstream_task = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await?;
        let mut request = [0; 2048];
        let _ = stream.read(&mut request).await?;
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 20\r\nConnection: close\r\n\r\nshort")
            .await?;
        stream.shutdown().await
    });

    let directory = tempfile::tempdir()?;
    let audit_path = directory.path().join("audit.jsonl");
    let audit = Arc::new(JsonlHashChainSink::open(&audit_path).await?);
    let config = HttpProxyConfig {
        upstream_url: Url::parse(&format!("http://{upstream_address}"))?,
        bind_address: address,
        max_body_bytes: 4096,
        allowed_private_hosts: vec!["127.0.0.1".to_owned()],
        upstream_secret_header: SecretHeaderMapping::new("token", "authorization", "Bearer ")?,
    };
    let policy = Arc::new(RegoEvaluator::new(
        include_str!("../../../policies/default.rego"),
        EnforcementMode::Enforce,
    ));
    let broker = Arc::new(TestSecretBroker {
        expected_name: "token".to_owned(),
        token: "stream-only-secret-value".to_owned(),
    });
    let proxy = HttpReverseProxy::new(config, policy, audit.clone(), broker)?.router();
    let response = proxy
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/safe")
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(response.status(), StatusCode::OK);
    assert!(
        axum::body::to_bytes(response.into_body(), 4096)
            .await
            .is_err()
    );
    upstream_task.await??;

    drop(audit);
    let contents = timeout(Duration::from_secs(2), async {
        loop {
            if let Ok(contents) = tokio::fs::read_to_string(&audit_path).await
                && contents.lines().count() == 2
            {
                break contents;
            }
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await?;
    assert!(!contents.contains("stream-only-secret-value"));
    let entries: Vec<serde_json::Value> = contents
        .lines()
        .map(serde_json::from_str)
        .collect::<Result<_, _>>()?;
    assert_eq!(entries.len(), 2);
    assert_http_audit_fields(
        &entries[0],
        "allow",
        "deadbolt.authz.allow",
        None,
        "get",
        "/safe",
        &http_raw_hash("GET", "/safe", b""),
    )?;
    assert_http_audit_fields(
        &entries[1],
        "deny",
        "upstream_response_failed",
        Some("upstream_response_failed"),
        "get",
        "/safe",
        &http_raw_hash("GET", "/safe", b""),
    )?;
    assert_eq!(entries[0].get("shadow_telemetry"), None);
    assert_eq!(entries[1].get("shadow_telemetry"), None);
    let verification = verify_audit_logs(std::slice::from_ref(&audit_path)).await;
    assert!(verification.is_ok(), "{verification:?}");
    Ok(())
}

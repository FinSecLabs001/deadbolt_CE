use std::{
    future::Future,
    net::{IpAddr, SocketAddr},
    sync::Arc,
};

use axum::{
    Router,
    body::{Body, to_bytes},
    extract::{State, connect_info::ConnectInfo},
    http::{HeaderMap, HeaderName, HeaderValue, Method, Request, Response, StatusCode, Uri},
    response::IntoResponse,
    routing::any,
};
use chrono::Utc;
use deadbolt_core::{
    AuditEntry, AuditSink, CanonicalIntent, CircuitBreaker, DeadboltError, EnforcementMode,
    HttpMutationContext, LineageSession, NodeSigner, NoopRequestMutator, PolicyDecision,
    PolicyEvaluator, QuotaManager, RequestMutator, ResponseContext, ResponseObserver,
    ResponseScanner, RiskSignalEnvelope, RiskSignalVerifier, SecretBroker, SessionHandoffToken,
    sanitize_policy_reason,
};
use hyper::body::Bytes;
use hyper::header::{
    AUTHORIZATION, CONNECTION, CONTENT_LENGTH, HOST, PROXY_AUTHENTICATE, PROXY_AUTHORIZATION, TE,
    TRAILER, TRANSFER_ENCODING, UPGRADE,
};
use reqwest::{Client, Url, redirect::Policy};
use secrecy::ExposeSecret;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::net::TcpListener;
use uuid::Uuid;

#[derive(Clone, Debug)]
pub struct SecretHeaderMapping {
    pub secret_name: String,
    pub header_name: HeaderName,
    pub value_prefix: String,
}

impl SecretHeaderMapping {
    pub fn new(
        secret_name: impl Into<String>,
        header_name: impl AsRef<str>,
        value_prefix: impl Into<String>,
    ) -> Result<Self, DeadboltError> {
        let secret_name = secret_name.into();
        if secret_name.trim().is_empty() {
            return Err(DeadboltError::HttpProxy(
                "secret environment name must not be empty".to_owned(),
            ));
        }
        let header_name =
            HeaderName::from_bytes(header_name.as_ref().as_bytes()).map_err(|error| {
                DeadboltError::HttpProxy(format!("invalid outbound secret header: {error}"))
            })?;
        if is_reserved_outbound_header(&header_name) {
            return Err(DeadboltError::HttpProxy(
                "outbound secret header cannot be a hop-by-hop or host header".to_owned(),
            ));
        }

        Ok(Self {
            secret_name,
            header_name,
            value_prefix: value_prefix.into(),
        })
    }
}

#[derive(Clone, Debug)]
pub struct HttpProxyConfig {
    pub upstream_url: Url,
    pub bind_address: SocketAddr,
    pub max_body_bytes: usize,
    pub upstream_secret_header: SecretHeaderMapping,
    pub allowed_private_hosts: Vec<String>,
}

impl HttpProxyConfig {
    fn validate(&self) -> Result<(), DeadboltError> {
        if self.max_body_bytes == 0 {
            return Err(DeadboltError::HttpProxy(
                "maximum request body size must be greater than zero".to_owned(),
            ));
        }
        if !matches!(self.upstream_url.scheme(), "http" | "https")
            || self.upstream_url.host_str().is_none()
        {
            return Err(DeadboltError::HttpProxy(
                "upstream URL must use HTTP or HTTPS and include a host".to_owned(),
            ));
        }
        if !self.upstream_url.username().is_empty()
            || self.upstream_url.password().is_some()
            || self.upstream_url.query().is_some()
            || self.upstream_url.fragment().is_some()
        {
            return Err(DeadboltError::HttpProxy(
                "upstream URL cannot contain credentials, a query, or a fragment".to_owned(),
            ));
        }
        if self.upstream_secret_header.secret_name.trim().is_empty() {
            return Err(DeadboltError::HttpProxy(
                "upstream secret name must not be empty".to_owned(),
            ));
        }
        if is_reserved_outbound_header(&self.upstream_secret_header.header_name) {
            return Err(DeadboltError::HttpProxy(
                "outbound secret header cannot be a hop-by-hop or host header".to_owned(),
            ));
        }
        Ok(())
    }
}

#[derive(Clone)]
pub struct HttpReverseProxy {
    config: HttpProxyConfig,
    policy_evaluator: Arc<dyn PolicyEvaluator>,
    audit_sink: Arc<dyn AuditSink>,
    secret_broker: Arc<dyn SecretBroker>,
    request_mutator: Arc<dyn RequestMutator>,
    shadow_value_allowlist: Vec<String>,
    quota: Option<Arc<QuotaManager>>,
    node_signer: Option<Arc<NodeSigner>>,
    risk_signal_verifier: Option<Arc<RiskSignalVerifier>>,
    risk_signals_required: bool,
    response_scanner: ResponseScanner,
    circuit_breaker: Arc<CircuitBreaker>,
    response_observer: Option<Arc<dyn ResponseObserver>>,
}

#[derive(Clone)]
struct ProxyState {
    config: HttpProxyConfig,
    policy_evaluator: Arc<dyn PolicyEvaluator>,
    audit_sink: Arc<dyn AuditSink>,
    secret_broker: Arc<dyn SecretBroker>,
    request_mutator: Arc<dyn RequestMutator>,
    shadow_value_allowlist: Vec<String>,
    quota: Option<Arc<QuotaManager>>,
    node_signer: Option<Arc<NodeSigner>>,
    risk_signal_verifier: Option<Arc<RiskSignalVerifier>>,
    risk_signals_required: bool,
    response_scanner: ResponseScanner,
    circuit_breaker: Arc<CircuitBreaker>,
    response_observer: Option<Arc<dyn ResponseObserver>>,
}

impl HttpReverseProxy {
    pub fn new(
        config: HttpProxyConfig,
        policy_evaluator: Arc<dyn PolicyEvaluator>,
        audit_sink: Arc<dyn AuditSink>,
        secret_broker: Arc<dyn SecretBroker>,
    ) -> Result<Self, DeadboltError> {
        config.validate()?;
        Ok(Self {
            config,
            policy_evaluator,
            audit_sink,
            secret_broker,
            request_mutator: Arc::new(NoopRequestMutator),
            shadow_value_allowlist: Vec::new(),
            quota: None,
            node_signer: None,
            risk_signal_verifier: None,
            risk_signals_required: false,
            response_scanner: ResponseScanner::default(),
            circuit_breaker: Arc::new(CircuitBreaker::new(
                deadbolt_core::CircuitBreakerConfig::default(),
                false,
            )),
            response_observer: None,
        })
    }

    pub fn with_request_mutator(mut self, request_mutator: Arc<dyn RequestMutator>) -> Self {
        self.request_mutator = request_mutator;
        self
    }

    pub fn with_shadow_value_allowlist(mut self, allowlist: Vec<String>) -> Self {
        self.shadow_value_allowlist = allowlist;
        self
    }

    pub fn with_quota(mut self, quota: Arc<QuotaManager>) -> Self {
        self.quota = Some(quota);
        self
    }

    pub fn with_node_signer(mut self, signer: Arc<NodeSigner>) -> Self {
        self.node_signer = Some(signer);
        self
    }

    pub fn with_risk_signal_verifier(
        mut self,
        verifier: Arc<RiskSignalVerifier>,
        required: bool,
    ) -> Self {
        self.risk_signal_verifier = Some(verifier);
        self.risk_signals_required = required;
        self
    }

    pub fn with_response_scanner(mut self, scanner: ResponseScanner) -> Self {
        self.response_scanner = scanner;
        self
    }

    pub fn with_circuit_breaker(mut self, breaker: Arc<CircuitBreaker>) -> Self {
        self.circuit_breaker = breaker;
        self
    }

    pub fn with_response_observer(mut self, observer: Arc<dyn ResponseObserver>) -> Self {
        self.response_observer = Some(observer);
        self
    }

    pub fn router(&self) -> Router {
        let state = Arc::new(ProxyState {
            config: self.config.clone(),
            policy_evaluator: Arc::clone(&self.policy_evaluator),
            audit_sink: Arc::clone(&self.audit_sink),
            secret_broker: Arc::clone(&self.secret_broker),
            request_mutator: Arc::clone(&self.request_mutator),
            shadow_value_allowlist: self.shadow_value_allowlist.clone(),
            quota: self.quota.clone(),
            node_signer: self.node_signer.clone(),
            risk_signal_verifier: self.risk_signal_verifier.clone(),
            risk_signals_required: self.risk_signals_required,
            response_scanner: self.response_scanner.clone(),
            circuit_breaker: Arc::clone(&self.circuit_breaker),
            response_observer: self.response_observer.clone(),
        });
        Router::new().fallback(any(proxy_handler)).with_state(state)
    }

    pub async fn serve(self) -> Result<(), DeadboltError> {
        self.serve_with_shutdown(std::future::pending()).await
    }

    pub async fn serve_with_shutdown<F>(self, shutdown_signal: F) -> Result<(), DeadboltError>
    where
        F: Future<Output = ()> + Send + 'static,
    {
        let listener = TcpListener::bind(self.config.bind_address)
            .await
            .map_err(|error| {
                DeadboltError::HttpProxy(format!(
                    "could not bind HTTP proxy at {}: {error}",
                    self.config.bind_address
                ))
            })?;
        axum::serve(
            listener,
            self.router()
                .into_make_service_with_connect_info::<SocketAddr>(),
        )
        .with_graceful_shutdown(shutdown_signal)
        .await
        .map_err(|error| DeadboltError::HttpProxy(format!("HTTP proxy server failed: {error}")))
    }
}

async fn proxy_handler(
    State(state): State<Arc<ProxyState>>,
    request: Request<Body>,
) -> Response<Body> {
    let tokens = request.headers().get_all("x-deadbolt-session-token");
    let mut values = tokens.iter();
    let token_header = values.next();
    if values.next().is_some() {
        return error_response(
            StatusCode::BAD_REQUEST,
            json!({"error": "multiple_session_tokens"}),
        );
    }
    let verified = token_header.is_some();
    let mut session = if let Some(signer) = &state.node_signer {
        let token = match token_header {
            Some(header) => {
                let parsed = header
                    .to_str()
                    .ok()
                    .filter(|value| value.len() <= 4096)
                    .and_then(|value| serde_json::from_str::<SessionHandoffToken>(value).ok());
                match parsed {
                    Some(token) => Some(token),
                    None => {
                        return error_response(
                            StatusCode::UNAUTHORIZED,
                            json!({"error": "invalid_session_token"}),
                        );
                    }
                }
            }
            None => None,
        };
        match signer.begin(token, state.audit_sink.as_ref(), "http").await {
            Ok(session) => Some(session),
            Err(error) => {
                tracing::warn!(%error, "could not establish HTTP session");
                let status = match error {
                    DeadboltError::InvalidSessionToken(_)
                    | DeadboltError::HandoffReplayDetected(_) => StatusCode::UNAUTHORIZED,
                    _ => StatusCode::INTERNAL_SERVER_ERROR,
                };
                return error_response(status, json!({"error": "session_establishment_failed"}));
            }
        }
    } else {
        if verified {
            return error_response(
                StatusCode::SERVICE_UNAVAILABLE,
                json!({"error": "session_token_verification_unavailable"}),
            );
        }
        None
    };
    let result = proxy_request(&state, request, session.as_mut(), verified).await;
    let mut response = match result {
        Ok(response) => response,
        Err((status, body)) => error_response(status, body),
    };
    response.headers_mut().remove("x-deadbolt-session-token");
    if let (Some(signer), Some(session)) = (&state.node_signer, &session) {
        let header = signer
            .issue(session)
            .and_then(|token| {
                serde_json::to_string(&token)
                    .map_err(|error| DeadboltError::InvalidSessionToken(error.to_string()))
            })
            .and_then(|encoded| {
                HeaderValue::from_str(&encoded)
                    .map_err(|error| DeadboltError::InvalidSessionToken(error.to_string()))
            });
        match header {
            Ok(header) => {
                response
                    .headers_mut()
                    .insert("x-deadbolt-session-token", header);
            }
            Err(error) => {
                tracing::error!(%error, "could not issue HTTP session token");
                return error_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    json!({"error": "session_token_issuance_failed"}),
                );
            }
        }
    }
    response
}

async fn proxy_request(
    state: &ProxyState,
    request: Request<Body>,
    mut session: Option<&mut LineageSession>,
    verified: bool,
) -> Result<Response<Body>, (StatusCode, Value)> {
    if let Some(quota) = &state.quota {
        let key = http_session_key(&request).map_err(|error| {
            tracing::warn!(%error, "could not identify HTTP quota session");
            (
                StatusCode::BAD_REQUEST,
                json!({"error": "invalid_session_identity"}),
            )
        })?;
        let result = match session.as_ref() {
            Some(session) => {
                let local_node_id = state
                    .node_signer
                    .as_ref()
                    .map_or("local", |signer| signer.node_id());
                quota.record_http_session_for(
                    Some(&key),
                    session.session_id,
                    verified,
                    Some(local_node_id),
                    Some(session.source_node_id()),
                    verified.then_some(session.agent_id.as_str()),
                )
            }
            None => quota.record_http_session_for(
                Some(&key),
                Uuid::new_v4(),
                false,
                Some("local"),
                None,
                None,
            ),
        };
        if let Err(error) = result {
            let quota_exceeded = matches!(&error, DeadboltError::QuotaExceeded(_));
            let reason = if quota_exceeded {
                error.to_string()
            } else {
                "quota_state_unavailable".to_owned()
            };
            if record_quota_denial(
                state,
                request.uri().path().to_owned(),
                quota_exceeded,
                reason,
            )
            .await
            .is_err()
            {
                return Err((
                    StatusCode::INTERNAL_SERVER_ERROR,
                    json!({"error": "audit_recording_failed"}),
                ));
            }
            tracing::warn!(%error, "HTTP quota check failed");
            return Err(match error {
                DeadboltError::QuotaExceeded(_) => (
                    StatusCode::TOO_MANY_REQUESTS,
                    json!({"error": error.to_string()}),
                ),
                _ => (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    json!({"error": "quota_state_unavailable"}),
                ),
            });
        }
    }
    let (mut parts, body) = request.into_parts();
    let mut authorization = parts.headers.get_all(AUTHORIZATION).iter();
    let caller_auth_header = match authorization.next() {
        Some(header) => Some(
            header
                .to_str()
                .map_err(|_| {
                    (
                        StatusCode::BAD_REQUEST,
                        json!({"error": "invalid_authorization"}),
                    )
                })?
                .to_owned(),
        ),
        None => None,
    };
    if authorization.next().is_some() {
        return Err((
            StatusCode::BAD_REQUEST,
            json!({"error": "multiple_authorization_headers"}),
        ));
    }
    let request_id = Uuid::new_v4();
    let body = match to_bytes(body, state.config.max_body_bytes).await {
        Ok(body) => body,
        Err(_) => {
            return Err((
                StatusCode::PAYLOAD_TOO_LARGE,
                json!({"error": "request_body_too_large"}),
            ));
        }
    };
    let explicit_session = session
        .as_ref()
        .map(|session| session.session_id.to_string());
    let is_mutation = !matches!(parts.method, Method::GET | Method::HEAD | Method::OPTIONS);
    let circuit = state.circuit_breaker.inspect_request(
        explicit_session.as_deref(),
        body.len() as u64,
        is_mutation,
    );
    if circuit.rule.rule_id().is_some() {
        let shadow = state.circuit_breaker.shadow_mode();
        let entry = AuditEntry {
            timestamp: Utc::now(),
            request_id,
            actor: "http-client".to_owned(),
            protocol: "http".to_owned(),
            tool_name: None,
            action: "http_request.circuit_breaker".to_owned(),
            resource: parts.uri.path().to_owned(),
            decision: if shadow { "shadow_deny" } else { "deny" }.to_owned(),
            rule_id: circuit.rule.rule_id().map(str::to_owned),
            schema_version: Some("0.1.0".to_owned()),
            reason: Some(
                if shadow {
                    "would_block"
                } else {
                    "circuit breaker tripped"
                }
                .to_owned(),
            ),
            raw_context_hash: None,
            risk_signal_status: None,
            risk_signal_key_id: None,
            risk_signal_digest: None,
            child_target_path: None,
            child_target_sha256: None,
            child_lockfile_path: None,
            child_lockfile_sha256: None,
            child_resolution_status: None,
            child_executable: None,
            child_arg_count: None,
            shadow_telemetry: None,
            node_id: None,
            node_seq_num: None,
            node_prev_hash: None,
            agent_id: None,
            session_id: explicit_session
                .as_deref()
                .and_then(|value| Uuid::parse_str(value).ok()),
            session_seq: None,
            prev_session_hash: None,
            pid: None,
            response_redactions_count: None,
            redacted_categories: None,
            injection_markers_stripped: None,
            sanitized_tools_count: None,
            quarantined_tools: None,
            window_call_count: Some(circuit.window_call_count),
            window_mutation_count: Some(circuit.window_mutation_count),
            cumulative_session_bytes: Some(circuit.cumulative_session_bytes),
            cooldown_active: Some(circuit.cooldown_active),
        };
        state.audit_sink.record(entry).await.map_err(|_| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                json!({"error":"audit_recording_failed"}),
            )
        })?;
        if !shadow {
            return Err(policy_denied(
                request_id,
                circuit.rule.rule_id().unwrap_or("CIRCUIT_BREAKER_VOLUME"),
            ));
        }
        tracing::warn!("Would Have Blocked HTTP request circuit breaker");
    }

    let method = parts.method;
    let uri = parts.uri;
    let body_hash = body_hash(&method, &uri, &body);
    let parameters = body_parameters(&body, &body_hash);
    let intent = CanonicalIntent {
        request_id,
        timestamp: Utc::now(),
        // Transport identity only; it is not an authenticated user identity.
        actor: "http-client".to_owned(),
        protocol: "http".to_owned(),
        tool_name: None,
        action: method.as_str().to_ascii_lowercase(),
        resource: uri.path().to_owned(),
        parameters,
        raw_context_hash: body_hash,
        caller_auth_header,
        trusted_user_claims: None,
        risk_signals: None,
        risk_signal_status: None,
        risk_signal_key_id: None,
        risk_signal_digest: None,
        child_target_path: None,
        child_target_sha256: None,
        child_lockfile_path: None,
        child_lockfile_sha256: None,
        child_resolution_status: None,
        child_executable: None,
        child_arg_count: None,
        verified_session_id: Some(circuit.session_id.clone()),
        is_mutation: Some(is_mutation),
        circuit_observation: Some(circuit),
    };
    let mut intent = intent;
    let risk_envelope = match parts.headers.get("x-deadbolt-risk-signals") {
        Some(header) => serde_json::from_slice::<RiskSignalEnvelope>(header.as_bytes())
            .map(Some)
            .unwrap_or(None),
        None => None,
    };
    let risk_result = match risk_envelope {
        Some(envelope) => state
            .risk_signal_verifier
            .as_ref()
            .ok_or(())
            .and_then(|verifier| {
                verifier
                    .verify(&envelope, &intent.raw_context_hash, Utc::now())
                    .map_err(|_| ())
            })
            .map(Some),
        None if parts.headers.contains_key("x-deadbolt-risk-signals")
            || state.risk_signals_required =>
        {
            Err(())
        }
        None => Ok(None),
    };
    match risk_result {
        Ok(Some(verified)) => {
            intent.risk_signals = Some(verified.signals);
            intent.risk_signal_status = Some("verified".to_owned());
            intent.risk_signal_key_id = Some(verified.key_id);
            intent.risk_signal_digest = Some(verified.digest);
        }
        Ok(None) => {}
        Err(()) => {
            intent.risk_signal_status = Some("rejected".to_owned());
            record_audit_failure(
                state,
                &intent,
                "risk_signal_verification",
                &method,
                &uri,
                session.as_deref_mut(),
            )
            .await?;
            return Err((
                StatusCode::UNAUTHORIZED,
                json!({"error": "risk_signal_verification_failed"}),
            ));
        }
    }
    parts.headers.remove("x-deadbolt-risk-signals");

    let malformed_headers = validate_content_length(&parts.headers, body.len())
        .err()
        .or_else(|| validate_connection_tokens(&parts.headers).err());
    if let Some(category) = malformed_headers {
        record_audit_failure(
            state,
            &intent,
            category,
            &method,
            &uri,
            session.as_deref_mut(),
        )
        .await?;
        return Err((StatusCode::BAD_REQUEST, json!({"error": category})));
    }

    if let Err(error) = state
        .request_mutator
        .sanitize_http_request(&mut parts.headers)
        .await
    {
        tracing::error!(%error, %request_id, "HTTP request sanitization failed");
        return Err((
            StatusCode::BAD_GATEWAY,
            json!({"error": "request_sanitization_failed"}),
        ));
    }

    let canonical_intent = match intent.clone().canonicalize(None) {
        Ok(intent) => intent,
        Err(_) => {
            record_audit(
                state,
                &intent,
                "deny",
                Some("path_canonicalization"),
                &method,
                &uri,
                session.as_deref_mut(),
            )
            .await?;
            return Err(policy_denied(request_id, "path_canonicalization"));
        }
    };

    let (decision, decision_meta) = match state
        .policy_evaluator
        .evaluate_with_metadata(&canonical_intent)
        .await
    {
        Ok(result) => result,
        Err(_) => {
            record_audit(
                state,
                &canonical_intent,
                "deny",
                Some("policy_evaluation"),
                &method,
                &uri,
                session.as_deref_mut(),
            )
            .await?;
            return Err(policy_denied(request_id, "policy_evaluation"));
        }
    };

    match decision {
        PolicyDecision::Deny { reason, rule_id } => {
            record_audit_with_reason(
                state,
                &canonical_intent,
                "deny",
                Some((rule_id.as_str(), Some(&reason))),
                &method,
                &uri,
                session.as_deref_mut(),
            )
            .await?;
            return Err(policy_denied(request_id, &rule_id));
        }
        PolicyDecision::Allow { rule_id } => {
            record_audit_with_reason(
                state,
                &canonical_intent,
                "allow",
                Some((rule_id.as_str(), None)),
                &method,
                &uri,
                session.as_deref_mut(),
            )
            .await?;
        }
        PolicyDecision::ShadowDeny { reason, rule_id } => {
            record_audit_with_reason(
                state,
                &canonical_intent,
                "shadow_deny",
                Some((rule_id.as_str(), Some(&reason))),
                &method,
                &uri,
                session.as_deref_mut(),
            )
            .await?;
        }
    }

    let use_mutator_credentials = match state
        .request_mutator
        .provides_http_credentials(&decision_meta)
    {
        Ok(provides_credentials) => provides_credentials,
        Err(error) => {
            tracing::error!(%error, %request_id, "HTTP credential selection failed");
            record_audit_failure(
                state,
                &canonical_intent,
                "credential_selection_failed",
                &method,
                &uri,
                session.as_deref_mut(),
            )
            .await?;
            return Err((
                StatusCode::BAD_GATEWAY,
                json!({"error": "upstream_credential_unavailable"}),
            ));
        }
    };
    let target_url = upstream_target(&state.config.upstream_url, &uri);
    let client = match checked_client(&target_url, &state.config.allowed_private_hosts).await {
        Ok(client) => client,
        Err(error) => {
            tracing::warn!(%error, %request_id, "upstream address rejected");
            record_audit_failure(
                state,
                &canonical_intent,
                "upstream_address_rejected",
                &method,
                &uri,
                session.as_deref_mut(),
            )
            .await?;
            return Err((
                StatusCode::BAD_GATEWAY,
                json!({"error": "upstream_address_rejected"}),
            ));
        }
    };
    let mut outbound_headers = parts.headers;
    outbound_headers.remove("x-deadbolt-session-id");
    outbound_headers.remove("x-deadbolt-agent-id");
    outbound_headers.remove("x-deadbolt-session-token");
    if validate_connection_tokens(&outbound_headers).is_err() {
        record_audit_failure(
            state,
            &canonical_intent,
            "invalid_connection_header",
            &method,
            &uri,
            session.as_deref_mut(),
        )
        .await?;
        return Err((
            StatusCode::BAD_REQUEST,
            json!({"error": "invalid_connection_header"}),
        ));
    }
    strip_hop_by_hop_headers(&mut outbound_headers);
    if !use_mutator_credentials {
        let secret = match state
            .secret_broker
            .resolve(&state.config.upstream_secret_header.secret_name)
            .await
        {
            Ok(secret) => secret,
            Err(_) => {
                record_audit_failure(
                    state,
                    &canonical_intent,
                    "secret_resolution_failed",
                    &method,
                    &uri,
                    session.as_deref_mut(),
                )
                .await?;
                return Err((
                    StatusCode::BAD_GATEWAY,
                    json!({"error": "upstream_credential_unavailable"}),
                ));
            }
        };
        let secret_header_value = match HeaderValue::from_str(&format!(
            "{}{}",
            state.config.upstream_secret_header.value_prefix,
            secret.expose_secret()
        )) {
            Ok(value) => value,
            Err(_) => {
                record_audit_failure(
                    state,
                    &canonical_intent,
                    "invalid_outbound_secret_header",
                    &method,
                    &uri,
                    session.as_deref_mut(),
                )
                .await?;
                return Err((
                    StatusCode::BAD_GATEWAY,
                    json!({"error": "invalid_upstream_header_value"}),
                ));
            }
        };

        outbound_headers.insert(
            state.config.upstream_secret_header.header_name.clone(),
            secret_header_value,
        );
    }
    if let Err(error) = state
        .request_mutator
        .mutate_http_request_with_context(
            &mut outbound_headers,
            &decision_meta,
            HttpMutationContext {
                method: &method,
                target_url: target_url.as_str(),
                body: &body,
            },
        )
        .await
    {
        tracing::error!(%error, %request_id, "HTTP request mutation failed");
        record_audit_failure(
            state,
            &canonical_intent,
            "request_mutation_failed",
            &method,
            &uri,
            session.as_deref_mut(),
        )
        .await?;
        return Err((
            StatusCode::BAD_GATEWAY,
            json!({"error": "request_mutation_failed"}),
        ));
    }

    if let Some(session) = &session {
        let session_id = HeaderValue::from_str(&session.session_id.to_string()).map_err(|_| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                json!({"error": "invalid_session_identity"}),
            )
        })?;
        let agent_id = HeaderValue::from_str(&session.agent_id).map_err(|_| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                json!({"error": "invalid_agent_identity"}),
            )
        })?;
        outbound_headers.insert("x-deadbolt-session-id", session_id);
        outbound_headers.insert("x-deadbolt-agent-id", agent_id);
    }

    let request_bytes = body.len() as u64;
    let upstream_response = match client
        .request(method.clone(), target_url)
        .headers(outbound_headers)
        .body(body)
        .send()
        .await
    {
        Ok(response) => response,
        Err(_) => {
            record_audit_failure(
                state,
                &canonical_intent,
                "upstream_transport_failed",
                &method,
                &uri,
                session,
            )
            .await?;
            return Err((
                StatusCode::BAD_GATEWAY,
                json!({"error": "upstream_request_failed"}),
            ));
        }
    };

    let status = upstream_response.status();
    let mut headers = upstream_response.headers().clone();
    strip_hop_by_hop_headers(&mut headers);
    let response_bytes = match upstream_response.bytes().await {
        Ok(bytes) => bytes,
        Err(error) => {
            tracing::warn!(%error, %request_id, "could not read upstream response body");
            record_audit_failure(
                state,
                &canonical_intent,
                "upstream_response_failed",
                &method,
                &uri,
                session,
            )
            .await?;
            let body = Body::from_stream(futures_util::stream::once(async move {
                Err::<Bytes, std::io::Error>(std::io::Error::other(
                    "upstream response stream failed",
                ))
            }));
            let mut response = Response::new(body);
            *response.status_mut() = status;
            *response.headers_mut() = headers;
            return Ok(response);
        }
    };
    let explicit_session = session
        .as_ref()
        .map(|session| session.session_id.to_string());
    let scan = state.response_scanner.inspect(&response_bytes);
    let circuit = state
        .circuit_breaker
        .inspect_response(explicit_session.as_deref(), response_bytes.len() as u64);
    if let Some(observer) = &state.response_observer {
        let mode = if state.policy_evaluator.shadow_mode() {
            EnforcementMode::Shadow
        } else {
            EnforcementMode::Enforce
        };
        let context = ResponseContext {
            verified_session_id: canonical_intent
                .verified_session_id
                .as_deref()
                .unwrap_or("process-scoped"),
            request_bytes,
            response_bytes: response_bytes.len() as u64,
            enforcement_mode: mode,
        };
        let tripped = observer.on_response(&context).await.map_err(|error| {
            tracing::error!(%error, %request_id, "HTTP response observer failed");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                json!({"error": "response_observer_failed"}),
            )
        })?;
        if tripped {
            let shadow = mode == EnforcementMode::Shadow;
            record_audit_entry(
                state,
                &canonical_intent,
                if shadow { "shadow_deny" } else { "deny" },
                Some("CIRCUIT_BREAKER_VOLUME"),
                Some(
                    if shadow {
                        "would_block"
                    } else {
                        "response volume exceeded"
                    }
                    .to_owned(),
                ),
                AuditRequestContext {
                    method: &method,
                    uri: &uri,
                },
                session,
            )
            .await?;
            if !shadow {
                return Err(policy_denied(request_id, "CIRCUIT_BREAKER_VOLUME"));
            }
        }
    }
    if circuit.rule.rule_id().is_some() {
        let shadow = state.circuit_breaker.shadow_mode();
        let entry = AuditEntry {
            timestamp: Utc::now(),
            request_id,
            actor: "http-client".to_owned(),
            protocol: "http".to_owned(),
            tool_name: None,
            action: "http_response.circuit_breaker".to_owned(),
            resource: uri.path().to_owned(),
            decision: if shadow { "shadow_deny" } else { "deny" }.to_owned(),
            rule_id: circuit.rule.rule_id().map(str::to_owned),
            schema_version: Some("0.1.0".to_owned()),
            reason: Some(
                if shadow {
                    "would_block"
                } else {
                    "circuit breaker tripped"
                }
                .to_owned(),
            ),
            raw_context_hash: None,
            risk_signal_status: None,
            risk_signal_key_id: None,
            risk_signal_digest: None,
            child_target_path: None,
            child_target_sha256: None,
            child_lockfile_path: None,
            child_lockfile_sha256: None,
            child_resolution_status: None,
            child_executable: None,
            child_arg_count: None,
            shadow_telemetry: None,
            node_id: None,
            node_seq_num: None,
            node_prev_hash: None,
            agent_id: None,
            session_id: explicit_session
                .as_deref()
                .and_then(|value| Uuid::parse_str(value).ok()),
            session_seq: None,
            prev_session_hash: None,
            pid: None,
            response_redactions_count: None,
            redacted_categories: None,
            injection_markers_stripped: None,
            sanitized_tools_count: None,
            quarantined_tools: None,
            window_call_count: Some(circuit.window_call_count),
            window_mutation_count: Some(circuit.window_mutation_count),
            cumulative_session_bytes: Some(circuit.cumulative_session_bytes),
            cooldown_active: Some(circuit.cooldown_active),
        };
        state.audit_sink.record(entry).await.map_err(|_| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                json!({"error":"audit_recording_failed"}),
            )
        })?;
        if !shadow {
            return Err(policy_denied(
                request_id,
                circuit.rule.rule_id().unwrap_or("CIRCUIT_BREAKER_VOLUME"),
            ));
        }
        tracing::warn!("Would Have Blocked HTTP response circuit breaker");
    }
    if scan.response_redactions_count > 0 || scan.injection_markers_stripped > 0 {
        if state.response_scanner.action() == deadbolt_core::ResponsePolicyAction::Shadow {
            tracing::warn!("Would Have Redacted/Blocked inbound HTTP upstream response");
        }
        let decision = if scan.blocked { "deny" } else { "allow" };
        let reason = if scan.blocked {
            "inbound response scanner fail-closed block"
        } else if state.response_scanner.action() == deadbolt_core::ResponsePolicyAction::Shadow {
            "inbound response scanner shadow mode"
        } else {
            "inbound response scanner redacted and forwarded"
        };
        let entry = AuditEntry {
            timestamp: canonical_intent.timestamp,
            request_id,
            actor: canonical_intent.actor.clone(),
            protocol: canonical_intent.protocol.clone(),
            tool_name: canonical_intent.tool_name.clone(),
            action: "http_response_scan".to_owned(),
            resource: uri.path().to_owned(),
            decision: decision.to_owned(),
            rule_id: Some("inbound_response_scanner".to_owned()),
            schema_version: Some("0.1.0".to_owned()),
            reason: Some(reason.to_owned()),
            raw_context_hash: Some(canonical_intent.raw_context_hash.clone()),
            risk_signal_status: canonical_intent.risk_signal_status.clone(),
            risk_signal_key_id: canonical_intent.risk_signal_key_id.clone(),
            risk_signal_digest: canonical_intent.risk_signal_digest.clone(),
            child_target_path: canonical_intent.child_target_path.clone(),
            child_target_sha256: canonical_intent.child_target_sha256.clone(),
            child_lockfile_path: canonical_intent.child_lockfile_path.clone(),
            child_lockfile_sha256: canonical_intent.child_lockfile_sha256.clone(),
            child_resolution_status: canonical_intent.child_resolution_status.clone(),
            child_executable: canonical_intent.child_executable.clone(),
            child_arg_count: canonical_intent.child_arg_count,
            shadow_telemetry: None,
            node_id: None,
            node_seq_num: None,
            node_prev_hash: None,
            agent_id: None,
            session_id: None,
            session_seq: None,
            prev_session_hash: None,
            pid: None,
            response_redactions_count: Some(scan.response_redactions_count),
            redacted_categories: Some(scan.redacted_categories.clone()),
            injection_markers_stripped: Some(scan.injection_markers_stripped),
            sanitized_tools_count: None,
            quarantined_tools: None,
            window_call_count: None,
            window_mutation_count: None,
            cumulative_session_bytes: None,
            cooldown_active: None,
        };
        state.audit_sink.record(entry).await.map_err(|error| {
            tracing::error!(%error, %request_id, "could not audit inbound HTTP response");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                json!({"error": "audit_recording_failed"}),
            )
        })?;
        if scan.blocked {
            return Err(policy_denied(request_id, "inbound_response_scanner"));
        }
    }
    let final_body = if scan.response_redactions_count > 0 || scan.injection_markers_stripped > 0 {
        if state.response_scanner.action() == deadbolt_core::ResponsePolicyAction::Shadow
            || scan.blocked
        {
            response_bytes.to_vec()
        } else {
            scan.payload
        }
    } else {
        response_bytes.to_vec()
    };
    headers.remove(CONTENT_LENGTH);
    headers.insert(
        CONTENT_LENGTH,
        HeaderValue::from_str(&final_body.len().to_string()).map_err(|_| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                json!({"error": "invalid_response_length"}),
            )
        })?,
    );
    let body = Body::from(final_body);
    let mut response = Response::new(body);
    *response.status_mut() = status;
    *response.headers_mut() = headers;
    Ok(response)
}

fn http_session_key(request: &Request<Body>) -> Result<String, DeadboltError> {
    let peer = request
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .ok_or_else(|| DeadboltError::QuotaState("HTTP peer address is unavailable".to_owned()))?;
    let mut hasher = Sha256::new();
    hasher.update(peer.0.ip().to_string().as_bytes());
    hasher.update([0]);
    if let Some(agent) = request.headers().get(axum::http::header::USER_AGENT) {
        hasher.update(agent.as_bytes());
    }
    Ok(format!(
        "http-anon-{}",
        &hex::encode(hasher.finalize())[..32]
    ))
}

async fn checked_client(target: &Url, allowlist: &[String]) -> Result<Client, DeadboltError> {
    let name = target
        .host_str()
        .ok_or_else(|| DeadboltError::HttpProxy("upstream URL has no host".to_owned()))?
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_owned();
    let port = target
        .port_or_known_default()
        .ok_or_else(|| DeadboltError::HttpProxy("upstream URL has no port".to_owned()))?;
    let addresses: Vec<_> = tokio::net::lookup_host((name.as_str(), port))
        .await
        .map_err(|error| {
            DeadboltError::HttpProxy(format!("upstream DNS resolution failed: {error}"))
        })?
        .collect();
    if addresses.is_empty() {
        return Err(DeadboltError::HttpProxy(
            "upstream DNS returned no addresses".to_owned(),
        ));
    }
    let host_allowed = allowlist
        .iter()
        .any(|entry| entry.eq_ignore_ascii_case(&name));
    for address in &addresses {
        if restricted_ip(address.ip())
            && !host_allowed
            && !allowlist
                .iter()
                .any(|entry| entry.parse::<IpAddr>().ok() == Some(address.ip()))
        {
            return Err(DeadboltError::HttpProxy(format!(
                "upstream address {} is restricted",
                address.ip()
            )));
        }
    }
    Client::builder()
        .no_proxy()
        .redirect(Policy::none())
        .resolve_to_addrs(&name, &addresses)
        .build()
        .map_err(|error| DeadboltError::HttpProxy(format!("could not build HTTP client: {error}")))
}

fn restricted_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => {
            ip.is_loopback() || ip.is_private() || ip.is_link_local() || ip.is_unspecified()
        }
        IpAddr::V6(ip) => {
            if let Some(ip) = ip.to_ipv4_mapped() {
                return restricted_ip(IpAddr::V4(ip));
            }
            ip.is_loopback()
                || ip.is_unique_local()
                || ip.is_unicast_link_local()
                || ip.is_unspecified()
        }
    }
}

async fn record_quota_denial(
    state: &ProxyState,
    resource: String,
    quota_exceeded: bool,
    reason: String,
) -> Result<(), DeadboltError> {
    let entry = AuditEntry {
        timestamp: Utc::now(),
        request_id: Uuid::new_v4(),
        actor: "http-client".to_owned(),
        protocol: "http".to_owned(),
        tool_name: None,
        action: "http_request.quota".to_owned(),
        resource,
        decision: "deny".to_owned(),
        rule_id: Some(if quota_exceeded {
            "quota_exceeded".to_owned()
        } else {
            "quota_state_unavailable".to_owned()
        }),
        schema_version: Some("0.1.0".to_owned()),
        reason: Some(reason),
        raw_context_hash: None,
        risk_signal_status: None,
        risk_signal_key_id: None,
        risk_signal_digest: None,
        child_target_path: None,
        child_target_sha256: None,
        child_lockfile_path: None,
        child_lockfile_sha256: None,
        child_resolution_status: None,
        child_executable: None,
        child_arg_count: None,
        shadow_telemetry: None,
        node_id: None,
        node_seq_num: None,
        node_prev_hash: None,
        agent_id: None,
        session_id: None,
        session_seq: None,
        prev_session_hash: None,
        pid: None,
        response_redactions_count: None,
        redacted_categories: None,
        injection_markers_stripped: None,
        sanitized_tools_count: None,
        quarantined_tools: None,
        window_call_count: None,
        window_mutation_count: None,
        cumulative_session_bytes: None,
        cooldown_active: None,
    };
    state.audit_sink.record(entry).await
}

async fn record_audit(
    state: &ProxyState,
    intent: &CanonicalIntent,
    decision: &str,
    rule_id: Option<&str>,
    method: &Method,
    uri: &Uri,
    session: Option<&mut LineageSession>,
) -> Result<(), (StatusCode, Value)> {
    record_audit_with_reason(
        state,
        intent,
        decision,
        rule_id.map(|rule_id| (rule_id, None)),
        method,
        uri,
        session,
    )
    .await
}

async fn record_audit_with_reason(
    state: &ProxyState,
    intent: &CanonicalIntent,
    decision: &str,
    rule_id_reason: Option<(&str, Option<&str>)>,
    method: &Method,
    uri: &Uri,
    session: Option<&mut LineageSession>,
) -> Result<(), (StatusCode, Value)> {
    let (rule_id, reason) =
        rule_id_reason.map_or((None, None), |(rule_id, reason)| (Some(rule_id), reason));
    record_audit_entry(
        state,
        intent,
        decision,
        rule_id,
        reason.map(sanitize_policy_reason),
        AuditRequestContext { method, uri },
        session,
    )
    .await
}

async fn record_audit_failure(
    state: &ProxyState,
    intent: &CanonicalIntent,
    category: &'static str,
    method: &Method,
    uri: &Uri,
    session: Option<&mut LineageSession>,
) -> Result<(), (StatusCode, Value)> {
    record_audit_entry(
        state,
        intent,
        "deny",
        Some(category),
        Some(category.to_owned()),
        AuditRequestContext { method, uri },
        session,
    )
    .await
}

async fn record_audit_entry(
    state: &ProxyState,
    intent: &CanonicalIntent,
    decision: &str,
    rule_id: Option<&str>,
    reason: Option<String>,
    context: AuditRequestContext<'_>,
    session: Option<&mut LineageSession>,
) -> Result<(), (StatusCode, Value)> {
    let mut entry = AuditEntry {
        timestamp: intent.timestamp,
        request_id: intent.request_id,
        actor: intent.actor.clone(),
        protocol: intent.protocol.clone(),
        tool_name: intent.tool_name.clone(),
        action: intent.action.clone(),
        resource: intent.resource.clone(),
        decision: decision.to_owned(),
        rule_id: rule_id.map(str::to_owned),
        schema_version: Some("0.1.0".to_owned()),
        reason,
        raw_context_hash: Some(intent.raw_context_hash.clone()),
        risk_signal_status: intent.risk_signal_status.clone(),
        risk_signal_key_id: intent.risk_signal_key_id.clone(),
        risk_signal_digest: intent.risk_signal_digest.clone(),
        child_target_path: intent.child_target_path.clone(),
        child_target_sha256: intent.child_target_sha256.clone(),
        child_lockfile_path: intent.child_lockfile_path.clone(),
        child_lockfile_sha256: intent.child_lockfile_sha256.clone(),
        child_resolution_status: intent.child_resolution_status.clone(),
        child_executable: intent.child_executable.clone(),
        child_arg_count: intent.child_arg_count,
        shadow_telemetry: state.policy_evaluator.shadow_mode().then(|| {
            intent.shadow_telemetry_with_allowlist(
                Some(context.method.as_str()),
                Some(context.uri.path()),
                &state.shadow_value_allowlist,
            )
        }),
        node_id: None,
        node_seq_num: None,
        node_prev_hash: None,
        agent_id: None,
        session_id: None,
        session_seq: None,
        prev_session_hash: None,
        pid: None,
        response_redactions_count: None,
        redacted_categories: None,
        injection_markers_stripped: None,
        sanitized_tools_count: None,
        quarantined_tools: None,
        window_call_count: None,
        window_mutation_count: None,
        cumulative_session_bytes: None,
        cooldown_active: None,
    };
    entry.redact_caller_auth(intent.caller_auth_header.as_deref());
    let result = match (state.node_signer.as_ref(), session) {
        (Some(signer), Some(session)) => {
            signer
                .record(session, state.audit_sink.as_ref(), entry)
                .await
        }
        (None, None) => state.audit_sink.record(entry).await,
        _ => Err(DeadboltError::AuditChainIntegrity(
            "session context is inconsistent".to_owned(),
        )),
    };
    result.map_err(|_| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            json!({"error": "audit_recording_failed"}),
        )
    })
}

struct AuditRequestContext<'a> {
    method: &'a Method,
    uri: &'a Uri,
}

fn policy_denied(request_id: Uuid, rule_id: &str) -> (StatusCode, Value) {
    (
        StatusCode::FORBIDDEN,
        json!({
            "error": "policy_denied",
            "rule_id": rule_id,
            "request_id": request_id.to_string(),
        }),
    )
}

fn error_response(status: StatusCode, body: Value) -> Response<Body> {
    (status, axum::Json(body)).into_response()
}

fn body_hash(method: &Method, uri: &Uri, body: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(method.as_str().as_bytes());
    hasher.update([0]);
    hasher.update(
        uri.path_and_query()
            .map_or("/", |value| value.as_str())
            .as_bytes(),
    );
    hasher.update([0]);
    hasher.update(body);
    hex::encode(hasher.finalize())
}

fn body_parameters(body: &[u8], body_hash: &str) -> Value {
    if body.is_empty() {
        Value::Null
    } else {
        match serde_json::from_slice(body) {
            Ok(parameters) => parameters,
            Err(_) => json!({
                "body_sha256": body_hash,
                "body_bytes": body.len(),
            }),
        }
    }
}

fn upstream_target(base: &Url, uri: &Uri) -> Url {
    let mut target = base.clone();
    let base_path = base.path().trim_end_matches('/');
    let incoming_path = uri.path().trim_start_matches('/');
    let path = if incoming_path.is_empty() {
        if base_path.is_empty() {
            "/".to_owned()
        } else {
            base_path.to_owned()
        }
    } else if base_path.is_empty() {
        format!("/{incoming_path}")
    } else {
        format!("{base_path}/{incoming_path}")
    };
    target.set_path(&path);
    target.set_query(uri.query());
    target
}

fn strip_hop_by_hop_headers(headers: &mut HeaderMap) {
    let connection_headers: Vec<HeaderName> = headers
        .get_all(CONNECTION)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .filter_map(|name| HeaderName::from_bytes(name.trim().as_bytes()).ok())
        .collect();
    for header in connection_headers {
        headers.remove(header);
    }

    for header in [
        CONNECTION,
        HOST,
        HeaderName::from_static("keep-alive"),
        HeaderName::from_static("proxy-connection"),
        PROXY_AUTHENTICATE,
        PROXY_AUTHORIZATION,
        TE,
        TRAILER,
        TRANSFER_ENCODING,
        UPGRADE,
    ] {
        headers.remove(header);
    }
}

fn validate_content_length(
    headers: &HeaderMap,
    actual_body_length: usize,
) -> Result<(), &'static str> {
    let mut values = headers.get_all(CONTENT_LENGTH).iter();
    let Some(value) = values.next() else {
        return Ok(());
    };
    if values.next().is_some() {
        return Err("invalid_content_length");
    }
    let declared_length = value
        .as_bytes()
        .iter()
        .all(u8::is_ascii_digit)
        .then(|| value.to_str().ok()?.parse::<usize>().ok())
        .flatten()
        .ok_or("invalid_content_length")?;
    if declared_length != actual_body_length {
        return Err("invalid_content_length");
    }
    Ok(())
}

fn validate_connection_tokens(headers: &HeaderMap) -> Result<(), &'static str> {
    for value in headers.get_all(CONNECTION) {
        let value = value.to_str().map_err(|_| "invalid_connection_header")?;
        for token in value.split(',') {
            let token = token.trim();
            if token.is_empty() || HeaderName::from_bytes(token.as_bytes()).is_err() {
                return Err("invalid_connection_header");
            }
        }
    }
    Ok(())
}

fn is_hop_by_hop_header(name: &HeaderName) -> bool {
    [
        CONNECTION,
        HeaderName::from_static("keep-alive"),
        HeaderName::from_static("proxy-connection"),
        PROXY_AUTHENTICATE,
        PROXY_AUTHORIZATION,
        TE,
        TRAILER,
        TRANSFER_ENCODING,
        UPGRADE,
    ]
    .iter()
    .any(|header| name == header)
}

fn is_reserved_outbound_header(name: &HeaderName) -> bool {
    is_hop_by_hop_header(name) || name == HOST || name == CONTENT_LENGTH
}

#[cfg(test)]
mod tests {
    use super::{checked_client, http_session_key};
    use axum::{body::Body, extract::connect_info::ConnectInfo, http::Request};
    use reqwest::Url;
    use std::net::SocketAddr;

    #[test]
    fn session_identity_ignores_unsigned_headers() -> Result<(), Box<dyn std::error::Error>> {
        let peer: SocketAddr = "127.0.0.1:42".parse()?;
        let anonymous = || {
            Request::builder()
                .header("user-agent", "client")
                .extension(ConnectInfo(peer))
                .body(Body::empty())
        };
        let first = http_session_key(&anonymous()?)?;
        assert!(first.starts_with("http-anon-"));
        assert_eq!(first, http_session_key(&anonymous()?)?);
        let identified = Request::builder()
            .header("x-deadbolt-agent-id", "agent")
            .header("x-deadbolt-session-id", "session")
            .header("user-agent", "client")
            .extension(ConnectInfo(peer))
            .body(Body::empty())?;
        assert_eq!(http_session_key(&identified)?, first);
        assert!(http_session_key(&Request::new(Body::empty())).is_err());
        Ok(())
    }

    #[tokio::test]
    async fn private_targets_require_explicit_allowlisting()
    -> Result<(), Box<dyn std::error::Error>> {
        for host in [
            "169.254.169.254",
            "10.0.0.1",
            "127.0.0.1",
            "[::1]",
            "[::ffff:10.0.0.1]",
            "[fe80::1]",
            "[fc00::1]",
        ] {
            let url = Url::parse(&format!("http://{host}"))?;
            assert!(checked_client(&url, &[]).await.is_err(), "{host}");
        }
        let url = Url::parse("http://10.0.0.1")?;
        assert!(checked_client(&url, &["10.0.0.1".to_owned()]).await.is_ok());
        assert!(
            checked_client(&url, &["10.0.0.2".to_owned()])
                .await
                .is_err()
        );
        Ok(())
    }
}

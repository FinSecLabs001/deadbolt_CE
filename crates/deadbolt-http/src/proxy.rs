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
    AuditEntry, AuditSink, CanonicalIntent, DeadboltError, HttpMutationContext, LineageSession,
    NodeSigner, NoopRequestMutator, PolicyDecision, PolicyEvaluator, QuotaManager, RequestMutator,
    SecretBroker, SessionHandoffToken, sanitize_policy_reason,
};
use hyper::header::{
    CONNECTION, CONTENT_LENGTH, HOST, PROXY_AUTHENTICATE, PROXY_AUTHORIZATION, TE, TRAILER,
    TRANSFER_ENCODING, UPGRADE,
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
            Some(session) => quota.record_http_session(Some(&key), session.session_id, verified),
            None => quota.record_http_call(&key),
        };
        result.map_err(|error| {
            tracing::warn!(%error, "HTTP quota check failed");
            match error {
                DeadboltError::QuotaExceeded(_) => (
                    StatusCode::TOO_MANY_REQUESTS,
                    json!({"error": "quota_exceeded"}),
                ),
                _ => (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    json!({"error": "quota_state_unavailable"}),
                ),
            }
        })?;
    }
    let (mut parts, body) = request.into_parts();
    let request_id = Uuid::new_v4();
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
    let body = match to_bytes(body, state.config.max_body_bytes).await {
        Ok(body) => body,
        Err(_) => {
            return Err((
                StatusCode::PAYLOAD_TOO_LARGE,
                json!({"error": "request_body_too_large"}),
            ));
        }
    };

    let method = parts.method;
    let uri = parts.uri;
    let body_hash = body_hash(&method, &uri, &body);
    let parameters = body_parameters(&body, &body_hash);
    let intent = CanonicalIntent {
        request_id,
        timestamp: Utc::now(),
        actor: "http-client".to_owned(),
        protocol: "http".to_owned(),
        tool_name: None,
        action: method.as_str().to_ascii_lowercase(),
        resource: uri.path().to_owned(),
        parameters,
        raw_context_hash: body_hash,
    };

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

    let use_mutator_credentials = state
        .request_mutator
        .provides_http_credentials(&decision_meta)
        .map_err(|error| {
            tracing::error!(%error, %request_id, "HTTP credential selection failed");
            (
                StatusCode::BAD_GATEWAY,
                json!({"error": "upstream_credential_unavailable"}),
            )
        })?;
    let target_url = upstream_target(&state.config.upstream_url, &uri);
    let client = checked_client(&target_url, &state.config.allowed_private_hosts)
        .await
        .map_err(|error| {
            tracing::warn!(%error, %request_id, "upstream address rejected");
            (
                StatusCode::BAD_GATEWAY,
                json!({"error": "upstream_address_rejected"}),
            )
        })?;
    let mut outbound_headers = parts.headers;
    outbound_headers.remove("x-deadbolt-session-id");
    outbound_headers.remove("x-deadbolt-agent-id");
    outbound_headers.remove("x-deadbolt-session-token");
    strip_hop_by_hop_headers(&mut outbound_headers);
    if !use_mutator_credentials {
        let secret = match state
            .secret_broker
            .resolve(&state.config.upstream_secret_header.secret_name)
            .await
        {
            Ok(secret) => secret,
            Err(_) => {
                record_audit(
                    state,
                    &canonical_intent,
                    "secret_resolution_failed",
                    None,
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
        let secret_header_value = HeaderValue::from_str(&format!(
            "{}{}",
            state.config.upstream_secret_header.value_prefix,
            secret.expose_secret()
        ))
        .map_err(|_| {
            (
                StatusCode::BAD_GATEWAY,
                json!({"error": "invalid_upstream_header_value"}),
            )
        })?;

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
        record_audit(
            state,
            &canonical_intent,
            "request_mutation_failed",
            None,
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

    let upstream_response = client
        .request(method, target_url)
        .headers(outbound_headers)
        .body(body)
        .send()
        .await
        .map_err(|_| {
            (
                StatusCode::BAD_GATEWAY,
                json!({"error": "upstream_request_failed"}),
            )
        })?;

    let status = upstream_response.status();
    let mut headers = upstream_response.headers().clone();
    strip_hop_by_hop_headers(&mut headers);
    let body = Body::from_stream(upstream_response.bytes_stream());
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
    let entry = AuditEntry {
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
        reason: reason.map(sanitize_policy_reason),
        raw_context_hash: Some(intent.raw_context_hash.clone()),
        shadow_telemetry: state.policy_evaluator.shadow_mode().then(|| {
            intent.shadow_telemetry_with_allowlist(
                Some(method.as_str()),
                Some(uri.path()),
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
    };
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

use std::{
    collections::HashMap,
    future::Future,
    path::{Path, PathBuf},
    pin::Pin,
    process::Stdio,
    sync::Arc,
};

use async_trait::async_trait;
use chrono::Utc;
use deadbolt_core::{
    AuditEntry, AuditSink, CanonicalIntent, DeadboltError, FilePathGuard, LineageSession,
    NodeSigner, NoopRequestMutator, PolicyDecision, PolicyEvaluator, QuotaManager, RequestMutator,
    SecretBroker, SessionHandoffToken, sanitize_policy_reason,
};
use secrecy::ExposeSecret;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::{
    io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader},
    process::Command,
    sync::Mutex,
};
use uuid::Uuid;
use zeroize::{Zeroize, Zeroizing};

use crate::protocol::{JsonRpcRequest, JsonRpcResponse, McpOperation};

struct SensitiveRequest(JsonRpcRequest);

impl std::ops::Deref for SensitiveRequest {
    type Target = JsonRpcRequest;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl std::ops::DerefMut for SensitiveRequest {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

impl Drop for SensitiveRequest {
    fn drop(&mut self) {
        wipe_json(&mut self.0.params);
    }
}

struct SensitiveValue(Value);

impl Drop for SensitiveValue {
    fn drop(&mut self) {
        wipe_json(&mut self.0);
    }
}

fn wipe_json(value: &mut Value) {
    match value {
        Value::String(value) => value.zeroize(),
        Value::Array(values) => values.iter_mut().for_each(wipe_json),
        Value::Object(values) => values.values_mut().for_each(wipe_json),
        _ => {}
    }
}

const CLIENT_ACTOR: &str = "mcp-client";

struct SessionAuditSink {
    signer: Arc<NodeSigner>,
    base: Arc<dyn AuditSink>,
    session: Arc<Mutex<LineageSession>>,
}

#[async_trait]
impl AuditSink for SessionAuditSink {
    async fn record(&self, entry: AuditEntry) -> Result<(), DeadboltError> {
        let mut session = self.session.lock().await;
        self.signer
            .record(&mut session, self.base.as_ref(), entry)
            .await
    }
}

type ChildStartupVerifier = Box<
    dyn FnOnce(u32) -> Pin<Box<dyn Future<Output = Result<(), DeadboltError>> + Send>>
        + Send
        + Sync,
>;

pub struct McpStdioProxy {
    command: Command,
    extra_child_env: HashMap<String, String>,
    secret_names: Vec<String>,
    secret_broker: Arc<dyn SecretBroker>,
    policy_evaluator: Arc<dyn PolicyEvaluator>,
    audit_sink: Arc<dyn AuditSink>,
    request_mutator: Arc<dyn RequestMutator>,
    shadow_value_allowlist: Vec<String>,
    allowed_roots: Vec<PathBuf>,
    quota: Option<Arc<QuotaManager>>,
    node_signer: Option<Arc<NodeSigner>>,
    active_lineage: Option<Arc<Mutex<LineageSession>>>,
    child_startup_verifier: Option<ChildStartupVerifier>,
}

impl McpStdioProxy {
    pub fn new<S>(
        command: Command,
        secret_names: impl IntoIterator<Item = S>,
        secret_broker: Arc<dyn SecretBroker>,
        policy_evaluator: Arc<dyn PolicyEvaluator>,
        audit_sink: Arc<dyn AuditSink>,
    ) -> Self
    where
        S: Into<String>,
    {
        Self {
            command,
            extra_child_env: HashMap::new(),
            secret_names: secret_names.into_iter().map(Into::into).collect(),
            secret_broker,
            policy_evaluator,
            audit_sink,
            request_mutator: Arc::new(NoopRequestMutator),
            shadow_value_allowlist: Vec::new(),
            allowed_roots: Vec::new(),
            quota: None,
            node_signer: None,
            active_lineage: None,
            child_startup_verifier: None,
        }
    }

    pub fn with_request_mutator(mut self, request_mutator: Arc<dyn RequestMutator>) -> Self {
        self.request_mutator = request_mutator;
        self
    }

    /// Add child environment variables after clearing the inherited environment.
    /// Brokered secrets take precedence over entries with the same name.
    pub fn with_extra_child_env(mut self, extra_child_env: HashMap<String, String>) -> Self {
        self.extra_child_env = extra_child_env;
        self
    }

    pub fn with_shadow_value_allowlist(mut self, allowlist: Vec<String>) -> Self {
        self.shadow_value_allowlist = allowlist;
        self
    }

    pub fn with_allowed_roots(mut self, roots: Vec<PathBuf>) -> Self {
        self.allowed_roots = roots;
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

    /// Verify a spawned child before relaying MCP traffic.
    pub fn with_child_startup_verifier<F, Fut>(mut self, verifier: F) -> Self
    where
        F: FnOnce(u32) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<(), DeadboltError>> + Send + 'static,
    {
        self.child_startup_verifier = Some(Box::new(move |pid| Box::pin(verifier(pid))));
        self
    }

    pub async fn run(self) -> Result<(), DeadboltError> {
        self.run_with_io(tokio::io::stdin(), tokio::io::stdout())
            .await
    }

    pub async fn run_with_io<R, W>(
        mut self,
        parent_input: R,
        parent_output: W,
    ) -> Result<(), DeadboltError>
    where
        R: AsyncRead + Unpin + Send + 'static,
        W: AsyncWrite + Unpin + Send + 'static,
    {
        let _quota_session = self
            .quota
            .as_ref()
            .map(QuotaManager::start_session)
            .transpose()?;
        let current_dir = std::env::current_dir().map_err(|error| {
            DeadboltError::PathTraversalDenied(format!(
                "could not obtain current directory: {error}"
            ))
        })?;
        let child_dir =
            resolve_child_directory(&current_dir, self.command.as_std().get_current_dir());
        let roots = if self.allowed_roots.is_empty() {
            vec![current_dir]
        } else {
            self.allowed_roots.clone()
        };
        let path_guard = FilePathGuard::new(&child_dir, &roots)?;
        self.command.env_clear();
        self.command.envs(&self.extra_child_env);
        for secret_name in &self.secret_names {
            let secret = self.secret_broker.resolve(secret_name).await?;
            self.command.env(secret_name, secret.expose_secret());
        }

        self.command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .kill_on_drop(true);
        let mut child = self.command.spawn().map_err(|error| {
            DeadboltError::McpProxy(format!("could not spawn MCP child process: {error}"))
        })?;

        if let Some(verifier) = self.child_startup_verifier.take() {
            let pid = child.id().ok_or_else(|| {
                DeadboltError::McpProxy("spawned MCP child has no process ID".to_owned())
            })?;
            verifier(pid).await?;
        }

        let mut child_stdin = child
            .stdin
            .take()
            .ok_or_else(|| DeadboltError::McpProxy("MCP child stdin was not piped".to_owned()))?;
        let child_stdout = child
            .stdout
            .take()
            .ok_or_else(|| DeadboltError::McpProxy("MCP child stdout was not piped".to_owned()))?;

        let output = Arc::new(Mutex::new(parent_output));
        let relay_output = Arc::clone(&output);
        let pending_tokens = Arc::new(Mutex::new(HashMap::<String, Value>::new()));
        let relay_tokens = Arc::clone(&pending_tokens);
        let signer_enabled = self.node_signer.is_some();
        let mut relay_task = tokio::spawn(async move {
            relay_child_stdout(child_stdout, relay_output, relay_tokens, signer_enabled).await
        });
        let base_audit = Arc::clone(&self.audit_sink);
        let mut current_session: Option<Arc<Mutex<LineageSession>>> = None;
        let mut relay_result = None;
        let mut parent_reader = BufReader::new(parent_input);
        let mut input_line = Zeroizing::new(Vec::new());

        loop {
            self.active_lineage = None;
            input_line.zeroize();
            let bytes_read = tokio::select! {
                joined = &mut relay_task => {
                    relay_result = Some(joined
                        .map_err(|error| DeadboltError::McpProxy(format!(
                            "child stdout relay task failed: {error}"
                        )))
                        .and_then(|result| result));
                    break;
                }
                result = parent_reader.read_until(b'\n', &mut input_line) => {
                    result.map_err(|error| DeadboltError::McpProxy(format!(
                        "could not read parent MCP input: {error}"
                    )))?
                }
            };
            if bytes_read == 0 {
                break;
            }

            if input_line.last() == Some(&b'\n') {
                input_line.pop();
            }
            if input_line.last() == Some(&b'\r') {
                input_line.pop();
            }

            let mut request = match serde_json::from_slice::<JsonRpcRequest>(&input_line) {
                Ok(request) => SensitiveRequest(request),
                Err(error) => {
                    self.write_error(
                        &output,
                        Value::Null,
                        -32700,
                        format!("Parse error: {error}"),
                        None,
                    )
                    .await?;
                    continue;
                }
            };

            if let Err(message) = request.validate() {
                self.write_error(&output, response_id(&request), -32600, message, None)
                    .await?;
                continue;
            }

            let token_value = request
                .params
                .pointer("/_meta/deadbolt_session_token")
                .cloned();
            if token_value.is_some() && self.node_signer.is_none() {
                let intent = intent_for_request(
                    Uuid::new_v4(),
                    &request.method,
                    &request.method,
                    request.params.clone(),
                    &input_line,
                );
                self.deny_request(
                    &request,
                    &intent,
                    "session_token_verification_unavailable",
                    "session-token verification is unavailable".to_owned(),
                    None,
                    &output,
                )
                .await?;
                continue;
            }

            let original_params = SensitiveValue(request.params.clone());
            if let Some(signer) = &self.node_signer {
                self.active_lineage = None;
                let token = match token_value {
                    Some(value) => {
                        if !matches!(request.method.as_str(), "initialize" | "tools/call") {
                            self.write_error(
                                &output,
                                response_id(&request),
                                -32602,
                                "session token is not allowed on this method",
                                None,
                            )
                            .await?;
                            continue;
                        }
                        let parsed = match value {
                            Value::String(value) => {
                                serde_json::from_str::<SessionHandoffToken>(&value)
                            }
                            value => serde_json::from_value::<SessionHandoffToken>(value),
                        };
                        match parsed {
                            Ok(token) => Some(token),
                            Err(_) => {
                                self.write_error(
                                    &output,
                                    response_id(&request),
                                    -32001,
                                    "invalid session token",
                                    None,
                                )
                                .await?;
                                continue;
                            }
                        }
                    }
                    None => None,
                };
                if token.is_some() || current_session.is_none() {
                    match signer.begin(token, base_audit.as_ref(), "mcp").await {
                        Ok(session) => current_session = Some(Arc::new(Mutex::new(session))),
                        Err(error) => {
                            self.write_error(
                                &output,
                                response_id(&request),
                                -32001,
                                format!("session establishment failed: {error}"),
                                None,
                            )
                            .await?;
                            continue;
                        }
                    }
                }
                let session = current_session
                    .as_ref()
                    .ok_or_else(|| {
                        DeadboltError::McpProxy("session initialization failed".to_owned())
                    })?
                    .clone();
                self.active_lineage = Some(session.clone());
                self.audit_sink = if request.id.is_some() {
                    Arc::new(SessionAuditSink {
                        signer: signer.clone(),
                        base: base_audit.clone(),
                        session,
                    })
                } else {
                    base_audit.clone()
                };
                if let Some(meta) = request
                    .params
                    .get_mut("_meta")
                    .and_then(Value::as_object_mut)
                {
                    meta.remove("deadbolt_session_token");
                }
            }
            if request.method == "tools/call" {
                self.request_mutator
                    .sanitize_mcp_call(&mut request.params)
                    .await?;
            }
            let forward = self
                .handle_request(&request, &input_line, &output, &path_guard)
                .await?;
            if let Some(decision_meta) = forward {
                if let Some(decision_meta) = decision_meta {
                    self.request_mutator
                        .mutate_mcp_call(&mut request.params, &decision_meta)
                        .await?;
                    let arguments = request.params.get("arguments").ok_or_else(|| {
                        DeadboltError::McpProtocol(
                            "mutated tools/call is missing arguments".to_owned(),
                        )
                    })?;
                    if let Err(error) = path_guard.validate_arguments(arguments) {
                        let intent = intent_for_request(
                            Uuid::new_v4(),
                            "call",
                            &request.method,
                            arguments.clone(),
                            &input_line,
                        );
                        self.deny_request(
                            &request,
                            &intent,
                            "path_traversal",
                            error.to_string(),
                            None,
                            &output,
                        )
                        .await?;
                        continue;
                    }
                }
                if let Some(session) = &self.active_lineage {
                    if matches!(request.method.as_str(), "initialize" | "tools/call") {
                        let params = request.params.as_object_mut().ok_or_else(|| {
                            DeadboltError::McpProtocol(
                                "session metadata requires object params".to_owned(),
                            )
                        })?;
                        let meta = params
                            .entry("_meta")
                            .or_insert_with(|| json!({}))
                            .as_object_mut()
                            .ok_or_else(|| {
                                DeadboltError::McpProtocol(
                                    "session metadata must be an object".to_owned(),
                                )
                            })?;
                        let session = session.lock().await;
                        meta.insert("deadbolt_session_id".to_owned(), json!(session.session_id));
                        meta.insert("deadbolt_agent_id".to_owned(), json!(session.agent_id));
                        meta.remove("deadbolt_session_token");
                    }
                    if let Some(id) = &request.id {
                        let signer = self.node_signer.as_ref().ok_or_else(|| {
                            DeadboltError::McpProxy("session signer unavailable".to_owned())
                        })?;
                        let token = serde_json::to_value(signer.issue(&*session.lock().await)?)
                            .map_err(|error| DeadboltError::McpProtocol(error.to_string()))?;
                        let mut pending = pending_tokens.lock().await;
                        if pending.len() >= 10_000 || pending.contains_key(&id.to_string()) {
                            return Err(DeadboltError::McpProtocol(
                                "too many pending requests or duplicate request ID".to_owned(),
                            ));
                        }
                        pending.insert(id.to_string(), token);
                    }
                }
                if request.params != original_params.0 {
                    let mut frame: Value =
                        serde_json::from_slice(&input_line).map_err(|error| {
                            DeadboltError::McpProtocol(format!(
                                "could not deserialize MCP request for mutation: {error}"
                            ))
                        })?;
                    frame["params"] = request.params.clone();
                    let serialized = serde_json::to_vec(&frame).map_err(|error| {
                        DeadboltError::McpProtocol(format!(
                            "could not serialize mutated MCP request: {error}"
                        ))
                    });
                    wipe_json(&mut frame);
                    input_line.zeroize();
                    *input_line = serialized?;
                }
                child_stdin.write_all(&input_line).await.map_err(|error| {
                    DeadboltError::McpProxy(format!(
                        "could not forward MCP request to child: {error}"
                    ))
                })?;
                child_stdin.write_all(b"\n").await.map_err(|error| {
                    DeadboltError::McpProxy(format!(
                        "could not terminate forwarded MCP request: {error}"
                    ))
                })?;
                child_stdin.flush().await.map_err(|error| {
                    DeadboltError::McpProxy(format!("could not flush MCP child stdin: {error}"))
                })?;
                wipe_json(&mut request.params);
                input_line.zeroize();
            }
        }

        drop(child_stdin);
        let status = child.wait().await.map_err(|error| {
            DeadboltError::McpProxy(format!("could not wait for MCP child process: {error}"))
        })?;

        if let Some(result) = relay_result {
            result?;
        } else {
            relay_task.await.map_err(|error| {
                DeadboltError::McpProxy(format!("child stdout relay task failed: {error}"))
            })??;
        }

        if !status.success() {
            return Err(DeadboltError::McpProxy(format!(
                "MCP child process exited with status {status}"
            )));
        }
        Ok(())
    }

    async fn handle_request<W>(
        &self,
        request: &JsonRpcRequest,
        raw_request: &[u8],
        output: &Arc<Mutex<W>>,
        path_guard: &FilePathGuard,
    ) -> Result<Option<Option<Value>>, DeadboltError>
    where
        W: AsyncWrite + Unpin + Send,
    {
        let request_id = Uuid::new_v4();
        match request.operation() {
            Ok(McpOperation::PassThrough) => {
                let intent = intent_for_passthrough(request, request_id, raw_request);
                self.audit_sink
                    .record(self.audit_entry(&intent, "passthrough", None, None))
                    .await?;
                Ok(Some(None))
            }
            Ok(McpOperation::ToolCall(params)) => {
                if let Some(quota) = &self.quota
                    && let Err(error) = quota.record_tool_call()
                {
                    let rule_id = if matches!(error, DeadboltError::QuotaExceeded(_)) {
                        "quota_exceeded"
                    } else {
                        "quota_state_unavailable"
                    };
                    let mut intent = intent_for_request(
                        request_id,
                        "call",
                        &params.name,
                        params.arguments,
                        raw_request,
                    );
                    intent.tool_name = Some(params.name);
                    self.deny_request(request, &intent, rule_id, error.to_string(), None, output)
                        .await?;
                    return Ok(None);
                }
                if let Err(error) = path_guard.validate_arguments(&params.arguments) {
                    let mut intent = intent_for_request(
                        request_id,
                        "call",
                        &params.name,
                        params.arguments,
                        raw_request,
                    );
                    intent.tool_name = Some(params.name);
                    self.deny_request(
                        request,
                        &intent,
                        "path_traversal",
                        error.to_string(),
                        None,
                        output,
                    )
                    .await?;
                    return Ok(None);
                }
                let resource = match resource_from_tool_arguments(&params.name, &params.arguments) {
                    Ok(resource) => resource,
                    Err(reason) => {
                        let mut intent = intent_for_request(
                            request_id,
                            "call",
                            &params.name,
                            params.arguments,
                            raw_request,
                        );
                        intent.tool_name = Some(params.name);
                        self.deny_request(
                            request,
                            &intent,
                            "invalid_tool_resource",
                            reason,
                            None,
                            output,
                        )
                        .await?;
                        return Ok(None);
                    }
                };
                let action = tool_action(&params.name);
                let mut intent = intent_for_request(
                    request_id,
                    &action,
                    &resource,
                    params.arguments,
                    raw_request,
                );
                intent.tool_name = Some(params.name);
                Ok(self
                    .authorize_request(request, intent, output)
                    .await?
                    .map(Some))
            }
            Ok(McpOperation::ResourceRead(params)) => {
                let intent = intent_for_request(
                    request_id,
                    "read",
                    &params.uri,
                    json!({ "uri": params.uri }),
                    raw_request,
                );
                Ok(self
                    .authorize_request(request, intent, output)
                    .await?
                    .map(|_| None))
            }
            Ok(McpOperation::Unsupported) => {
                let intent = intent_for_request(
                    request_id,
                    &request.method,
                    &request.method,
                    request.params.clone(),
                    raw_request,
                );
                self.deny_request(
                    request,
                    &intent,
                    "unsupported_method",
                    format!(
                        "MCP method {:?} is not permitted by this proxy",
                        request.method
                    ),
                    None,
                    output,
                )
                .await?;
                Ok(None)
            }
            Err(reason) => {
                let intent = intent_for_request(
                    request_id,
                    &request.method,
                    &request.method,
                    request.params.clone(),
                    raw_request,
                );
                self.audit_sink
                    .record(self.audit_entry(&intent, "invalid_request", None, None))
                    .await?;
                self.write_error(output, response_id(request), -32602, reason, None)
                    .await?;
                Ok(None)
            }
        }
    }

    async fn authorize_request<W>(
        &self,
        request: &JsonRpcRequest,
        intent: CanonicalIntent,
        output: &Arc<Mutex<W>>,
    ) -> Result<Option<Value>, DeadboltError>
    where
        W: AsyncWrite + Unpin + Send,
    {
        let canonical_intent = match intent.clone().canonicalize(None) {
            Ok(intent) => intent,
            Err(error) => {
                self.deny_request(
                    request,
                    &intent,
                    "path_canonicalization",
                    error.to_string(),
                    None,
                    output,
                )
                .await?;
                return Ok(None);
            }
        };

        let (decision, decision_meta) = match self
            .policy_evaluator
            .evaluate_with_metadata(&canonical_intent)
            .await
        {
            Ok(result) => result,
            Err(error) => {
                self.deny_request(
                    request,
                    &canonical_intent,
                    "policy_evaluation",
                    error.to_string(),
                    None,
                    output,
                )
                .await?;
                return Ok(None);
            }
        };

        match decision {
            PolicyDecision::Allow { rule_id } => {
                self.audit_sink
                    .record(self.audit_entry(&canonical_intent, "allow", Some(&rule_id), None))
                    .await?;
                Ok(Some(decision_meta))
            }
            PolicyDecision::ShadowDeny { reason, rule_id } => {
                self.audit_sink
                    .record(self.audit_entry(
                        &canonical_intent,
                        "shadow_deny",
                        Some(&rule_id),
                        Some(&reason),
                    ))
                    .await?;
                Ok(Some(decision_meta))
            }
            PolicyDecision::Deny { reason, rule_id } => {
                self.deny_request(
                    request,
                    &canonical_intent,
                    &rule_id,
                    reason.clone(),
                    Some(&reason),
                    output,
                )
                .await?;
                Ok(None)
            }
        }
    }

    async fn deny_request<W>(
        &self,
        request: &JsonRpcRequest,
        intent: &CanonicalIntent,
        rule_id: &str,
        reason: String,
        audit_reason: Option<&str>,
        output: &Arc<Mutex<W>>,
    ) -> Result<(), DeadboltError>
    where
        W: AsyncWrite + Unpin + Send,
    {
        self.audit_sink
            .record(self.audit_entry(intent, "deny", Some(rule_id), audit_reason))
            .await?;

        if request.id.is_some() {
            self.write_error(
                output,
                response_id(request),
                -32001,
                reason,
                Some(json!({
                    "rule_id": rule_id,
                    "request_id": intent.request_id.to_string(),
                })),
            )
            .await?;
        }
        Ok(())
    }

    async fn write_error<W>(
        &self,
        output: &Arc<Mutex<W>>,
        id: Value,
        code: i64,
        message: impl Into<String>,
        data: Option<Value>,
    ) -> Result<(), DeadboltError>
    where
        W: AsyncWrite + Unpin + Send,
    {
        let response = JsonRpcResponse::error(id, code, message, data);
        let mut response = serde_json::to_value(response)
            .map_err(|error| DeadboltError::McpProtocol(error.to_string()))?;
        if let (Some(signer), Some(session)) = (&self.node_signer, &self.active_lineage) {
            let token = serde_json::to_value(signer.issue(&*session.lock().await)?)
                .map_err(|error| DeadboltError::McpProtocol(error.to_string()))?;
            attach_response_token(&mut response, token)?;
        }
        let mut serialized = serde_json::to_vec(&response).map_err(|error| {
            DeadboltError::McpProtocol(format!(
                "could not serialize JSON-RPC error response: {error}"
            ))
        })?;
        serialized.push(b'\n');
        let mut parent_output = output.lock().await;
        parent_output
            .write_all(&serialized)
            .await
            .map_err(|error| {
                DeadboltError::McpProxy(format!(
                    "could not write JSON-RPC error to parent stdout: {error}"
                ))
            })?;
        parent_output.flush().await.map_err(|error| {
            DeadboltError::McpProxy(format!(
                "could not flush JSON-RPC error to parent stdout: {error}"
            ))
        })
    }

    fn audit_entry(
        &self,
        intent: &CanonicalIntent,
        decision: &str,
        rule_id: Option<&str>,
        reason: Option<&str>,
    ) -> AuditEntry {
        AuditEntry {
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
            shadow_telemetry: self.policy_evaluator.shadow_mode().then(|| {
                intent.shadow_telemetry_with_allowlist(None, None, &self.shadow_value_allowlist)
            }),
            node_id: None,
            node_seq_num: None,
            node_prev_hash: None,
            agent_id: None,
            session_id: None,
            session_seq: None,
            prev_session_hash: None,
            pid: None,
        }
    }
}

async fn relay_child_stdout<W>(
    child_stdout: tokio::process::ChildStdout,
    parent_output: Arc<Mutex<W>>,
    pending_tokens: Arc<Mutex<HashMap<String, Value>>>,
    signer_enabled: bool,
) -> Result<(), DeadboltError>
where
    W: AsyncWrite + Unpin + Send,
{
    let mut reader = BufReader::new(child_stdout);
    let mut line = Vec::new();
    loop {
        line.clear();
        let bytes_read = reader.read_until(b'\n', &mut line).await.map_err(|error| {
            DeadboltError::McpProxy(format!("could not read MCP child stdout: {error}"))
        })?;
        if bytes_read == 0 {
            return Ok(());
        }
        if signer_enabled {
            let mut frame: Value = serde_json::from_slice(&line).map_err(|error| {
                DeadboltError::McpProtocol(format!("invalid child response: {error}"))
            })?;
            if frame.get("result").is_some() || frame.get("error").is_some() {
                let id = frame.get("id").ok_or_else(|| {
                    DeadboltError::McpProtocol("child response has no ID".to_owned())
                })?;
                let token = pending_tokens
                    .lock()
                    .await
                    .remove(&id.to_string())
                    .ok_or_else(|| {
                        DeadboltError::McpProtocol(
                            "child response has no matching session".to_owned(),
                        )
                    })?;
                attach_response_token(&mut frame, token)?;
                line = serde_json::to_vec(&frame)
                    .map_err(|error| DeadboltError::McpProtocol(error.to_string()))?;
                line.push(b'\n');
            }
        }
        let mut output = parent_output.lock().await;
        output.write_all(&line).await.map_err(|error| {
            DeadboltError::McpProxy(format!("could not relay child stdout: {error}"))
        })?;
        output.flush().await.map_err(|error| {
            DeadboltError::McpProxy(format!("could not flush relayed child stdout: {error}"))
        })?;
    }
}

fn attach_response_token(frame: &mut Value, token: Value) -> Result<(), DeadboltError> {
    let container = if frame.get("error").is_some() {
        let error = frame
            .get_mut("error")
            .and_then(Value::as_object_mut)
            .ok_or_else(|| DeadboltError::McpProtocol("invalid error response".to_owned()))?;
        error.entry("data").or_insert_with(|| json!({}))
    } else {
        frame
            .get_mut("result")
            .ok_or_else(|| DeadboltError::McpProtocol("response has no result".to_owned()))?
    };
    let object = container.as_object_mut().ok_or_else(|| {
        DeadboltError::McpProtocol("response metadata container is not an object".to_owned())
    })?;
    let meta = object
        .entry("_meta")
        .or_insert_with(|| json!({}))
        .as_object_mut()
        .ok_or_else(|| {
            DeadboltError::McpProtocol("response metadata is not an object".to_owned())
        })?;
    meta.insert("deadbolt_session_token".to_owned(), token);
    Ok(())
}

fn intent_for_passthrough(
    request: &JsonRpcRequest,
    request_id: Uuid,
    raw_request: &[u8],
) -> CanonicalIntent {
    intent_for_request(
        request_id,
        &request.method,
        &format!("mcp://discovery/{}", request.method),
        request.params.clone(),
        raw_request,
    )
}

fn intent_for_request(
    request_id: Uuid,
    action: &str,
    resource: &str,
    parameters: Value,
    raw_request: &[u8],
) -> CanonicalIntent {
    CanonicalIntent {
        request_id,
        timestamp: Utc::now(),
        actor: CLIENT_ACTOR.to_owned(),
        protocol: "mcp".to_owned(),
        tool_name: None,
        action: action.to_owned(),
        resource: resource.to_owned(),
        parameters,
        raw_context_hash: hex::encode(Sha256::digest(raw_request)),
    }
}

fn resource_from_tool_arguments(name: &str, arguments: &Value) -> Result<String, String> {
    let mut resource = None;
    for key in ["path", "uri", "resource", "file_path", "filename"] {
        if let Some(value) = arguments.get(key) {
            let candidate = value
                .as_str()
                .ok_or_else(|| format!("tools/call arguments.{key} must be a string"))?;
            if candidate.trim().is_empty() {
                return Err(format!("tools/call arguments.{key} must not be empty"));
            }
            if let Some(previous) = resource
                && previous != candidate
            {
                return Err("tools/call contains conflicting resource arguments".to_owned());
            }
            resource = Some(candidate);
        }
    }

    resource
        .map(str::to_owned)
        .ok_or_else(|| format!("tools/call for {name:?} is missing a resource path"))
}

fn tool_action(name: &str) -> String {
    let normalized = name.to_ascii_lowercase();
    match normalized.split(['_', '-', '.', ':']).next() {
        Some(candidate) => candidate.to_owned(),
        None => normalized,
    }
}

fn response_id(request: &JsonRpcRequest) -> Value {
    match request.id.as_ref() {
        Some(id) => id.clone(),
        None => Value::Null,
    }
}

/// Relative child directories are resolved from the proxy process directory;
/// an omitted directory leaves the child in that same directory.
fn resolve_child_directory(current_dir: &Path, configured: Option<&Path>) -> PathBuf {
    match configured {
        Some(path) if path.is_absolute() => path.to_path_buf(),
        Some(path) => current_dir.join(path),
        None => current_dir.to_path_buf(),
    }
}

#[cfg(test)]
mod tests {
    use super::{resolve_child_directory, resource_from_tool_arguments, tool_action};
    use serde_json::json;
    use std::path::Path;

    #[test]
    fn maps_tool_name_and_path_to_policy_inputs() {
        assert_eq!(tool_action("read_file"), "read");
        assert_eq!(
            resource_from_tool_arguments("read_file", &json!({"path": "data/item"})),
            Ok("data/item".to_owned())
        );
    }

    #[test]
    fn rejects_non_string_resource_arguments() {
        assert!(resource_from_tool_arguments("read_file", &json!({"path": 12})).is_err());
    }

    #[test]
    fn rejects_tool_calls_without_a_resource_path() {
        assert!(resource_from_tool_arguments("read_file", &json!({})).is_err());
    }

    #[test]
    fn resolves_child_working_directory_against_proxy_current_directory() {
        let current = Path::new("workspace");
        assert_eq!(
            resolve_child_directory(current, None),
            Path::new("workspace")
        );
        assert_eq!(
            resolve_child_directory(current, Some(Path::new("child"))),
            Path::new("workspace").join("child")
        );
    }
}

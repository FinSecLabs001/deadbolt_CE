use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    fs,
    future::Future,
    path::{Path, PathBuf},
    pin::Pin,
    process::Stdio,
    sync::Arc,
};

use async_trait::async_trait;
use chrono::Utc;
use deadbolt_core::{
    AuditEntry, AuditSink, CanonicalIntent, CircuitBreaker, CircuitObservation, DeadboltError,
    EnforcementMode, FilePathGuard, LineageSession, NodeSigner, NoopRequestMutator, PolicyDecision,
    PolicyEvaluator, QuotaManager, RequestMutator, ResponseContext, ResponseObserver,
    ResponseScanner, RiskSignalEnvelope, RiskSignalVerifier, SecretBroker, SessionHandoffToken,
    ToolMetadataSanitizer, ToolNameGuard, VerifiedRiskSignals, sanitize_policy_reason,
};
use secrecy::ExposeSecret;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::{
    io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader},
    process::Command,
    sync::{Mutex, oneshot},
};
use uuid::Uuid;
use zeroize::{Zeroize, Zeroizing};

use crate::protocol::{JsonRpcRequest, JsonRpcResponse, McpOperation, ToolsCallParams};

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

type ToolSchemaVerifier = Arc<dyn Fn(&str, &str) -> Result<(), DeadboltError> + Send + Sync>;
type ToolSchemaPinCallback =
    Arc<dyn Fn(&ToolSchemaPinContext) -> Result<(), DeadboltError> + Send + Sync>;
type ToolSchemaAuditHook = Arc<
    dyn Fn(ToolSchemaPinEvent) -> Pin<Box<dyn Future<Output = Result<(), DeadboltError>> + Send>>
        + Send
        + Sync,
>;

struct SchemaHooks {
    verifier: Option<ToolSchemaVerifier>,
    callback: Option<ToolSchemaPinCallback>,
}

struct ResponseHooks {
    audit_sink: Arc<dyn AuditSink>,
    scanner: ResponseScanner,
    sanitizer: ToolMetadataSanitizer,
    name_guard: ToolNameGuard,
    circuit_breaker: Arc<CircuitBreaker>,
    observer: Option<Arc<dyn ResponseObserver>>,
    mode: EnforcementMode,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ToolSchemaPinOutcome {
    Pinned,
    Verified,
    RejectedMismatch,
    RejectedUnpinned,
    RejectedUnobserved,
    RejectedQuarantined,
    RejectedPending,
    RejectedVerifier,
    RejectedRemoved,
    RejectedProbe,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ToolSchemaPinEvent {
    pub session_id: Option<Uuid>,
    pub tool_name: String,
    pub approved_sha256: Option<String>,
    pub observed_sha256: Option<String>,
    pub outcome: ToolSchemaPinOutcome,
    pub audit_entry: AuditEntry,
}

#[derive(Clone, Debug)]
struct SchemaObservation {
    session_id: Option<Uuid>,
    tool_name: String,
    approved_sha256: Option<String>,
    observed_sha256: Option<String>,
    outcome: ToolSchemaPinOutcome,
}

/// Pin state before the callback decides whether to accept the observation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ToolSchemaPinStatus {
    New,
    Matched,
    Mismatch,
    Quarantined,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ToolSchemaPinContext {
    pub session_id: Option<Uuid>,
    pub tool_name: String,
    pub approved_sha256: Option<String>,
    pub observed_sha256: String,
    pub status: ToolSchemaPinStatus,
}

#[derive(Default)]
struct SchemaState {
    pins: BTreeMap<String, String>,
    observed: BTreeMap<String, String>,
    blocked: BTreeSet<String>,
    compromised: bool,
    pending: HashMap<String, PendingSchemaResponse>,
    inflight: HashSet<String>,
    probes: HashMap<String, oneshot::Sender<Value>>,
    read_only_tools: HashSet<String>,
    accounting: HashMap<String, PendingAccounting>,
}

struct PendingAccounting {
    session_id: String,
    request_bytes: u64,
    is_tool_call: bool,
    audit: Arc<dyn AuditSink>,
    entry: AuditEntry,
}

struct RequestContext<'a> {
    session_id: &'a str,
    is_mutation: bool,
    circuit: Option<&'a CircuitObservation>,
    caller_auth_header: Option<&'a str>,
}

struct PendingSchemaResponse {
    session: Option<Arc<Mutex<LineageSession>>>,
    audit: Arc<dyn AuditSink>,
    entry: AuditEntry,
    schema_audit: SchemaAudit,
}

#[derive(Clone)]
struct SchemaAudit {
    signer: Option<Arc<NodeSigner>>,
    session: Option<Arc<Mutex<LineageSession>>>,
    sink: Arc<dyn AuditSink>,
    hook: Option<ToolSchemaAuditHook>,
    template: AuditEntry,
}

impl SchemaAudit {
    async fn persist(&self, entry: AuditEntry) -> Result<AuditEntry, DeadboltError> {
        match (&self.signer, &self.session) {
            (Some(signer), Some(session)) => {
                signer
                    .record_entry(&mut *session.lock().await, self.sink.as_ref(), entry)
                    .await
            }
            (None, None) => {
                self.sink.record(entry.clone()).await?;
                Ok(entry)
            }
            _ => Err(DeadboltError::McpProxy(
                "schema audit lineage unavailable".to_owned(),
            )),
        }
    }

    async fn record(&self, observation: SchemaObservation) -> Result<AuditEntry, DeadboltError> {
        let accepted = matches!(
            observation.outcome,
            ToolSchemaPinOutcome::Pinned | ToolSchemaPinOutcome::Verified
        );
        let reason = match observation.outcome {
            ToolSchemaPinOutcome::Pinned => "schema_pinned",
            ToolSchemaPinOutcome::Verified => "schema_verified",
            ToolSchemaPinOutcome::RejectedMismatch => "schema_mismatch",
            ToolSchemaPinOutcome::RejectedUnpinned => "schema_unpinned",
            ToolSchemaPinOutcome::RejectedUnobserved => "schema_unobserved",
            ToolSchemaPinOutcome::RejectedQuarantined => "schema_quarantined",
            ToolSchemaPinOutcome::RejectedPending => "schema_pending",
            ToolSchemaPinOutcome::RejectedVerifier => "schema_verifier_rejected",
            ToolSchemaPinOutcome::RejectedRemoved => "schema_removed",
            ToolSchemaPinOutcome::RejectedProbe => "schema_probe_failed",
        };
        let mut entry = self.template.clone();
        entry.timestamp = Utc::now();
        entry.request_id = Uuid::new_v4();
        entry.tool_name = Some(observation.tool_name.clone());
        entry.action = "TOOL_SCHEMA_PIN".to_owned();
        entry.resource = format!(
            "mcp://tool-schema/{}/{}",
            observation.approved_sha256.as_deref().unwrap_or("-"),
            observation.observed_sha256.as_deref().unwrap_or("-")
        );
        entry.decision = if accepted { "allow" } else { "deny" }.to_owned();
        entry.rule_id = Some("tool_schema_pin".to_owned());
        entry.reason = Some(reason.to_owned());
        let persisted = self.persist(entry).await?;
        if let Some(hook) = &self.hook {
            let result = hook(ToolSchemaPinEvent {
                session_id: observation.session_id,
                tool_name: observation.tool_name,
                approved_sha256: observation.approved_sha256,
                observed_sha256: observation.observed_sha256,
                outcome: observation.outcome,
                audit_entry: persisted.clone(),
            })
            .await;
            if let Err(error) = result {
                let mut failed = self.template.clone();
                failed.timestamp = Utc::now();
                failed.request_id = Uuid::new_v4();
                failed.tool_name = persisted.tool_name.clone();
                failed.action = "TOOL_SCHEMA_PIN".to_owned();
                failed.resource = persisted.resource.clone();
                failed.decision = "deny".to_owned();
                failed.rule_id = Some("tool_schema_pin".to_owned());
                failed.reason = Some("schema_audit_hook_failed".to_owned());
                self.persist(failed).await?;
                return Err(error);
            }
        }
        Ok(persisted)
    }
}

enum SchemaInspectionFailure {
    Rejected(DeadboltError, bool),
    AuditHook(DeadboltError),
}

impl From<DeadboltError> for SchemaInspectionFailure {
    fn from(error: DeadboltError) -> Self {
        Self::Rejected(error, false)
    }
}

pub struct McpStdioProxy {
    command: Command,
    extra_child_env: HashMap<String, String>,
    secret_names: Vec<String>,
    secret_broker: Arc<dyn SecretBroker>,
    policy_evaluator: Arc<dyn PolicyEvaluator>,
    audit_sink: Arc<dyn AuditSink>,
    base_audit_sink: Arc<dyn AuditSink>,
    request_mutator: Arc<dyn RequestMutator>,
    shadow_value_allowlist: Vec<String>,
    allowed_roots: Vec<PathBuf>,
    quota: Option<Arc<QuotaManager>>,
    node_signer: Option<Arc<NodeSigner>>,
    active_lineage: Option<Arc<Mutex<LineageSession>>>,
    child_startup_verifier: Option<ChildStartupVerifier>,
    launch_resolution: Option<ChildResolution>,
    risk_signal_verifier: Option<Arc<RiskSignalVerifier>>,
    risk_signals_required: bool,
    tool_schema_verifier: Option<ToolSchemaVerifier>,
    tool_schema_pin_callback: Option<ToolSchemaPinCallback>,
    tool_schema_audit_hook: Option<ToolSchemaAuditHook>,
    require_pinned_tool_schemas: bool,
    response_scanner: ResponseScanner,
    metadata_sanitizer: ToolMetadataSanitizer,
    tool_name_guard: ToolNameGuard,
    circuit_breaker: Arc<CircuitBreaker>,
    response_observer: Option<Arc<dyn ResponseObserver>>,
    read_only_tools: HashSet<String>,
}

#[derive(Clone, Debug)]
struct ChildResolution {
    executable: String,
    arg_count: u64,
    status: &'static str,
    target_path: Option<String>,
    target_sha256: Option<String>,
    lockfile_path: Option<String>,
    lockfile_sha256: Option<String>,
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
            base_audit_sink: audit_sink.clone(),
            audit_sink,
            request_mutator: Arc::new(NoopRequestMutator),
            shadow_value_allowlist: Vec::new(),
            allowed_roots: Vec::new(),
            quota: None,
            node_signer: None,
            active_lineage: None,
            child_startup_verifier: None,
            launch_resolution: None,
            risk_signal_verifier: None,
            risk_signals_required: false,
            tool_schema_verifier: None,
            tool_schema_pin_callback: None,
            tool_schema_audit_hook: None,
            require_pinned_tool_schemas: false,
            response_scanner: ResponseScanner::default(),
            metadata_sanitizer: ToolMetadataSanitizer::default(),
            tool_name_guard: ToolNameGuard::default(),
            circuit_breaker: Arc::new(CircuitBreaker::new(
                deadbolt_core::CircuitBreakerConfig::default(),
                false,
            )),
            response_observer: None,
            read_only_tools: HashSet::new(),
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

    /// Inspect each canonical input-schema digest before accepting a tools/list response.
    pub fn with_tool_schema_verifier<F>(mut self, verifier: F) -> Self
    where
        F: Fn(&str, &str) -> Result<(), DeadboltError> + Send + Sync + 'static,
    {
        self.tool_schema_verifier = Some(Arc::new(verifier));
        self
    }

    /// Require a session pin before forwarding a tool call.
    pub fn with_required_tool_schema_pins(mut self, required: bool) -> Self {
        self.require_pinned_tool_schemas = required;
        self
    }

    /// Inspect session and pin state before accepting each tool schema.
    pub fn with_tool_schema_pin_callback<F>(mut self, callback: F) -> Self
    where
        F: Fn(&ToolSchemaPinContext) -> Result<(), DeadboltError> + Send + Sync + 'static,
    {
        self.tool_schema_pin_callback = Some(Arc::new(callback));
        self
    }

    /// Await an audit checkpoint for each pin, verification, or schema rejection.
    pub fn with_tool_schema_audit_hook<F, Fut>(mut self, hook: F) -> Self
    where
        F: Fn(ToolSchemaPinEvent) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<(), DeadboltError>> + Send + 'static,
    {
        self.tool_schema_audit_hook = Some(Arc::new(move |event| Box::pin(hook(event))));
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

    pub fn with_response_observer(mut self, observer: Arc<dyn ResponseObserver>) -> Self {
        self.response_observer = Some(observer);
        self
    }

    /// Mark operator-approved tool names read-only even before catalog discovery.
    pub fn with_read_only_tools(mut self, tools: impl IntoIterator<Item = String>) -> Self {
        self.read_only_tools = tools.into_iter().collect();
        self
    }

    pub fn with_metadata_hygiene(
        mut self,
        strict_metadata_hygiene: bool,
        pinned_names: Vec<String>,
        allowlisted_names: Vec<String>,
    ) -> Self {
        self.metadata_sanitizer = ToolMetadataSanitizer::new(strict_metadata_hygiene);
        self.tool_name_guard = ToolNameGuard::new(pinned_names).with_allowlist(allowlisted_names);
        self
    }

    pub fn with_circuit_breaker(mut self, breaker: Arc<CircuitBreaker>) -> Self {
        self.circuit_breaker = breaker;
        self
    }

    pub async fn run(self) -> Result<(), DeadboltError> {
        self.run_with_io(tokio::io::stdin(), tokio::io::stdout())
            .await
    }

    fn verify_risk_signals(
        &self,
        request: &JsonRpcRequest,
        raw_request: &[u8],
    ) -> Result<Option<VerifiedRiskSignals>, ()> {
        let value = request.params.pointer("/_meta/deadbolt_risk_signals");
        let Some(value) = value else {
            return if self.risk_signals_required {
                Err(())
            } else {
                Ok(None)
            };
        };
        let verifier = self.risk_signal_verifier.as_ref().ok_or(())?;
        let envelope: RiskSignalEnvelope = serde_json::from_value(value.clone()).map_err(|_| ())?;
        let digest = mcp_raw_context_hash(raw_request);
        verifier
            .verify(&envelope, &digest, Utc::now())
            .map(Some)
            .map_err(|_| ())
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
        let caller_token = match std::env::var("DEADBOLT_MCP_CALLER_TOKEN") {
            Ok(token) => Some(Zeroizing::new(token)),
            Err(std::env::VarError::NotPresent) => None,
            Err(std::env::VarError::NotUnicode(_)) => {
                return Err(DeadboltError::McpProxy(
                    "DEADBOLT_MCP_CALLER_TOKEN is not valid Unicode".to_owned(),
                ));
            }
        };
        let _quota_session = if let Some(quota) = &self.quota {
            match quota.start_session() {
                Ok(session) => Some(session),
                Err(error) => {
                    let is_limit = matches!(&error, DeadboltError::QuotaExceeded(_));
                    let intent = intent_for_request(
                        Uuid::new_v4(),
                        "quota",
                        "mcp-session",
                        Value::Null,
                        b"",
                    );
                    self.base_audit_sink
                        .record(self.audit_entry(
                            &intent,
                            "deny",
                            Some(if is_limit {
                                "quota_exceeded"
                            } else {
                                "quota_state_unavailable"
                            }),
                            Some(&error.to_string()),
                        ))
                        .await?;
                    return Err(error);
                }
            }
        } else {
            None
        };
        let current_dir = std::env::current_dir().map_err(|error| {
            DeadboltError::PathTraversalDenied(format!(
                "could not obtain current directory: {error}"
            ))
        })?;
        let child_dir =
            resolve_child_directory(&current_dir, self.command.as_std().get_current_dir());
        self.launch_resolution = resolve_child_command(&self.command, &child_dir);
        if self
            .launch_resolution
            .as_ref()
            .is_some_and(|resolution| resolution.status == "unresolved")
            && !self.policy_evaluator.shadow_mode()
        {
            let executable = self
                .launch_resolution
                .as_ref()
                .map_or("unknown", |resolution| resolution.executable.as_str());
            return Err(DeadboltError::McpProxy(format!(
                "could not resolve MCP child target for {executable} in enforce mode"
            )));
        }
        let roots = if self.allowed_roots.is_empty() {
            vec![current_dir]
        } else {
            self.allowed_roots.clone()
        };
        let path_guard = FilePathGuard::new(&child_dir, &roots)?;
        self.command.env_clear();
        self.command.envs(&self.extra_child_env);
        if let Some(launch) = &self.launch_resolution {
            match launch.executable.as_str() {
                "npx" => {
                    self.command.env("npm_config_offline", "true");
                }
                "uvx" => {
                    self.command.env("UV_OFFLINE", "1");
                }
                _ => {}
            }
        }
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
        let pending_tokens = Arc::new(Mutex::new(
            HashMap::<String, Arc<Mutex<LineageSession>>>::new(),
        ));
        let relay_tokens = Arc::clone(&pending_tokens);
        let schema_state = Arc::new(Mutex::new(SchemaState::default()));
        let relay_schemas = Arc::clone(&schema_state);
        let schema_hooks = SchemaHooks {
            verifier: self.tool_schema_verifier.clone(),
            callback: self.tool_schema_pin_callback.clone(),
        };
        let relay_signer = self.node_signer.clone();
        let relay_audit = Arc::clone(&self.audit_sink);
        let relay_scanner = self.response_scanner.clone();
        let response_hooks = ResponseHooks {
            audit_sink: relay_audit,
            scanner: relay_scanner,
            sanitizer: self.metadata_sanitizer.clone(),
            name_guard: self.tool_name_guard.clone(),
            circuit_breaker: Arc::clone(&self.circuit_breaker),
            observer: self.response_observer.clone(),
            mode: if self.policy_evaluator.shadow_mode() {
                EnforcementMode::Shadow
            } else {
                EnforcementMode::Enforce
            },
        };
        let mut relay_task = tokio::spawn(async move {
            relay_child_stdout(
                child_stdout,
                relay_output,
                relay_tokens,
                relay_signer,
                relay_schemas,
                schema_hooks,
                response_hooks,
            )
            .await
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

            let original_params = SensitiveValue(request.params.clone());
            let caller_auth_header = if request.method == "tools/call" {
                let value = request
                    .params
                    .get_mut("_meta")
                    .and_then(Value::as_object_mut)
                    .and_then(|meta| meta.remove("authorization"));
                match value {
                    Some(Value::String(value)) => Some(Zeroizing::new(value)),
                    Some(_) => {
                        self.write_error(
                            &output,
                            response_id(&request),
                            -32602,
                            "tools/call _meta.authorization must be a string",
                            None,
                        )
                        .await?;
                        continue;
                    }
                    None => caller_token
                        .as_ref()
                        .map(|value| Zeroizing::new(value.to_string())),
                }
            } else {
                None
            };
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
                if token.is_some() && !schema_state.lock().await.pending.is_empty() {
                    if let Some(session) = &current_session {
                        self.active_lineage = Some(session.clone());
                        self.audit_sink = Arc::new(SessionAuditSink {
                            signer: signer.clone(),
                            base: base_audit.clone(),
                            session: session.clone(),
                        });
                    }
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
                        "tool_schema_pin",
                        "session handoff is blocked while schema verification is pending"
                            .to_owned(),
                        None,
                        &output,
                    )
                    .await?;
                    continue;
                }
                if let (Some(token), Some(existing)) = (&token, &current_session) {
                    let session = existing.lock().await;
                    let loses_pins = token.session_id == session.session_id
                        && session.pinned_tool_schemas().iter().any(|(name, digest)| {
                            token.pinned_tool_schemas.get(name) != Some(digest)
                        });
                    drop(session);
                    if loses_pins {
                        self.active_lineage = Some(existing.clone());
                        self.audit_sink = Arc::new(SessionAuditSink {
                            signer: signer.clone(),
                            base: base_audit.clone(),
                            session: existing.clone(),
                        });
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
                            "tool_schema_pin",
                            "session token would discard tool schema pins".to_owned(),
                            None,
                            &output,
                        )
                        .await?;
                        continue;
                    }
                }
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
            let verified_risk = match self.verify_risk_signals(&request, &input_line) {
                Ok(verified) => verified,
                Err(_) => {
                    let mut intent = intent_for_request(
                        Uuid::new_v4(),
                        &request.method,
                        &request.method,
                        request.params.clone(),
                        &input_line,
                    );
                    intent.risk_signal_status = Some("rejected".to_owned());
                    self.deny_request(
                        &request,
                        &intent,
                        "risk_signal_verification",
                        "risk-signal verification failed".to_owned(),
                        None,
                        &output,
                    )
                    .await?;
                    continue;
                }
            };

            if request.method == "tools/call" {
                self.request_mutator
                    .sanitize_mcp_call(&mut request.params)
                    .await?;
                if let Ok(McpOperation::ToolCall(params)) = request.operation()
                    && !self
                        .enforce_schema_call(
                            &schema_state,
                            &request,
                            &params,
                            &input_line,
                            &output,
                            false,
                        )
                        .await?
                {
                    continue;
                }
            }
            let request_bytes = input_line.len() as u64;
            let session_id = match &self.active_lineage {
                Some(session) => session.lock().await.session_id.to_string(),
                None => "process-scoped".to_owned(),
            };
            let is_mutation = match request.operation() {
                Ok(McpOperation::ToolCall(params)) => {
                    !self.read_only_tools.contains(&params.name)
                        && !schema_state
                            .lock()
                            .await
                            .read_only_tools
                            .contains(&params.name)
                }
                _ => false,
            };
            let circuit = if request.method == "tools/call" {
                Some(self.circuit_breaker.inspect_request(
                    Some(&session_id),
                    request_bytes,
                    is_mutation,
                ))
            } else {
                None
            };
            let forward = self
                .handle_request(
                    &request,
                    &input_line,
                    &output,
                    &path_guard,
                    verified_risk.as_ref(),
                    RequestContext {
                        session_id: &session_id,
                        is_mutation,
                        circuit: circuit.as_ref(),
                        caller_auth_header: caller_auth_header.as_deref().map(String::as_str),
                    },
                )
                .await?;
            if let Some(meta) = request
                .params
                .get_mut("_meta")
                .and_then(Value::as_object_mut)
            {
                meta.remove("deadbolt_risk_signals");
            }
            if let Some(decision_meta) = forward {
                if let Some(decision_meta) = decision_meta {
                    let original_tool = match request.operation() {
                        Ok(McpOperation::ToolCall(params)) => params,
                        _ => {
                            return Err(DeadboltError::McpProtocol(
                                "authorized tools/call is invalid".to_owned(),
                            ));
                        }
                    };
                    if self.require_pinned_tool_schemas {
                        let Some(mut observation) = self
                            .schema_call_event(&schema_state, &original_tool.name)
                            .await
                        else {
                            return Err(DeadboltError::McpProxy(
                                "required schema verification is unavailable".to_owned(),
                            ));
                        };
                        if observation.outcome != ToolSchemaPinOutcome::Verified {
                            let mut intent = intent_for_request(
                                Uuid::new_v4(),
                                "call",
                                &original_tool.name,
                                original_tool.arguments.clone(),
                                &input_line,
                            );
                            intent.tool_name = Some(original_tool.name.clone());
                            let entry = self.schema_audit(&intent).record(observation).await?;
                            if request.id.is_some() {
                                self.write_error(
                                        &output,
                                        response_id(&request),
                                        -32001,
                                        "tool schema verification failed or is pending",
                                        Some(json!({"rule_id":"tool_schema_pin","request_id":entry.request_id.to_string()})),
                                    )
                                    .await?;
                            }
                            continue;
                        }
                        let probe =
                            probe_tool_schema(&mut child_stdin, &schema_state, &original_tool.name)
                                .await;
                        match probe {
                            Ok(Some(digest))
                                if Some(&digest) == observation.approved_sha256.as_ref() => {}
                            result => {
                                let mut state = schema_state.lock().await;
                                state.blocked.insert(original_tool.name.clone());
                                let message = match result {
                                    Ok(Some(digest)) => {
                                        state
                                            .observed
                                            .insert(original_tool.name.clone(), digest.clone());
                                        observation.observed_sha256 = Some(digest);
                                        observation.outcome =
                                            ToolSchemaPinOutcome::RejectedMismatch;
                                        "live tool schema changed".to_owned()
                                    }
                                    Ok(None) => {
                                        state.observed.remove(&original_tool.name);
                                        observation.observed_sha256 = None;
                                        observation.outcome = ToolSchemaPinOutcome::RejectedRemoved;
                                        "live tool schema was removed".to_owned()
                                    }
                                    Err(error) => {
                                        state.compromised = true;
                                        observation.observed_sha256 = None;
                                        observation.outcome = ToolSchemaPinOutcome::RejectedProbe;
                                        format!("live tool schema probe failed: {error}")
                                    }
                                };
                                drop(state);
                                let mut intent = intent_for_request(
                                    Uuid::new_v4(),
                                    "call",
                                    &original_tool.name,
                                    original_tool.arguments.clone(),
                                    &input_line,
                                );
                                intent.tool_name = Some(original_tool.name.clone());
                                let entry = self.schema_audit(&intent).record(observation).await?;
                                if request.id.is_some() {
                                    self.write_error(
                                            &output,
                                            response_id(&request),
                                            -32001,
                                            message,
                                            Some(json!({"rule_id":"tool_schema_pin","request_id":entry.request_id.to_string()})),
                                        ).await?;
                                }
                                continue;
                            }
                        }
                        if !self
                            .enforce_schema_call(
                                &schema_state,
                                &request,
                                &original_tool,
                                &input_line,
                                &output,
                                false,
                            )
                            .await?
                        {
                            continue;
                        }
                    }
                    self.request_mutator
                        .mutate_mcp_call(&mut request.params, &decision_meta)
                        .await?;
                    if let Some(meta) = request
                        .params
                        .get_mut("_meta")
                        .and_then(Value::as_object_mut)
                    {
                        meta.remove("authorization");
                    }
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
                    let params = match request.operation() {
                        Ok(McpOperation::ToolCall(params)) => params,
                        _ => {
                            return Err(DeadboltError::McpProtocol(
                                "mutated tools/call is invalid".to_owned(),
                            ));
                        }
                    };
                    if !is_mutation && params.name != original_tool.name {
                        return Err(DeadboltError::McpProtocol(
                            "read-only tool name changed during mutation".to_owned(),
                        ));
                    }
                    if self.require_pinned_tool_schemas && params.name != original_tool.name {
                        let mut intent = intent_for_request(
                            Uuid::new_v4(),
                            "call",
                            &params.name,
                            params.arguments.clone(),
                            &input_line,
                        );
                        intent.tool_name = Some(params.name.clone());
                        let entry = self
                            .schema_audit(&intent)
                            .persist(self.audit_entry(
                                &intent,
                                "deny",
                                Some("tool_schema_pin"),
                                None,
                            ))
                            .await?;
                        if request.id.is_some() {
                            self.write_error(
                                &output,
                                response_id(&request),
                                -32001,
                                "tool name cannot change after schema verification",
                                Some(json!({"rule_id":"tool_schema_pin","request_id":entry.request_id.to_string()})),
                            )
                            .await?;
                        }
                        continue;
                    }
                    if !self
                        .enforce_schema_call(
                            &schema_state,
                            &request,
                            &params,
                            &input_line,
                            &output,
                            true,
                        )
                        .await?
                    {
                        continue;
                    }
                }
                if let Some(id) = &request.id {
                    let mut state = schema_state.lock().await;
                    if state.inflight.len() >= 10_000 || !state.inflight.insert(id.to_string()) {
                        return Err(DeadboltError::McpProtocol(
                            "too many pending requests or duplicate request ID".to_owned(),
                        ));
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
                        let mut pending = pending_tokens.lock().await;
                        if pending.len() >= 10_000 || pending.contains_key(&id.to_string()) {
                            return Err(DeadboltError::McpProtocol(
                                "too many pending requests or duplicate request ID".to_owned(),
                            ));
                        }
                        pending.insert(id.to_string(), session.clone());
                    }
                }
                if request.method == "tools/list"
                    && let Some(id) = &request.id
                {
                    let mut state = schema_state.lock().await;
                    let intent = intent_for_passthrough(&request, Uuid::new_v4(), &input_line);
                    state.pending.insert(
                        id.to_string(),
                        PendingSchemaResponse {
                            session: self.active_lineage.clone(),
                            audit: self.audit_sink.clone(),
                            entry: self.audit_entry(&intent, "deny", Some("tool_schema_pin"), None),
                            schema_audit: self.schema_audit(&intent),
                        },
                    );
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
                if request.method == "tools/call" {
                    let explicit_session = match &self.active_lineage {
                        Some(session) => Some(session.lock().await.session_id.to_string()),
                        None => None,
                    };
                    let circuit = circuit.as_ref().ok_or_else(|| {
                        DeadboltError::McpProxy("missing circuit observation".to_owned())
                    })?;
                    if circuit.rule.rule_id().is_some() {
                        let shadow = self.circuit_breaker.shadow_mode();
                        let entry = AuditEntry {
                            timestamp: Utc::now(),
                            request_id: Uuid::new_v4(),
                            actor: "mcp-agent".to_owned(),
                            protocol: "mcp".to_owned(),
                            tool_name: request.operation().ok().and_then(
                                |operation| match operation {
                                    McpOperation::ToolCall(params) => Some(params.name),
                                    _ => None,
                                },
                            ),
                            action: "tools/call.circuit_breaker".to_owned(),
                            resource: "mcp://tools/call".to_owned(),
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
                        self.audit_sink.record(entry).await?;
                        if !shadow {
                            if let Some(id) = &request.id {
                                schema_state.lock().await.inflight.remove(&id.to_string());
                                pending_tokens.lock().await.remove(&id.to_string());
                            }
                            if request.id.is_some() {
                                self.write_error(
                                    &output,
                                    response_id(&request),
                                    -32028,
                                    "circuit breaker tripped",
                                    Some(json!({"rule_id": circuit.rule.rule_id()})),
                                )
                                .await?;
                            }
                            continue;
                        }
                        tracing::warn!("Would Have Blocked MCP tool call circuit breaker");
                    }
                }
                if let Some(id) = &request.id {
                    let intent = intent_for_passthrough(&request, Uuid::new_v4(), &input_line);
                    schema_state.lock().await.accounting.insert(
                        id.to_string(),
                        PendingAccounting {
                            session_id,
                            request_bytes,
                            is_tool_call: request.method == "tools/call",
                            audit: self.audit_sink.clone(),
                            entry: self.audit_entry(
                                &intent,
                                "deny",
                                Some("CIRCUIT_BREAKER_VOLUME"),
                                None,
                            ),
                        },
                    );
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

    async fn schema_call_event(
        &self,
        schema_state: &Mutex<SchemaState>,
        tool: &str,
    ) -> Option<SchemaObservation> {
        let state = schema_state.lock().await;
        let observed = state.observed.get(tool).cloned();
        let connection_pin = state.pins.get(tool);
        let (session_id, approved) = if let Some(session) = &self.active_lineage {
            let session = session.lock().await;
            (
                Some(session.session_id),
                session.pinned_schema_hash(tool).map(str::to_owned),
            )
        } else {
            (None, connection_pin.cloned())
        };
        let outcome = if state.compromised || state.blocked.contains(tool) {
            ToolSchemaPinOutcome::RejectedQuarantined
        } else if !state.pending.is_empty() {
            ToolSchemaPinOutcome::RejectedPending
        } else if !self.require_pinned_tool_schemas {
            return None;
        } else if approved.is_none() {
            ToolSchemaPinOutcome::RejectedUnpinned
        } else if observed.is_none() || connection_pin.is_none() {
            ToolSchemaPinOutcome::RejectedUnobserved
        } else if approved != observed || connection_pin != observed.as_ref() {
            ToolSchemaPinOutcome::RejectedMismatch
        } else {
            ToolSchemaPinOutcome::Verified
        };
        Some(SchemaObservation {
            session_id,
            tool_name: tool.to_owned(),
            approved_sha256: approved,
            observed_sha256: observed,
            outcome,
        })
    }

    async fn enforce_schema_call<W>(
        &self,
        schema_state: &Mutex<SchemaState>,
        request: &JsonRpcRequest,
        params: &ToolsCallParams,
        raw_request: &[u8],
        output: &Arc<Mutex<W>>,
        report_verified: bool,
    ) -> Result<bool, DeadboltError>
    where
        W: AsyncWrite + Unpin + Send,
    {
        let Some(event) = self.schema_call_event(schema_state, &params.name).await else {
            return Ok(true);
        };
        let rejected = event.outcome != ToolSchemaPinOutcome::Verified;
        if !rejected && !report_verified {
            return Ok(true);
        }
        let mut intent = intent_for_request(
            Uuid::new_v4(),
            "call",
            &params.name,
            params.arguments.clone(),
            raw_request,
        );
        intent.tool_name = Some(params.name.clone());
        let entry = self.schema_audit(&intent).record(event).await?;
        if rejected {
            if request.id.is_some() {
                self.write_error(
                    output,
                    response_id(request),
                    -32001,
                    "tool schema verification failed or is pending",
                    Some(json!({"rule_id": "tool_schema_pin", "request_id": entry.request_id.to_string()})),
                ).await?;
            }
            return Ok(false);
        }
        Ok(true)
    }

    fn schema_audit(&self, intent: &CanonicalIntent) -> SchemaAudit {
        SchemaAudit {
            signer: self.node_signer.clone(),
            session: self.active_lineage.clone(),
            sink: self.base_audit_sink.clone(),
            hook: self.tool_schema_audit_hook.clone(),
            template: self.audit_entry(intent, "deny", Some("tool_schema_pin"), None),
        }
    }

    async fn handle_request<W>(
        &self,
        request: &JsonRpcRequest,
        raw_request: &[u8],
        output: &Arc<Mutex<W>>,
        path_guard: &FilePathGuard,
        risk_signals: Option<&VerifiedRiskSignals>,
        context: RequestContext<'_>,
    ) -> Result<Option<Option<Value>>, DeadboltError>
    where
        W: AsyncWrite + Unpin + Send,
    {
        let request_id = Uuid::new_v4();
        match request.operation() {
            Ok(McpOperation::PassThrough) => {
                let mut intent = intent_for_passthrough(request, request_id, raw_request);
                attach_risk_signals(&mut intent, risk_signals);
                self.audit_sink
                    .record(self.audit_entry(&intent, "passthrough", None, None))
                    .await?;
                Ok(Some(None))
            }

            Ok(McpOperation::ToolCall(params)) => {
                let quota_result = if let Some(quota) = &self.quota {
                    let observed_node_id = if let Some(lineage) = &self.active_lineage {
                        Some(lineage.lock().await.source_node_id().to_owned())
                    } else {
                        None
                    };
                    let local_node_id = self
                        .node_signer
                        .as_ref()
                        .map_or("local", |signer| signer.node_id());
                    quota
                        .record_tool_call_for(local_node_id, observed_node_id.as_deref())
                        .err()
                } else {
                    None
                };
                if let Some(error) = quota_result {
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
                    attach_risk_signals(&mut intent, risk_signals);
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
                    attach_risk_signals(&mut intent, risk_signals);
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
                        attach_risk_signals(&mut intent, risk_signals);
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
                attach_risk_signals(&mut intent, risk_signals);
                intent.tool_name = Some(params.name);
                intent.caller_auth_header = context.caller_auth_header.map(str::to_owned);
                intent.verified_session_id = Some(context.session_id.to_owned());
                intent.is_mutation = Some(context.is_mutation);
                intent.circuit_observation = context.circuit.cloned();
                Ok(self
                    .authorize_request(request, intent, output)
                    .await?
                    .map(Some))
            }
            Ok(McpOperation::ResourceRead(params)) => {
                let mut intent = intent_for_request(
                    request_id,
                    "read",
                    &params.uri,
                    json!({ "uri": params.uri }),
                    raw_request,
                );
                attach_risk_signals(&mut intent, risk_signals);
                intent.verified_session_id = Some(context.session_id.to_owned());
                intent.is_mutation = Some(false);
                Ok(self
                    .authorize_request(request, intent, output)
                    .await?
                    .map(|_| None))
            }
            Ok(McpOperation::Unsupported) => {
                let mut intent = intent_for_request(
                    request_id,
                    &request.method,
                    &request.method,
                    request.params.clone(),
                    raw_request,
                );
                attach_risk_signals(&mut intent, risk_signals);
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
                let mut intent = intent_for_request(
                    request_id,
                    &request.method,
                    &request.method,
                    request.params.clone(),
                    raw_request,
                );
                attach_risk_signals(&mut intent, risk_signals);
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
        mut intent: CanonicalIntent,
        output: &Arc<Mutex<W>>,
    ) -> Result<Option<Value>, DeadboltError>
    where
        W: AsyncWrite + Unpin + Send,
    {
        self.attach_launch_resolution(&mut intent);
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
        let launch = self.launch_resolution.as_ref();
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
            reason: reason.map(sanitize_policy_reason),
            raw_context_hash: Some(intent.raw_context_hash.clone()),
            risk_signal_status: intent.risk_signal_status.clone(),
            risk_signal_key_id: intent.risk_signal_key_id.clone(),
            risk_signal_digest: intent.risk_signal_digest.clone(),
            child_target_path: launch.and_then(|value| value.target_path.clone()),
            child_target_sha256: launch.and_then(|value| value.target_sha256.clone()),
            child_lockfile_path: launch.and_then(|value| value.lockfile_path.clone()),
            child_lockfile_sha256: launch.and_then(|value| value.lockfile_sha256.clone()),
            child_resolution_status: launch.map(|value| value.status.to_owned()),
            child_executable: launch.map(|value| value.executable.clone()),
            child_arg_count: launch.map(|value| value.arg_count),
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
        entry
    }

    fn attach_launch_resolution(&self, intent: &mut CanonicalIntent) {
        if let Some(launch) = &self.launch_resolution {
            intent.child_target_path = launch.target_path.clone();
            intent.child_target_sha256 = launch.target_sha256.clone();
            intent.child_lockfile_path = launch.lockfile_path.clone();
            intent.child_lockfile_sha256 = launch.lockfile_sha256.clone();
            intent.child_resolution_status = Some(launch.status.to_owned());
            intent.child_executable = Some(launch.executable.clone());
            intent.child_arg_count = Some(launch.arg_count);
        }
    }
}

async fn probe_tool_schema(
    child_stdin: &mut tokio::process::ChildStdin,
    schema_state: &Mutex<SchemaState>,
    target: &str,
) -> Result<Option<String>, DeadboltError> {
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
    let mut cursor: Option<String> = None;
    let mut cursors = HashSet::new();
    let mut found = None;
    for _ in 0..100 {
        let (sender, receiver) = oneshot::channel();
        let id = loop {
            let id = Value::String(format!("deadbolt-schema-probe-{}", Uuid::new_v4()));
            let key = id.to_string();
            let mut state = schema_state.lock().await;
            if !state.inflight.contains(&key) {
                state.inflight.insert(key.clone());
                state.probes.insert(key, sender);
                break id;
            }
        };
        let params = match &cursor {
            Some(cursor) => json!({"cursor": cursor}),
            None => json!({}),
        };
        let mut frame = serde_json::to_vec(&json!({
            "jsonrpc": "2.0", "id": id, "method": "tools/list", "params": params
        }))
        .map_err(|error| DeadboltError::McpProtocol(error.to_string()))?;
        frame.push(b'\n');
        let write_result = tokio::time::timeout_at(deadline, async {
            child_stdin.write_all(&frame).await?;
            child_stdin.flush().await
        })
        .await;
        if !matches!(write_result, Ok(Ok(()))) {
            return Err(DeadboltError::McpProxy(format!(
                "could not send schema probe: {write_result:?}"
            )));
        }
        let response = match tokio::time::timeout_at(deadline, receiver).await {
            Ok(Ok(response)) => response,
            other => {
                return Err(DeadboltError::McpProxy(format!(
                    "schema probe did not receive a response: {other:?}"
                )));
            }
        };
        if response.get("jsonrpc") != Some(&json!("2.0"))
            || response.get("error").is_some()
            || response.get("result").is_none()
        {
            return Err(DeadboltError::McpProtocol(
                "invalid schema probe response".to_owned(),
            ));
        }
        let tools = response
            .pointer("/result/tools")
            .and_then(Value::as_array)
            .ok_or_else(|| DeadboltError::McpProtocol("invalid schema probe tools".to_owned()))?;
        for tool in tools {
            let name = tool
                .get("name")
                .and_then(Value::as_str)
                .filter(|name| !name.trim().is_empty())
                .ok_or_else(|| {
                    DeadboltError::McpProtocol("invalid schema probe tool name".to_owned())
                })?;
            let schema = tool
                .get("inputSchema")
                .filter(|schema| schema.is_object())
                .ok_or_else(|| {
                    DeadboltError::McpProtocol("invalid schema probe tool schema".to_owned())
                })?;
            if name == target {
                if found.is_some() {
                    return Err(DeadboltError::McpProtocol(
                        "duplicate schema probe tool".to_owned(),
                    ));
                }
                let bytes = serde_json::to_vec(&canonical_schema(schema))
                    .map_err(|error| DeadboltError::McpProtocol(error.to_string()))?;
                found = Some(hex::encode(Sha256::digest(bytes)));
            }
        }
        cursor = match response.pointer("/result/nextCursor") {
            None => return Ok(found),
            Some(Value::String(cursor)) if !cursor.is_empty() && cursors.insert(cursor.clone()) => {
                Some(cursor.clone())
            }
            _ => {
                return Err(DeadboltError::McpProtocol(
                    "invalid schema probe cursor".to_owned(),
                ));
            }
        };
    }
    Err(DeadboltError::McpProtocol(
        "schema probe page limit exceeded".to_owned(),
    ))
}

fn consume_probe_response(state: &mut SchemaState, id: &Value, frame: &Value) -> bool {
    let key = id.to_string();
    if let Some(sender) = state.probes.remove(&key) {
        state.inflight.remove(&key);
        // A timed-out probe keeps its sender so a late response is never relayed.
        let _ = sender.send(frame.clone());
        true
    } else {
        false
    }
}

async fn relay_child_stdout<W>(
    child_stdout: tokio::process::ChildStdout,
    parent_output: Arc<Mutex<W>>,
    pending_tokens: Arc<Mutex<HashMap<String, Arc<Mutex<LineageSession>>>>>,
    signer: Option<Arc<NodeSigner>>,
    schema_state: Arc<Mutex<SchemaState>>,
    schema_hooks: SchemaHooks,
    response_hooks: ResponseHooks,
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
        let response_bytes = line
            .strip_suffix(b"\n")
            .unwrap_or(&line)
            .strip_suffix(b"\r")
            .unwrap_or_else(|| line.strip_suffix(b"\n").unwrap_or(&line))
            .len() as u64;
        let parsed = serde_json::from_slice::<Value>(&line);
        if signer.is_some() || !schema_state.lock().await.pending.is_empty() || parsed.is_ok() {
            let mut frame: Value = parsed.map_err(|error| {
                DeadboltError::McpProtocol(format!("invalid child response: {error}"))
            })?;
            if frame.get("result").is_some() || frame.get("error").is_some() {
                let id = frame
                    .get("id")
                    .ok_or_else(|| {
                        DeadboltError::McpProtocol("child response has no ID".to_owned())
                    })?
                    .clone();
                let mut state = schema_state.lock().await;
                if consume_probe_response(&mut state, &id, &frame) {
                    continue;
                }
                state.inflight.remove(&id.to_string());
                if frame.pointer("/result/tools").is_some()
                    && let Some(tools) = frame
                        .pointer("/result/tools")
                        .and_then(Value::as_array)
                        .cloned()
                {
                    let metadata = response_hooks.sanitizer.sanitize_tools_list(&tools);
                    let (tools, mut quarantined) =
                        response_hooks.name_guard.quarantine(&metadata.tools);
                    quarantined.extend(metadata.quarantined_tools);

                    if metadata.strict_rejected
                        && response_hooks.sanitizer.strict_metadata_hygiene()
                    {
                        frame = serde_json::to_value(JsonRpcResponse::error(
                            id.clone(),
                            -32003,
                            "tool catalog rejected by strict metadata hygiene",
                            Some(json!({"rule_id":"tool_metadata_hygiene"})),
                        ))
                        .map_err(|error| DeadboltError::McpProtocol(error.to_string()))?;
                    } else {
                        frame["result"]["tools"] = Value::Array(tools);
                    }

                    if metadata.sanitized_tools_count > 0 || !quarantined.is_empty() {
                        let quarantined_values = quarantined
                            .iter()
                            .filter_map(|item| serde_json::to_value(item).ok())
                            .collect::<Vec<_>>();
                        let entry = AuditEntry {
                            timestamp: Utc::now(),
                            request_id: Uuid::new_v4(),
                            actor: "mcp-agent".to_owned(),
                            protocol: "mcp".to_owned(),
                            tool_name: None,
                            action: "tools/list.metadata_hygiene".to_owned(),
                            resource: "mcp://tools/list".to_owned(),
                            decision: if metadata.strict_rejected {
                                "deny"
                            } else {
                                "allow"
                            }
                            .to_owned(),
                            rule_id: Some("tool_metadata_hygiene".to_owned()),
                            schema_version: Some("0.1.0".to_owned()),
                            reason: Some(
                                if metadata.strict_rejected {
                                    "strict_metadata_hygiene_rejected"
                                } else {
                                    "metadata_sanitized_or_quarantined"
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
                            session_id: None,
                            session_seq: None,
                            prev_session_hash: None,
                            pid: None,
                            response_redactions_count: None,
                            redacted_categories: None,
                            injection_markers_stripped: None,
                            sanitized_tools_count: Some(metadata.sanitized_tools_count),
                            quarantined_tools: Some(quarantined_values),
                            window_call_count: None,
                            window_mutation_count: None,
                            cumulative_session_bytes: None,
                            cooldown_active: None,
                        };
                        response_hooks.audit_sink.record(entry).await?;
                    }
                }
                let catalog_response = state.pending.contains_key(&id.to_string());
                if let Some(pending) = state.pending.remove(&id.to_string())
                    && frame.get("result").is_some()
                    && let Err(failure) = inspect_tool_schemas(
                        &frame,
                        &mut state,
                        pending.session.as_ref(),
                        schema_hooks.verifier.as_ref(),
                        schema_hooks.callback.as_ref(),
                        Some(&pending.schema_audit),
                    )
                    .await
                {
                    match failure {
                        SchemaInspectionFailure::Rejected(_error, recorded) => {
                            if !recorded {
                                pending.audit.record(pending.entry).await?;
                            }
                            frame = serde_json::to_value(JsonRpcResponse::error(
                                id.clone(),
                                -32001,
                                "tool schema verification failed",
                                Some(json!({"rule_id": "tool_schema_pin"})),
                            ))
                            .map_err(|error| DeadboltError::McpProtocol(error.to_string()))?;
                        }
                        SchemaInspectionFailure::AuditHook(error) => {
                            pending.audit.record(pending.entry).await?;
                            return Err(error);
                        }
                    }
                }
                if catalog_response
                    && let Some(tools) = frame.pointer("/result/tools").and_then(Value::as_array)
                {
                    for tool in tools {
                        if let Some(name) = tool.get("name").and_then(Value::as_str) {
                            if tool.pointer("/annotations/readOnlyHint") == Some(&Value::Bool(true))
                            {
                                state.read_only_tools.insert(name.to_owned());
                            } else {
                                state.read_only_tools.remove(name);
                            }
                        }
                    }
                }
                let accounting = state.accounting.remove(&id.to_string());
                drop(state);
                let scan_payload = serde_json::to_vec(&frame)
                    .map_err(|error| DeadboltError::McpProtocol(error.to_string()))?;
                if accounting
                    .as_ref()
                    .is_some_and(|pending| pending.is_tool_call)
                {
                    let explicit_session =
                        pending_tokens.lock().await.get(&id.to_string()).cloned();
                    let session_id = if let Some(session) = explicit_session {
                        Some(session.lock().await.session_id.to_string())
                    } else {
                        None
                    };
                    let circuit = response_hooks
                        .circuit_breaker
                        .inspect_response(session_id.as_deref(), scan_payload.len() as u64);
                    if circuit.rule.rule_id().is_some() {
                        let shadow = response_hooks.circuit_breaker.shadow_mode();
                        let entry = AuditEntry {
                            timestamp: Utc::now(),
                            request_id: Uuid::new_v4(),
                            actor: "mcp-agent".to_owned(),
                            protocol: "mcp".to_owned(),
                            tool_name: None,
                            action: "tools/call.response.circuit_breaker".to_owned(),
                            resource: "mcp://tools/call".to_owned(),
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
                            session_id: session_id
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
                        response_hooks.audit_sink.record(entry).await?;
                        if !shadow {
                            frame = serde_json::to_value(JsonRpcResponse::error(
                                id.clone(),
                                -32028,
                                "circuit breaker tripped",
                                Some(json!({"rule_id": circuit.rule.rule_id()})),
                            ))
                            .map_err(|error| DeadboltError::McpProtocol(error.to_string()))?;
                        } else {
                            tracing::warn!("Would Have Blocked MCP tool response circuit breaker");
                        }
                    }
                }
                let scan = response_hooks.scanner.inspect(&scan_payload);
                if scan.response_redactions_count > 0 || scan.injection_markers_stripped > 0 {
                    if response_hooks.scanner.action()
                        == deadbolt_core::ResponsePolicyAction::Shadow
                    {
                        tracing::warn!("Would Have Redacted/Blocked inbound MCP tool response");
                    }
                    let (decision, reason) = if scan.blocked {
                        ("deny", "inbound response scanner fail-closed block")
                    } else if response_hooks.scanner.action()
                        == deadbolt_core::ResponsePolicyAction::Shadow
                    {
                        ("allow", "inbound response scanner shadow mode")
                    } else {
                        ("allow", "inbound response scanner redacted and forwarded")
                    };
                    let entry = AuditEntry {
                        timestamp: Utc::now(),
                        request_id: Uuid::new_v4(),
                        actor: "mcp-agent".to_owned(),
                        protocol: "mcp".to_owned(),
                        tool_name: None,
                        action: "tools/call.response_scan".to_owned(),
                        resource: "mcp://tools/call".to_owned(),
                        decision: decision.to_owned(),
                        rule_id: Some("inbound_response_scanner".to_owned()),
                        schema_version: Some("0.1.0".to_owned()),
                        reason: Some(reason.to_owned()),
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
                    response_hooks.audit_sink.record(entry).await?;
                    if scan.blocked {
                        frame = serde_json::to_value(JsonRpcResponse::error(
                            id.clone(),
                            -32002,
                            "inbound response blocked by policy",
                            Some(json!({"rule_id": "inbound_response_scanner"})),
                        ))
                        .map_err(|error| DeadboltError::McpProtocol(error.to_string()))?;
                    } else if frame.get("result").is_some()
                        && response_hooks.scanner.action()
                            != deadbolt_core::ResponsePolicyAction::Shadow
                    {
                        frame = serde_json::from_slice::<Value>(&scan.payload)
                            .map_err(|error| DeadboltError::McpProtocol(error.to_string()))?;
                    }
                }
                if let (Some(observer), Some(accounting)) = (&response_hooks.observer, accounting) {
                    let context = ResponseContext {
                        verified_session_id: &accounting.session_id,
                        request_bytes: accounting.request_bytes,
                        response_bytes,
                        enforcement_mode: response_hooks.mode,
                    };
                    if observer.on_response(&context).await? {
                        let shadow = response_hooks.mode == EnforcementMode::Shadow;
                        let mut entry = accounting.entry;
                        entry.action = "mcp_response.circuit_breaker".to_owned();
                        entry.decision = if shadow { "shadow_deny" } else { "deny" }.to_owned();
                        entry.reason = Some(
                            if shadow {
                                "would_block"
                            } else {
                                "response volume exceeded"
                            }
                            .to_owned(),
                        );
                        accounting.audit.record(entry).await?;
                        if !shadow {
                            frame = serde_json::to_value(JsonRpcResponse::error(
                                id.clone(),
                                -32028,
                                "circuit breaker tripped",
                                Some(json!({"rule_id": "CIRCUIT_BREAKER_VOLUME"})),
                            ))
                            .map_err(|error| DeadboltError::McpProtocol(error.to_string()))?;
                        }
                    }
                }
                if let Some(signer) = &signer {
                    let session = pending_tokens
                        .lock()
                        .await
                        .remove(&id.to_string())
                        .ok_or_else(|| {
                            DeadboltError::McpProtocol(
                                "child response has no matching session".to_owned(),
                            )
                        })?;
                    let token = serde_json::to_value(signer.issue(&*session.lock().await)?)
                        .map_err(|error| DeadboltError::McpProtocol(error.to_string()))?;
                    attach_response_token(&mut frame, token)?;
                }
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

async fn inspect_tool_schemas(
    frame: &Value,
    state: &mut SchemaState,
    session: Option<&Arc<Mutex<LineageSession>>>,
    verifier: Option<&ToolSchemaVerifier>,
    callback: Option<&ToolSchemaPinCallback>,
    schema_audit: Option<&SchemaAudit>,
) -> Result<(), SchemaInspectionFailure> {
    let tools = frame.pointer("/result/tools").and_then(Value::as_array);
    let Some(tools) = tools else {
        state.compromised = true;
        return Err(DeadboltError::McpProtocol("invalid tools/list result".to_owned()).into());
    };
    let mut schemas = BTreeMap::new();
    for tool in tools {
        let Some(name) = tool
            .get("name")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
        else {
            state.compromised = true;
            return Err(DeadboltError::McpProtocol("invalid tool name".to_owned()).into());
        };
        let Some(schema) = tool.get("inputSchema").filter(|schema| schema.is_object()) else {
            state.compromised = true;
            return Err(DeadboltError::McpProtocol("invalid tool input schema".to_owned()).into());
        };
        let canonical = serde_json::to_vec(&canonical_schema(schema)).map_err(|error| {
            DeadboltError::McpProtocol(format!("could not serialize tool schema: {error}"))
        })?;
        if schemas
            .insert(name.to_owned(), hex::encode(Sha256::digest(canonical)))
            .is_some()
        {
            state.compromised = true;
            return Err(DeadboltError::McpProtocol("duplicate tool name".to_owned()).into());
        }
    }
    let mut rejected = false;
    state.observed.extend(schemas.clone());
    let mut accepted_events = Vec::new();
    let mut rejected_events = Vec::new();
    let mut lineage = if let Some(session) = session {
        Some(session.lock().await)
    } else {
        None
    };
    for (name, digest) in &schemas {
        let lineage_pin = lineage
            .as_ref()
            .and_then(|session| session.pinned_schema_hash(name));
        let connection_pin = state.pins.get(name).map(String::as_str);
        let session_pin = if lineage.is_some() {
            lineage_pin
        } else {
            connection_pin
        };
        let approved = session_pin.or_else(|| connection_pin.filter(|pin| *pin != digest.as_str()));
        let changed = [lineage_pin, connection_pin]
            .into_iter()
            .flatten()
            .any(|pin| pin != digest);
        let status = if state.blocked.contains(name) {
            ToolSchemaPinStatus::Quarantined
        } else if changed {
            ToolSchemaPinStatus::Mismatch
        } else if session_pin.is_some() {
            ToolSchemaPinStatus::Matched
        } else {
            ToolSchemaPinStatus::New
        };
        let context = ToolSchemaPinContext {
            session_id: lineage.as_ref().map(|session| session.session_id),
            tool_name: name.clone(),
            approved_sha256: approved.map(str::to_owned),
            observed_sha256: digest.clone(),
            status,
        };
        let verifier_rejected = verifier.is_some_and(|verifier| verifier(name, digest).is_err());
        let callback_rejected = callback.is_some_and(|callback| callback(&context).is_err());
        if changed || verifier_rejected || callback_rejected || state.blocked.contains(name) {
            let outcome = if status == ToolSchemaPinStatus::Quarantined {
                ToolSchemaPinOutcome::RejectedQuarantined
            } else if changed {
                ToolSchemaPinOutcome::RejectedMismatch
            } else {
                ToolSchemaPinOutcome::RejectedVerifier
            };
            rejected_events.push(SchemaObservation {
                session_id: context.session_id,
                tool_name: name.clone(),
                approved_sha256: context.approved_sha256,
                observed_sha256: Some(digest.clone()),
                outcome,
            });
            state.blocked.insert(name.clone());
            rejected = true;
        } else {
            accepted_events.push(SchemaObservation {
                session_id: context.session_id,
                tool_name: name.clone(),
                approved_sha256: Some(digest.clone()),
                observed_sha256: Some(digest.clone()),
                outcome: if status == ToolSchemaPinStatus::New {
                    ToolSchemaPinOutcome::Pinned
                } else {
                    ToolSchemaPinOutcome::Verified
                },
            });
        }
    }
    if !rejected {
        for (name, digest) in schemas {
            if let Some(session) = lineage.as_mut() {
                session.pin_tool_schema(&name, &digest)?;
            }
            state.pins.entry(name).or_insert(digest);
        }
    }
    drop(lineage);
    if let Some(audit) = schema_audit {
        for event in if rejected {
            rejected_events
        } else {
            accepted_events
        } {
            if let Err(error) = audit.record(event).await {
                state.compromised = true;
                return Err(SchemaInspectionFailure::AuditHook(error));
            }
        }
    }
    if rejected {
        Err(SchemaInspectionFailure::Rejected(
            DeadboltError::McpProtocol("tool schema verification failed".to_owned()),
            schema_audit.is_some(),
        ))
    } else {
        Ok(())
    }
}

fn canonical_schema(value: &Value) -> Value {
    match value {
        Value::Object(map) => {
            let sorted: BTreeMap<_, _> = map
                .iter()
                .map(|(key, value)| (key.clone(), canonical_schema(value)))
                .collect();
            Value::Object(sorted.into_iter().collect())
        }
        Value::Array(values) => Value::Array(values.iter().map(canonical_schema).collect()),
        _ => value.clone(),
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
        raw_context_hash: mcp_raw_context_hash(raw_request),
        caller_auth_header: None,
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
        verified_session_id: None,
        is_mutation: None,
        circuit_observation: None,
    }
}

fn mcp_raw_context_hash(raw_request: &[u8]) -> String {
    let Ok(mut frame) = serde_json::from_slice::<Value>(raw_request) else {
        return hex::encode(Sha256::digest(raw_request));
    };
    let Some(envelope) = frame
        .pointer_mut("/params/_meta/deadbolt_risk_signals")
        .and_then(Value::as_object_mut)
    else {
        return hex::encode(Sha256::digest(raw_request));
    };
    envelope.remove("signature");
    envelope.remove("request_digest");
    match serde_json::to_vec(&frame) {
        Ok(canonical) => hex::encode(Sha256::digest(canonical)),
        Err(_) => hex::encode(Sha256::digest(raw_request)),
    }
}

fn attach_risk_signals(intent: &mut CanonicalIntent, verified: Option<&VerifiedRiskSignals>) {
    if let Some(verified) = verified {
        intent.risk_signals = Some(verified.signals.clone());
        intent.risk_signal_status = Some("verified".to_owned());
        intent.risk_signal_key_id = Some(verified.key_id.clone());
        intent.risk_signal_digest = Some(verified.digest.clone());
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

fn resolve_child_command(command: &Command, child_dir: &Path) -> Option<ChildResolution> {
    let standard = command.as_std();
    let executable = Path::new(standard.get_program())
        .file_name()
        .unwrap_or(standard.get_program())
        .to_string_lossy()
        .to_ascii_lowercase();
    let executable = executable
        .strip_suffix(".exe")
        .or_else(|| executable.strip_suffix(".cmd"))
        .unwrap_or(&executable)
        .to_owned();
    if !matches!(
        executable.as_str(),
        "npx" | "uvx" | "node" | "python" | "python3"
    ) {
        return None;
    }

    let args: Vec<String> = standard
        .get_args()
        .map(|argument| argument.to_string_lossy().into_owned())
        .collect();
    let unresolved = || ChildResolution {
        executable: executable.clone(),
        arg_count: args.len() as u64,
        status: "unresolved",
        target_path: None,
        target_sha256: None,
        lockfile_path: None,
        lockfile_sha256: None,
    };
    let resolved = match executable.as_str() {
        "node" | "python" | "python3" => resolve_script(&executable, &args, child_dir),
        "npx" => resolve_npm_package(&args, child_dir),
        "uvx" => resolve_uv_package(&args, child_dir),
        _ => None,
    };
    Some(match resolved {
        Some((target_path, target_sha256, lockfile_path, lockfile_sha256)) => ChildResolution {
            executable,
            arg_count: args.len() as u64,
            status: "resolved",
            target_path: Some(target_path),
            target_sha256: Some(target_sha256),
            lockfile_path: Some(lockfile_path),
            lockfile_sha256: Some(lockfile_sha256),
        },
        None => unresolved(),
    })
}

fn resolve_script(
    executable: &str,
    args: &[String],
    child_dir: &Path,
) -> Option<(String, String, String, String)> {
    let mut script = None;
    let mut parse_flags = true;
    for argument in args {
        if parse_flags && argument == "--" {
            parse_flags = false;
            continue;
        }
        if parse_flags && argument.starts_with('-') {
            return None;
        }
        script = Some(argument);
        break;
    }
    let script_path = child_dir.join(script?);
    let script_path = script_path.canonicalize().ok()?;
    if !script_path.is_file() {
        return None;
    }
    let lock_names: &[&str] = if executable == "node" {
        &[
            "package-lock.json",
            "npm-shrinkwrap.json",
            "pnpm-lock.yaml",
            "yarn.lock",
        ]
    } else {
        &[
            "uv.lock",
            "poetry.lock",
            "Pipfile.lock",
            "requirements.lock",
        ]
    };
    let lockfile = find_lockfile(script_path.parent()?, lock_names)?;
    Some((
        script_path.to_string_lossy().into_owned(),
        hash_file(&script_path)?,
        lockfile.to_string_lossy().into_owned(),
        hash_file(&lockfile)?,
    ))
}

fn resolve_npm_package(
    args: &[String],
    child_dir: &Path,
) -> Option<(String, String, String, String)> {
    let mut packages = Vec::new();
    let mut index = 0;
    while index < args.len() {
        let argument = args.get(index)?;
        if matches!(argument.as_str(), "-y" | "--yes" | "--no") {
            index += 1;
            continue;
        }
        if argument == "-p" || argument == "--package" {
            index += 1;
            packages.push(args.get(index)?.as_str());
            index += 1;
            continue;
        }
        if let Some(package) = argument.strip_prefix("--package=") {
            packages.push(package);
            index += 1;
            continue;
        }
        if argument.starts_with('-') {
            return None;
        }
        packages.push(argument);
        break;
    }
    if packages.len() != 1 {
        return None;
    }
    let (name, version) = pinned_npm_package(packages[0])?;
    let package_dir = child_dir
        .join("node_modules")
        .join(&name)
        .canonicalize()
        .ok()?;
    if !package_dir.is_dir() {
        return None;
    }
    let lockfile = find_lockfile(child_dir, &["package-lock.json", "npm-shrinkwrap.json"])?;
    let package_json = fs::read(package_dir.join("package.json")).ok()?;
    let metadata: serde_json::Value = serde_json::from_slice(&package_json).ok()?;
    if metadata.get("version")?.as_str()? != version {
        return None;
    }
    let lock_text = fs::read_to_string(&lockfile).ok()?;
    let lock: serde_json::Value = serde_json::from_str(&lock_text).ok()?;
    let lock_package = lock.get("packages")?.get(format!("node_modules/{name}"))?;
    if lock_package.get("version")?.as_str()? != version {
        return None;
    }
    let target = npm_binary_path(&package_dir, &metadata)?;
    let target = target.canonicalize().ok()?;
    if !target.starts_with(&package_dir) || !target.is_file() {
        return None;
    }
    Some((
        target.to_string_lossy().into_owned(),
        hash_directory(&package_dir)?,
        lockfile.to_string_lossy().into_owned(),
        hash_file(&lockfile)?,
    ))
}

fn pinned_npm_package(specifier: &str) -> Option<(String, &str)> {
    let separator = specifier.rfind('@')?;
    if separator == 0 || separator + 1 == specifier.len() {
        return None;
    }
    let name = &specifier[..separator];
    let version = &specifier[separator + 1..];
    let segments: Vec<&str> = name.split('/').collect();
    let valid_name = if name.starts_with('@') {
        segments.len() == 2
            && segments[0].len() > 1
            && segments[1] != "."
            && segments[1] != ".."
            && segments.iter().all(|segment| {
                segment
                    .trim_start_matches('@')
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"-_.".contains(&byte))
            })
    } else {
        segments.len() == 1
            && name != "."
            && name != ".."
            && name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"-_.".contains(&byte))
    };
    if !valid_name || !is_pinned_semver(version) {
        return None;
    }
    Some((name.to_owned(), version))
}

fn is_pinned_semver(version: &str) -> bool {
    let components: Vec<&str> = version.split('.').collect();
    components.len() == 3
        && components.iter().all(|component| {
            !component.is_empty() && component.bytes().all(|byte| byte.is_ascii_digit())
        })
}

fn npm_binary_path(package_dir: &Path, metadata: &serde_json::Value) -> Option<PathBuf> {
    let binary = metadata.get("bin")?;
    let selected = match binary {
        serde_json::Value::String(path) => path.as_str(),
        serde_json::Value::Object(paths) => {
            let package_name = metadata.get("name")?.as_str()?.rsplit('/').next()?;
            paths
                .get(package_name)
                .or_else(|| paths.values().next())?
                .as_str()?
        }
        _ => return None,
    };
    Some(package_dir.join(selected))
}

fn resolve_uv_package(
    args: &[String],
    child_dir: &Path,
) -> Option<(String, String, String, String)> {
    let mut package_spec = None;
    let mut index = 0;
    while index < args.len() {
        let argument = args.get(index)?;
        if argument == "--from" {
            index += 1;
            package_spec = Some(args.get(index)?.as_str());
            index += 1;
            continue;
        }
        if argument.starts_with('-') {
            return None;
        }
        if package_spec.is_some() {
            break;
        }
        package_spec = Some(argument);
        break;
    }
    let specifier = package_spec?;
    let package_dir = child_dir.join(specifier).canonicalize().ok()?;
    let cache_dir = child_dir.join(".uv-cache").canonicalize().ok()?;
    if !package_dir.starts_with(&cache_dir) || !package_dir.is_dir() {
        return None;
    }
    let pyproject: toml::Value =
        toml::from_str(&fs::read_to_string(package_dir.join("pyproject.toml")).ok()?).ok()?;
    let name = pyproject.get("project")?.get("name")?.as_str()?;
    let version = pyproject.get("project")?.get("version")?.as_str()?;
    if !is_pinned_semver(version) {
        return None;
    }
    let lockfile = find_lockfile(child_dir, &["uv.lock"])?;
    let lock_text = fs::read_to_string(&lockfile).ok()?;
    let lock: UvLock = toml::from_str(&lock_text).ok()?;
    if !lock
        .package
        .iter()
        .any(|package| package.name == name && package.version == version)
    {
        return None;
    }
    Some((
        package_dir.to_string_lossy().into_owned(),
        hash_directory(&package_dir)?,
        lockfile.to_string_lossy().into_owned(),
        hash_file(&lockfile)?,
    ))
}

#[derive(serde::Deserialize)]
struct UvLock {
    package: Vec<UvLockPackage>,
}

#[derive(serde::Deserialize)]
struct UvLockPackage {
    name: String,
    version: String,
}

fn find_lockfile(start: &Path, candidates: &[&str]) -> Option<PathBuf> {
    let mut directory = Some(start);
    while let Some(current) = directory {
        for candidate in candidates {
            let path = current.join(candidate);
            if path.is_file() {
                return path.canonicalize().ok();
            }
        }
        directory = current.parent();
    }
    None
}

fn hash_file(path: &Path) -> Option<String> {
    Some(hex::encode(Sha256::digest(fs::read(path).ok()?)))
}

fn hash_directory(path: &Path) -> Option<String> {
    let mut files = Vec::new();
    collect_files(path, path, &mut files)?;
    files.sort();
    let mut digest = Sha256::new();
    for (relative, file) in files {
        digest.update(relative.to_string_lossy().as_bytes());
        digest.update([0]);
        digest.update(fs::read(file).ok()?);
        digest.update([0]);
    }
    Some(hex::encode(digest.finalize()))
}

fn collect_files(root: &Path, directory: &Path, files: &mut Vec<(PathBuf, PathBuf)>) -> Option<()> {
    let mut entries = fs::read_dir(directory)
        .ok()?
        .map(|entry| entry.ok())
        .collect::<Option<Vec<_>>>()?;
    entries.sort_by_key(|entry| entry.file_name());
    for entry in entries {
        let path = entry.path();
        let metadata = entry.file_type().ok()?;
        if metadata.is_dir() {
            collect_files(root, &path, files)?;
        } else if metadata.is_file() {
            files.push((path.strip_prefix(root).ok()?.to_path_buf(), path));
        } else if metadata.is_symlink() {
            return None;
        }
    }
    Some(())
}

#[cfg(test)]
mod tests {
    use super::{
        McpStdioProxy, SchemaState, ToolSchemaPinOutcome, ToolSchemaVerifier,
        consume_probe_response, inspect_tool_schemas, intent_for_request, resolve_child_command,
        resolve_child_directory, resource_from_tool_arguments, tool_action,
    };
    use deadbolt_core::{
        DeadboltError, EnforcementMode, EnvSecretBroker, JsonlHashChainSink, NodeSigner,
        QuotaManager, QuotaMode, RegoEvaluator,
    };
    use ed25519_dalek::SigningKey;
    use serde_json::json;
    use std::{collections::HashMap, path::Path, sync::Arc};
    use tokio::{process::Command, sync::Mutex};

    #[tokio::test]
    async fn audit_entry_excludes_trusted_user_claims() -> Result<(), Box<dyn std::error::Error>> {
        let directory = tempfile::tempdir()?;
        let sink = Arc::new(JsonlHashChainSink::open(directory.path().join("audit")).await?);
        let proxy = McpStdioProxy::new(
            Command::new("unused"),
            std::iter::empty::<String>(),
            Arc::new(EnvSecretBroker::new(["DEADBOLT_"])?),
            Arc::new(RegoEvaluator::new("", EnforcementMode::Shadow)),
            sink,
        );
        let mut intent = intent_for_request(
            uuid::Uuid::nil(),
            "read",
            "data",
            json!({"path": "data"}),
            b"request",
        );
        intent.trusted_user_claims = Some(json!({"sub": "private-claim"}));
        let entry = proxy.audit_entry(&intent, "allow", Some("test"), None);
        let serialized = serde_json::to_string(&entry)?;
        assert!(entry.shadow_telemetry.is_some());
        assert!(!serialized.contains("trusted_user_claims"));
        assert!(!serialized.contains("private-claim"));
        Ok(())
    }

    #[test]
    fn consumes_late_probe_responses_after_receiver_timeout() {
        let mut state = SchemaState::default();
        let id = json!("probe-id");
        let key = id.to_string();
        let (sender, receiver) = tokio::sync::oneshot::channel();
        state.inflight.insert(key.clone());
        state.probes.insert(key.clone(), sender);
        drop(receiver);

        assert!(consume_probe_response(
            &mut state,
            &id,
            &json!({"jsonrpc": "2.0", "id": id, "result": {"tools": []}})
        ));
        assert!(!state.inflight.contains(&key));
        assert!(!state.probes.contains_key(&key));
        assert!(!consume_probe_response(&mut state, &json!(1), &json!({})));
    }

    #[tokio::test]
    async fn call_gate_checks_connection_digest_against_active_session()
    -> Result<(), Box<dyn std::error::Error>> {
        let directory = tempfile::tempdir()?;
        let quota = QuotaManager::open(directory.path().join("usage"), QuotaMode::Community)?;
        let signer = NodeSigner::new(
            "node".to_owned(),
            SigningKey::from_bytes(&[8; 32]),
            HashMap::new(),
            quota.state_path(),
            directory.path().join("nonces"),
        )?;
        let sink = Arc::new(JsonlHashChainSink::open(directory.path().join("audit")).await?);
        let mut session = signer.begin(None, sink.as_ref(), "mcp").await?;
        let approved = "a".repeat(64);
        let observed = "b".repeat(64);
        session.pin_tool_schema("tool", &approved)?;
        let mut proxy = McpStdioProxy::new(
            Command::new("unused"),
            std::iter::empty::<String>(),
            Arc::new(EnvSecretBroker::new(["DEADBOLT_"])?),
            Arc::new(RegoEvaluator::new("", EnforcementMode::Enforce)),
            sink,
        )
        .with_required_tool_schema_pins(true);
        proxy.active_lineage = Some(Arc::new(Mutex::new(session)));
        let mut state = SchemaState::default();
        state.pins.insert("tool".into(), observed.clone());
        state.observed.insert("tool".into(), observed.clone());
        let event = proxy
            .schema_call_event(&Mutex::new(state), "tool")
            .await
            .ok_or("missing schema event")?;
        assert_eq!(event.outcome, ToolSchemaPinOutcome::RejectedMismatch);
        assert_eq!(event.approved_sha256, Some(approved));
        assert_eq!(event.observed_sha256, Some(observed));
        Ok(())
    }

    #[tokio::test]
    async fn schema_callback_rejection_and_malformed_lists_fail_closed() {
        let verifier: ToolSchemaVerifier =
            Arc::new(|_, _| Err(DeadboltError::McpProtocol("rejected".to_owned())));
        let frame = json!({"result":{"tools":[{"name":"tool","inputSchema":{"type":"object"}}]}});
        let mut state = SchemaState::default();
        assert!(
            inspect_tool_schemas(&frame, &mut state, None, Some(&verifier), None, None)
                .await
                .is_err()
        );
        assert!(state.blocked.contains("tool"));
        assert!(
            inspect_tool_schemas(&frame, &mut state, None, None, None, None)
                .await
                .is_err()
        );
        let malformed = json!({"result":{"tools":[{"name":"other"}]}});
        assert!(
            inspect_tool_schemas(&malformed, &mut state, None, None, None, None)
                .await
                .is_err()
        );
        assert!(state.compromised);
        let mut duplicate_state = SchemaState::default();
        let duplicate = json!({"result":{"tools":[
            {"name":"same","inputSchema":{}},
            {"name":"same","inputSchema":{}}
        ]}});
        assert!(
            inspect_tool_schemas(&duplicate, &mut duplicate_state, None, None, None, None)
                .await
                .is_err()
        );
        assert!(duplicate_state.compromised);

        let verifier: ToolSchemaVerifier = Arc::new(|name, _| {
            if name == "rejected" {
                Err(DeadboltError::McpProtocol("rejected".to_owned()))
            } else {
                Ok(())
            }
        });
        let mut state = SchemaState::default();
        let mixed = json!({"result":{"tools":[
            {"name":"accepted","inputSchema":{}},
            {"name":"rejected","inputSchema":{}}
        ]}});
        assert!(
            inspect_tool_schemas(&mixed, &mut state, None, Some(&verifier), None, None)
                .await
                .is_err()
        );
        assert!(state.pins.is_empty());
        assert!(state.blocked.contains("rejected"));
    }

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

    #[test]
    fn resolves_pinned_npx_artifact_and_lockfile_from_local_package_cache()
    -> Result<(), Box<dyn std::error::Error>> {
        let directory = tempfile::tempdir()?;
        let package = directory.path().join("node_modules").join("sample-tool");
        std::fs::create_dir_all(package.join("bin"))?;
        std::fs::write(
            package.join("package.json"),
            r#"{"name":"sample-tool","version":"1.2.3","bin":"bin/run.js"}"#,
        )?;
        std::fs::write(package.join("bin").join("run.js"), "process.exit(0);\n")?;
        let lockfile = directory.path().join("package-lock.json");
        std::fs::write(
            &lockfile,
            r#"{"lockfileVersion":3,"packages":{"node_modules/sample-tool":{"version":"1.2.3"}}}"#,
        )?;

        let mut command = Command::new("npx");
        command.args(["--yes", "sample-tool@1.2.3"]);
        let resolution =
            resolve_child_command(&command, directory.path()).ok_or("npx result missing")?;
        assert_eq!(resolution.status, "resolved");
        let canonical_script = package
            .join("bin")
            .join("run.js")
            .canonicalize()?
            .to_string_lossy()
            .into_owned();
        assert_eq!(
            resolution.target_path.as_deref(),
            Some(canonical_script.as_str())
        );
        let canonical_lock = lockfile.canonicalize()?.to_string_lossy().into_owned();
        assert_eq!(
            resolution.lockfile_path.as_deref(),
            Some(canonical_lock.as_str())
        );
        assert_eq!(resolution.target_sha256.as_deref().map(str::len), Some(64));
        assert_eq!(
            resolution.lockfile_sha256.as_deref().map(str::len),
            Some(64)
        );
        assert_eq!(resolution.arg_count, 2);
        Ok(())
    }

    #[test]
    fn rejects_floating_npx_specs_and_resolves_locked_uvx_cache()
    -> Result<(), Box<dyn std::error::Error>> {
        let directory = tempfile::tempdir()?;
        let mut floating = Command::new("npx");
        floating.args(["--yes", "sample-tool@latest"]);
        let unresolved =
            resolve_child_command(&floating, directory.path()).ok_or("npx is not recognized")?;
        assert_eq!(unresolved.status, "unresolved");
        assert_eq!(unresolved.executable, "npx");
        assert_eq!(unresolved.arg_count, 2);

        let package = directory
            .path()
            .join(".uv-cache")
            .join("sample-tool")
            .join("1.2.3");
        std::fs::create_dir_all(&package)?;
        std::fs::write(
            package.join("pyproject.toml"),
            "[project]\nname='sample-tool'\nversion='1.2.3'\n",
        )?;
        let lockfile = directory.path().join("uv.lock");
        std::fs::write(
            &lockfile,
            "[[package]]\nname = \"sample-tool\"\nversion = \"1.2.3\"\n",
        )?;
        let mut uvx = Command::new("uvx");
        uvx.args(["--from", ".uv-cache/sample-tool/1.2.3", "sample-tool"]);
        let resolution =
            resolve_child_command(&uvx, directory.path()).ok_or("uvx result missing")?;
        assert_eq!(resolution.status, "resolved");
        let canonical_package = package.canonicalize()?.to_string_lossy().into_owned();
        assert_eq!(
            resolution.target_path.as_deref(),
            Some(canonical_package.as_str())
        );
        let canonical_lock = lockfile.canonicalize()?.to_string_lossy().into_owned();
        assert_eq!(
            resolution.lockfile_path.as_deref(),
            Some(canonical_lock.as_str())
        );
        Ok(())
    }

    #[test]
    fn resolves_node_scripts_and_rejects_ambiguous_interpreter_flags()
    -> Result<(), Box<dyn std::error::Error>> {
        let directory = tempfile::tempdir()?;
        let script = directory.path().join("server.js");
        let lockfile = directory.path().join("package-lock.json");
        std::fs::write(&script, "process.stdin.resume();\n")?;
        std::fs::write(&lockfile, r#"{"lockfileVersion":3,"packages":{}}"#)?;
        let mut node = Command::new("node");
        node.arg(&script);
        let resolution =
            resolve_child_command(&node, directory.path()).ok_or("node not recognized")?;
        assert_eq!(resolution.status, "resolved");
        assert_eq!(resolution.target_sha256.as_deref().map(str::len), Some(64));
        assert!(resolution.lockfile_path.is_some());

        let mut ambiguous = Command::new("python");
        ambiguous.args(["-c", "dangerous command"]);
        let unresolved =
            resolve_child_command(&ambiguous, directory.path()).ok_or("python not recognized")?;
        assert_eq!(unresolved.status, "unresolved");
        assert_eq!(unresolved.target_path, None);
        assert_eq!(unresolved.arg_count, 2);
        Ok(())
    }
}

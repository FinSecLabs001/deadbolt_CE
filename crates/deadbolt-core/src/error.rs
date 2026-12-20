use thiserror::Error;

#[derive(Debug, Error)]
pub enum DeadboltError {
    #[error("policy denied the request: {0}")]
    PolicyDenied(String),
    #[error("Rego evaluation failed: {0}")]
    RegoEvaluation(String),
    #[error("JSON schema validation failed: {0}")]
    JsonSchemaValidation(String),
    #[error("resource path canonicalization failed: {0}")]
    PathCanonicalization(String),
    #[error("file path denied: {0}")]
    PathTraversalDenied(String),
    #[error("quota exceeded: {0}")]
    QuotaExceeded(String),
    #[error("quota state failure: {0}")]
    QuotaState(String),
    #[error("secret resolution failed: {0}")]
    SecretResolution(String),
    #[error("signature verification failed: {0}")]
    SignatureVerification(String),
    #[error("invalid session token: {0}")]
    InvalidSessionToken(String),
    #[error("handoff replay detected: {0}")]
    HandoffReplayDetected(String),
    #[error("risk-signal verification failed: {0}")]
    RiskSignalVerification(String),
    #[error("audit chain integrity failure: {0}")]
    AuditChainIntegrity(String),
    #[error("MCP protocol error: {0}")]
    McpProtocol(String),
    #[error("MCP proxy error: {0}")]
    McpProxy(String),
    #[error("HTTP proxy error: {0}")]
    HttpProxy(String),
}

impl DeadboltError {
    pub const fn is_fail_closed(&self) -> bool {
        true
    }
}

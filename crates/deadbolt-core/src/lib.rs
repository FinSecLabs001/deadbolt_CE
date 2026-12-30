pub mod audit;
pub mod broker;
pub mod circuit_breaker;
pub mod control;
pub mod discovery;
pub mod error;
pub mod file_paths;
pub mod intent;
pub mod lineage;
pub mod policy;
pub mod proxy;
pub mod quota;
pub mod response_scanner;
pub mod risk_signals;
mod telemetry;
pub mod tool_hygiene;

pub use audit::{
    AuditEntry, AuditSink, JsonlHashChainSink, sanitize_policy_reason, verify_audit_log,
    verify_audit_logs,
};
pub use broker::{EnvSecretBroker, SecretBroker};
pub use circuit_breaker::{CircuitBreaker, CircuitBreakerConfig, CircuitObservation, CircuitRule};
pub use control::{ControlPlaneClient, Ed25519BundleVerifier, LocalStandaloneClient, SignedBundle};
pub use error::DeadboltError;
pub use file_paths::FilePathGuard;
pub use intent::CanonicalIntent;
pub use lineage::{HandoffVerifier, LineageSession, NodeSigner, SessionHandoffToken};
pub use policy::{EnforcementMode, PolicyDecision, PolicyEvaluator, RegoEvaluator};
pub use proxy::{
    HttpMutationContext, NoopRequestMutator, RequestMutator, ResponseContext, ResponseObserver,
};
pub use quota::{
    MAX_CE_CONCURRENT_AGENTS, MAX_CE_MONTHLY_TOOL_CALLS, MAX_CE_NODES, QuotaManager, QuotaMode,
    QuotaSession,
};
pub use response_scanner::{ResponsePolicyAction, ResponseScanResult, ResponseScanner};
pub use risk_signals::{RiskSignalEnvelope, RiskSignalVerifier, VerifiedRiskSignals};
pub use tool_hygiene::{
    QuarantinedTool, ToolMetadataSanitizer, ToolMetadataScanResult, ToolNameGuard,
    confusable_tool_name, levenshtein, normalized_tool_name,
};

pub use discovery::{ScanFinding, ScanPaths, ScanRecord};

pub use audit::AuditEntry as AuditEvent;
pub use error::DeadboltError as CoreError;

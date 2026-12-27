use async_trait::async_trait;
use http::{HeaderMap, Method};
use serde_json::Value;

use crate::{DeadboltError, EnforcementMode};

/// Request-correlated payload sizes observed after scanning an upstream response.
pub struct ResponseContext<'a> {
    /// A verified lineage ID, or `process-scoped` when lineage is disabled.
    pub verified_session_id: &'a str,
    /// Original inbound request body (HTTP) or JSON-RPC frame (MCP), in bytes.
    pub request_bytes: u64,
    /// Original upstream body (HTTP) or JSON-RPC frame (MCP), in bytes.
    pub response_bytes: u64,
    pub enforcement_mode: EnforcementMode,
}

/// An observer may request a circuit-breaker volume denial before forwarding.
#[async_trait]
pub trait ResponseObserver: Send + Sync {
    async fn on_response(&self, context: &ResponseContext<'_>) -> Result<bool, DeadboltError>;
}

/// Read-only HTTP request context supplied to context-aware mutators.
///
/// The default mutator hook delegates to `mutate_http_request` and ignores
/// this context; implementations must override that hook to consume it.
pub struct HttpMutationContext<'a> {
    pub method: &'a Method,
    pub target_url: &'a str,
    pub body: &'a [u8],
}

/// Sanitizes incoming requests and modifies authorized requests before forwarding.
///
/// `decision_meta` contains `decision`, `rule_id`, and `request_id`; a
/// shadow denial also contains `reason`. Errors prevent forwarding.
#[async_trait]
pub trait RequestMutator: Send + Sync {
    async fn sanitize_mcp_call(&self, _params: &mut Value) -> Result<(), DeadboltError> {
        Ok(())
    }

    async fn sanitize_http_request(&self, _headers: &mut HeaderMap) -> Result<(), DeadboltError> {
        Ok(())
    }

    async fn mutate_mcp_call(
        &self,
        params: &mut Value,
        decision_meta: &Value,
    ) -> Result<(), DeadboltError>;

    async fn mutate_http_request(
        &self,
        headers: &mut HeaderMap,
        decision_meta: &Value,
    ) -> Result<(), DeadboltError>;

    fn provides_http_credentials(&self, _decision_meta: &Value) -> Result<bool, DeadboltError> {
        Ok(false)
    }

    /// Mutate an authorized request with its method, final URL, and body.
    ///
    /// The compatibility default intentionally delegates to
    /// `mutate_http_request` without using `context`.
    async fn mutate_http_request_with_context(
        &self,
        headers: &mut HeaderMap,
        decision_meta: &Value,
        _context: HttpMutationContext<'_>,
    ) -> Result<(), DeadboltError> {
        self.mutate_http_request(headers, decision_meta).await
    }
}

pub struct NoopRequestMutator;

#[async_trait]
impl RequestMutator for NoopRequestMutator {
    async fn mutate_mcp_call(
        &self,
        _params: &mut Value,
        _decision_meta: &Value,
    ) -> Result<(), DeadboltError> {
        Ok(())
    }

    async fn mutate_http_request(
        &self,
        _headers: &mut HeaderMap,
        _decision_meta: &Value,
    ) -> Result<(), DeadboltError> {
        Ok(())
    }
}

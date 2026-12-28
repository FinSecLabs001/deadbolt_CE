use async_trait::async_trait;
use regorus::Engine;
use serde_json::{Value, json};

use crate::error::DeadboltError;
use crate::intent::CanonicalIntent;

const ALLOW_RULE_ID: &str = "deadbolt.authz.allow";
const DEFAULT_DENY_RULE_ID: &str = "default_deny";
const ALLOW_UNDEFINED_RULE_ID: &str = "allow_undefined";
const ALLOW_QUERY_ERROR_RULE_ID: &str = "allow_query_error";
const ALLOW_NOT_BOOLEAN_RULE_ID: &str = "allow_not_boolean";
const ALLOW_AMBIGUOUS_RULE_ID: &str = "allow_ambiguous";
const POLICY_LOAD_ERROR_RULE_ID: &str = "policy_load_error";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EnforcementMode {
    Enforce,
    Shadow,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PolicyDecision {
    Allow { rule_id: String },
    Deny { reason: String, rule_id: String },
    ShadowDeny { reason: String, rule_id: String },
}

impl PolicyDecision {
    /// Metadata passed to request mutators for an evaluated request.
    pub fn metadata(&self, intent: &CanonicalIntent) -> Value {
        match self {
            Self::Allow { rule_id } => json!({
                "decision": "allow", "rule_id": rule_id, "request_id": intent.request_id,
            }),
            Self::Deny { reason, rule_id } => json!({
                "decision": "deny", "rule_id": rule_id, "reason": reason,
                "request_id": intent.request_id,
            }),
            Self::ShadowDeny { reason, rule_id } => json!({
                "decision": "shadow_deny", "rule_id": rule_id, "reason": reason,
                "request_id": intent.request_id,
            }),
        }
    }
}

#[async_trait]
pub trait PolicyEvaluator: Send + Sync {
    async fn evaluate(&self, intent: &CanonicalIntent) -> Result<PolicyDecision, DeadboltError>;

    async fn evaluate_with_metadata(
        &self,
        intent: &CanonicalIntent,
    ) -> Result<(PolicyDecision, Value), DeadboltError> {
        let decision = self.evaluate(intent).await?;
        let metadata = decision.metadata(intent);
        Ok((decision, metadata))
    }

    fn shadow_mode(&self) -> bool {
        false
    }
}

#[derive(Clone, Debug)]
pub struct RegoEvaluator {
    policy_source: String,
    mode: EnforcementMode,
    circuit_breaker: Option<crate::CircuitBreakerConfig>,
}

impl RegoEvaluator {
    pub fn new(policy_source: impl Into<String>, mode: EnforcementMode) -> Self {
        Self {
            policy_source: policy_source.into(),
            mode,
            circuit_breaker: None,
        }
    }

    pub fn with_circuit_breaker(mut self, config: crate::CircuitBreakerConfig) -> Self {
        self.circuit_breaker = Some(config);
        self
    }

    fn deny(&self, reason: impl Into<String>, rule_id: impl Into<String>) -> PolicyDecision {
        let reason = reason.into();
        let rule_id = rule_id.into();
        match self.mode {
            EnforcementMode::Enforce => PolicyDecision::Deny { reason, rule_id },
            EnforcementMode::Shadow => PolicyDecision::ShadowDeny { reason, rule_id },
        }
    }
}

#[async_trait]
impl PolicyEvaluator for RegoEvaluator {
    fn shadow_mode(&self) -> bool {
        self.mode == EnforcementMode::Shadow
    }

    async fn evaluate(&self, intent: &CanonicalIntent) -> Result<PolicyDecision, DeadboltError> {
        self.evaluate_with_metadata(intent)
            .await
            .map(|(decision, _)| decision)
    }

    async fn evaluate_with_metadata(
        &self,
        intent: &CanonicalIntent,
    ) -> Result<(PolicyDecision, Value), DeadboltError> {
        let mut engine = Engine::new();
        let imports_rego_v1 = self.policy_source.lines().any(|line| {
            line.split('#')
                .next()
                .is_some_and(|code| code.trim() == "import rego.v1")
        });
        engine.set_rego_v1(!imports_rego_v1);

        if let Err(error) = engine.add_policy(
            "deadbolt_policy.rego".to_owned(),
            self.policy_source.clone(),
        ) {
            let decision = self.deny(
                format!("policy could not be loaded: {error}"),
                POLICY_LOAD_ERROR_RULE_ID,
            );
            let metadata = decision.metadata(intent);
            return Ok((decision, metadata));
        }

        let mut input = json!({
            "request_id": intent.request_id.to_string(),
            "timestamp": intent.timestamp.to_rfc3339(),
            "actor": intent.actor,
            "protocol": intent.protocol,
            "tool_name": intent.tool_name,
            "action": intent.action,
            "resource": intent.resource,
            "parameters": intent.parameters,
            "raw_context_hash": intent.raw_context_hash,
            "risk_signals": intent.risk_signals,
            "circuit_breaker": self.circuit_breaker,
            "verified_session_id": intent.verified_session_id,
            "is_mutation": intent.is_mutation,
            "circuit_observation": intent.circuit_observation,
        });
        if let Some(claims) = &intent.trusted_user_claims {
            input["user"] = claims.clone();
        }
        engine.set_input(regorus::Value::from(input));

        let decision = match engine.eval_query("data.deadbolt.authz.allow".to_owned(), false) {
            Err(error) => self.deny(
                format!("policy evaluation failed: {error}"),
                ALLOW_QUERY_ERROR_RULE_ID,
            ),
            Ok(results) => match results.result.as_slice() {
                [] => self.deny(
                    "allow rule is undefined for this input",
                    ALLOW_UNDEFINED_RULE_ID,
                ),
                [result] => match result.expressions.as_slice() {
                    [expression] => match expression.value.as_bool().copied() {
                        Ok(true) => PolicyDecision::Allow {
                            rule_id: ALLOW_RULE_ID.to_owned(),
                        },
                        Ok(false) => {
                            self.deny("policy evaluation returned false", DEFAULT_DENY_RULE_ID)
                        }
                        Err(_) => self.deny(
                            "allow rule did not evaluate to a boolean",
                            ALLOW_NOT_BOOLEAN_RULE_ID,
                        ),
                    },
                    _ => self.deny(
                        "allow query produced more than one expression",
                        ALLOW_AMBIGUOUS_RULE_ID,
                    ),
                },
                _ => self.deny(
                    "allow query produced more than one value",
                    ALLOW_AMBIGUOUS_RULE_ID,
                ),
            },
        };
        let mut metadata = decision.metadata(intent);
        if matches!(decision, PolicyDecision::Allow { .. }) {
            let results = engine
                .eval_query(
                    "data.deadbolt.authz.allow_with_credentials".to_owned(),
                    false,
                )
                .map_err(|error| {
                    DeadboltError::RegoEvaluation(format!(
                        "credential policy evaluation failed: {error}"
                    ))
                })?;
            if let Some(result) = results.result.first() {
                let expression = result.expressions.first().ok_or_else(|| {
                    DeadboltError::RegoEvaluation(
                        "credential policy result has no value".to_owned(),
                    )
                })?;
                let value = serde_json::to_value(&expression.value).map_err(|error| {
                    DeadboltError::RegoEvaluation(format!(
                        "invalid credential policy value: {error}"
                    ))
                })?;
                metadata["jit_credentials"] = value;
            }
        }
        Ok((decision, metadata))
    }
}

#[cfg(test)]
mod tests {
    use chrono::Utc;
    use serde_json::Value;
    use uuid::Uuid;

    use super::{EnforcementMode, PolicyDecision, PolicyEvaluator, RegoEvaluator};
    use crate::error::DeadboltError;
    use crate::intent::CanonicalIntent;

    const DEFAULT_POLICY: &str = include_str!("../../../policies/default.rego");

    fn intent(action: &str, resource: &str) -> CanonicalIntent {
        CanonicalIntent {
            request_id: Uuid::nil(),
            timestamp: Utc::now(),
            actor: "test-actor".to_owned(),
            protocol: "test".to_owned(),
            tool_name: None,
            action: action.to_owned(),
            resource: resource.to_owned(),
            parameters: Value::Null,
            raw_context_hash: String::new(),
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

    fn rule_id_of(decision: &Result<PolicyDecision, DeadboltError>) -> &str {
        match decision {
            Ok(PolicyDecision::Allow { rule_id }) => rule_id,
            Ok(PolicyDecision::Deny { rule_id, .. }) => rule_id,
            Ok(PolicyDecision::ShadowDeny { rule_id, .. }) => rule_id,
            Err(_) => "<evaluation returned Err>",
        }
    }

    #[tokio::test]
    async fn rego_uses_only_trusted_user_claims() {
        let evaluator = RegoEvaluator::new(
            r#"package deadbolt.authz
                default allow := false
                allow if {
                    input.user.sub == "verified-user"
                    input.user.roles == ["reader", "admin"]
                    input.user.groups == ["engineering", "security"]
                    input.user.tenant_id == "verified-tenant"
                    input.parameters.user.sub == "attacker"
                    input.parameters.trusted_user_claims.sub == "attacker"
                }"#,
            EnforcementMode::Enforce,
        );
        let mut request = intent("read", "data");
        request.parameters = serde_json::json!({
            "user": {"sub": "attacker", "roles": ["admin"], "tenant_id": "attacker-tenant"},
            "trusted_user_claims": {"sub": "attacker"}
        });
        request.trusted_user_claims = Some(serde_json::json!({
            "sub": "verified-user",
            "roles": ["reader", "admin"],
            "groups": ["engineering", "security"],
            "tenant_id": "verified-tenant"
        }));
        assert!(matches!(
            evaluator.evaluate(&request).await,
            Ok(PolicyDecision::Allow { .. })
        ));

        request.trusted_user_claims = None;
        assert!(matches!(
            evaluator.evaluate(&request).await,
            Ok(PolicyDecision::Deny { .. })
        ));
    }

    #[tokio::test]
    async fn rego_omits_user_without_trusted_claims() {
        let evaluator = RegoEvaluator::new(
            r#"package deadbolt.authz
                default allow := false
                allow if {
                    not "user" in object.keys(input)
                    input.parameters.user.sub == "attacker"
                    input.parameters.arguments.user.sub == "attacker"
                    input.action == "read"
                }"#,
            EnforcementMode::Enforce,
        );
        let mut request = intent("read", "data");
        request.parameters = serde_json::json!({
            "user": {"sub": "attacker"},
            "arguments": {"user": {"sub": "attacker"}}
        });
        assert!(matches!(
            evaluator.evaluate(&request).await,
            Ok(PolicyDecision::Allow { .. })
        ));
    }

    #[tokio::test]
    async fn rego_receives_session_mutation_and_live_counters() {
        let breaker = crate::CircuitBreaker::new(crate::CircuitBreakerConfig::default(), false);
        let mut request = intent("read", "data");
        request.verified_session_id = Some("session".to_owned());
        request.is_mutation = Some(false);
        request.circuit_observation = Some(breaker.inspect_request(Some("session"), 12, false));
        let evaluator = RegoEvaluator::new(
            r#"package deadbolt.authz
                default allow := false
                allow if {
                    input.verified_session_id == "session"
                    input.is_mutation == false
                    input.circuit_observation.window_call_count == 1
                    input.circuit_observation.cumulative_session_bytes == 12
                }"#,
            EnforcementMode::Enforce,
        );
        assert!(matches!(
            evaluator.evaluate(&request).await,
            Ok(PolicyDecision::Allow { .. })
        ));
    }

    #[tokio::test]
    async fn denial_does_not_report_the_allow_rule_id() {
        let evaluator = RegoEvaluator::new(DEFAULT_POLICY, EnforcementMode::Enforce);

        let decision = evaluator.evaluate(&intent("delete", "data/file")).await;

        assert_ne!(rule_id_of(&decision), super::ALLOW_RULE_ID);
        assert_eq!(rule_id_of(&decision), super::DEFAULT_DENY_RULE_ID);
    }

    #[tokio::test]
    async fn undefined_allow_rule_reports_allow_undefined() {
        let evaluator = RegoEvaluator::new("package deadbolt.authz", EnforcementMode::Enforce);

        let decision = evaluator.evaluate(&intent("read", "data/file")).await;

        assert_eq!(rule_id_of(&decision), "allow_undefined");
    }

    #[tokio::test]
    async fn non_boolean_allow_rule_reports_allow_not_boolean() {
        let evaluator = RegoEvaluator::new(
            "package deadbolt.authz\nimport rego.v1\nallow := \"yes\"\n",
            EnforcementMode::Enforce,
        );

        let decision = evaluator.evaluate(&intent("read", "data/file")).await;

        assert_eq!(rule_id_of(&decision), super::ALLOW_NOT_BOOLEAN_RULE_ID);
    }

    #[tokio::test]
    async fn unloadable_policy_reports_load_error_rule_id() {
        let evaluator = RegoEvaluator::new(
            "package deadbolt.authz\nallow if {",
            EnforcementMode::Enforce,
        );

        let decision = evaluator.evaluate(&intent("read", "data/file")).await;

        assert_eq!(rule_id_of(&decision), super::POLICY_LOAD_ERROR_RULE_ID);
    }

    #[tokio::test]
    async fn broken_rego_fails_closed() {
        let evaluator = RegoEvaluator::new(
            "package deadbolt.authz\nallow if {",
            EnforcementMode::Enforce,
        );

        let decision = evaluator.evaluate(&intent("read", "data/file")).await;

        assert!(matches!(decision, Ok(PolicyDecision::Deny { .. })));
    }

    #[tokio::test]
    async fn rego_v1_import_is_accepted() {
        let evaluator = RegoEvaluator::new(
            "package deadbolt.authz\nimport rego.v1\nallow if { true }\n",
            EnforcementMode::Enforce,
        );
        let decision = evaluator.evaluate(&intent("read", "safe")).await;
        assert!(matches!(decision, Ok(PolicyDecision::Allow { .. })));
    }

    #[tokio::test]
    async fn undefined_allow_rule_fails_closed() {
        let evaluator = RegoEvaluator::new("package deadbolt.authz", EnforcementMode::Enforce);

        let decision = evaluator.evaluate(&intent("read", "data/file")).await;

        assert!(matches!(decision, Ok(PolicyDecision::Deny { .. })));
    }

    #[tokio::test]
    async fn destructive_actions_are_denied_by_default_policy() {
        let evaluator = RegoEvaluator::new(DEFAULT_POLICY, EnforcementMode::Enforce);

        for action in ["delete", "drop", "exec", "write", "rm"] {
            let decision = evaluator.evaluate(&intent(action, "data/file")).await;

            assert!(matches!(decision, Ok(PolicyDecision::Deny { .. })));
        }
    }

    #[tokio::test]
    async fn sensitive_paths_are_denied_by_default_policy() {
        let evaluator = RegoEvaluator::new(DEFAULT_POLICY, EnforcementMode::Enforce);

        for resource in ["app/.env", "home/.ssh/config", "/etc/passwd", "keys/id_rsa"] {
            let decision = evaluator.evaluate(&intent("read", resource)).await;

            assert!(matches!(decision, Ok(PolicyDecision::Deny { .. })));
        }
    }

    #[tokio::test]
    async fn shadow_mode_reports_denial_without_turning_it_into_allow() {
        let evaluator = RegoEvaluator::new(DEFAULT_POLICY, EnforcementMode::Shadow);

        let decision = evaluator.evaluate(&intent("write", "data/file")).await;

        assert!(matches!(decision, Ok(PolicyDecision::ShadowDeny { .. })));
    }

    #[tokio::test]
    async fn read_only_action_on_safe_path_is_allowed() {
        let evaluator = RegoEvaluator::new(DEFAULT_POLICY, EnforcementMode::Enforce);

        let decision = evaluator.evaluate(&intent("read", "data/file")).await;

        assert!(matches!(decision, Ok(PolicyDecision::Allow { .. })));
    }
}

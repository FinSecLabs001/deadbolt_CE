use chrono::{DateTime, Utc};
use jsonschema::Validator;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use uuid::Uuid;

use crate::error::DeadboltError;

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct CanonicalIntent {
    pub request_id: Uuid,
    pub timestamp: DateTime<Utc>,
    pub actor: String,
    pub protocol: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_name: Option<String>,
    pub action: String,
    pub resource: String,
    pub parameters: Value,
    pub raw_context_hash: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub caller_auth_header: Option<String>,
    /// Claims supplied only by trusted code after authentication and verification.
    /// Deserialization does not verify claims; do not deserialize untrusted intents.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trusted_user_claims: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub risk_signals: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub risk_signal_status: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub risk_signal_key_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub risk_signal_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub child_target_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub child_target_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub child_lockfile_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub child_lockfile_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub child_resolution_status: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub child_executable: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub child_arg_count: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verified_session_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub is_mutation: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub circuit_observation: Option<crate::CircuitObservation>,
}

impl CanonicalIntent {
    /// Builds telemetry from the evaluated request, before outbound mutation.
    pub fn shadow_telemetry(&self, http_method: Option<&str>, url_path: Option<&str>) -> Value {
        self.shadow_telemetry_with_allowlist(http_method, url_path, &[])
    }

    /// Includes literal string and boolean values only for explicitly allowed JSON pointers.
    pub fn shadow_telemetry_with_allowlist(
        &self,
        http_method: Option<&str>,
        url_path: Option<&str>,
        allowlist: &[String],
    ) -> Value {
        serde_json::json!({
            "tool_name": self.tool_name,
            "protocol": self.protocol,
            "http_method": http_method,
            "url_path": url_path,
            "args": crate::telemetry::argument_shapes(&self.parameters, allowlist),
        })
    }

    pub fn canonicalize(
        mut self,
        parameters_schema: Option<&Validator>,
    ) -> Result<Self, DeadboltError> {
        self.resource = canonicalize_resource_path(&self.resource)?;

        if let Some(schema) = parameters_schema
            && let Err(validation_error) = schema.validate(&self.parameters)
        {
            return Err(DeadboltError::JsonSchemaValidation(
                validation_error.to_string(),
            ));
        }

        Ok(self)
    }
}

fn canonicalize_resource_path(resource: &str) -> Result<String, DeadboltError> {
    let decoded = percent_decode(resource)?;
    if decoded.contains('%') {
        return Err(DeadboltError::PathCanonicalization(
            "ambiguous nested URL encoding is not permitted".to_owned(),
        ));
    }

    let path = decoded.replace('\\', "/");
    if path.contains('\0') {
        return Err(DeadboltError::PathCanonicalization(
            "resource path contains a null byte".to_owned(),
        ));
    }

    let absolute = path.starts_with('/');
    let mut components = Vec::new();
    for component in path.split('/') {
        match component {
            "" | "." => {}
            ".." => {
                return Err(DeadboltError::PathCanonicalization(
                    "parent-directory traversal is not permitted".to_owned(),
                ));
            }
            value => components.push(value),
        }
    }

    let normalized = components.join("/");
    if absolute {
        Ok(format!("/{normalized}"))
    } else {
        Ok(normalized)
    }
}

fn percent_decode(input: &str) -> Result<String, DeadboltError> {
    let bytes = input.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut index = 0;

    while index < bytes.len() {
        if bytes[index] == b'%' {
            if index + 2 >= bytes.len() {
                return Err(DeadboltError::PathCanonicalization(
                    "incomplete percent-encoded character".to_owned(),
                ));
            }

            let high = hex_nibble(bytes[index + 1]);
            let low = hex_nibble(bytes[index + 2]);
            match (high, low) {
                (Some(high), Some(low)) => decoded.push((high << 4) | low),
                _ => {
                    return Err(DeadboltError::PathCanonicalization(
                        "invalid percent-encoded character".to_owned(),
                    ));
                }
            }
            index += 3;
        } else {
            decoded.push(bytes[index]);
            index += 1;
        }
    }

    String::from_utf8(decoded).map_err(|error| {
        DeadboltError::PathCanonicalization(format!(
            "percent-decoded resource path is not valid UTF-8: {error}"
        ))
    })
}

fn hex_nibble(value: u8) -> Option<u8> {
    match value {
        b'0'..=b'9' => Some(value - b'0'),
        b'a'..=b'f' => Some(value - b'a' + 10),
        b'A'..=b'F' => Some(value - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use chrono::Utc;
    use jsonschema::validator_for;
    use serde_json::{Value, json};
    use sha2::{Digest, Sha256};
    use uuid::Uuid;

    use super::CanonicalIntent;
    use crate::error::DeadboltError;

    fn intent(resource: &str, parameters: Value) -> CanonicalIntent {
        CanonicalIntent {
            request_id: Uuid::nil(),
            timestamp: Utc::now(),
            actor: "test-actor".to_owned(),
            protocol: "test".to_owned(),
            tool_name: None,
            action: "read".to_owned(),
            resource: resource.to_owned(),
            parameters,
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

    #[test]
    fn legacy_json_and_hash_are_unchanged() -> Result<(), Box<dyn std::error::Error>> {
        let legacy = r#"{"request_id":"00000000-0000-0000-0000-000000000000","timestamp":"2020-01-02T03:04:05Z","actor":"test-actor","protocol":"test","action":"read","resource":"data","parameters":null,"raw_context_hash":""}"#;
        let parsed: CanonicalIntent = serde_json::from_str(legacy)?;
        assert_eq!(parsed.caller_auth_header, None);
        assert_eq!(parsed.trusted_user_claims, None);
        assert_eq!(parsed.verified_session_id, None);
        assert_eq!(parsed.is_mutation, None);
        let serialized = serde_json::to_string(&parsed)?;
        assert_eq!(serialized, legacy);
        assert_eq!(
            Sha256::digest(serialized.as_bytes()),
            Sha256::digest(legacy.as_bytes())
        );
        Ok(())
    }

    #[test]
    fn trusted_user_claims_round_trip_when_present() -> Result<(), Box<dyn std::error::Error>> {
        let mut original = intent("data", Value::Null);
        original.trusted_user_claims = Some(json!({"sub": "verified-user"}));
        let value = serde_json::to_value(&original)?;
        assert_eq!(value["trusted_user_claims"]["sub"], "verified-user");
        assert_eq!(serde_json::from_value::<CanonicalIntent>(value)?, original);
        Ok(())
    }

    #[test]
    fn caller_auth_header_round_trips_when_present() -> Result<(), Box<dyn std::error::Error>> {
        let mut original = intent("data", Value::Null);
        original.caller_auth_header = Some("Bearer caller-token".to_owned());
        let value = serde_json::to_value(&original)?;
        assert_eq!(value["caller_auth_header"], "Bearer caller-token");
        assert_eq!(serde_json::from_value::<CanonicalIntent>(value)?, original);
        Ok(())
    }

    #[test]
    fn rejects_url_encoded_parent_traversal() {
        let result = intent("%2e%2e/secret", Value::Null).canonicalize(None);

        assert!(matches!(
            result,
            Err(DeadboltError::PathCanonicalization(_))
        ));
    }

    #[test]
    fn rejects_absolute_path_traversal() {
        let result = intent("/var/data/../../etc/shadow", Value::Null).canonicalize(None);

        assert!(matches!(
            result,
            Err(DeadboltError::PathCanonicalization(_))
        ));
    }

    #[test]
    fn normalizes_current_directory_segments() -> Result<(), Box<dyn std::error::Error>> {
        let canonical = intent("./var//data/./record", Value::Null).canonicalize(None)?;

        assert_eq!(canonical.resource, "var/data/record");
        Ok(())
    }

    #[test]
    fn rejects_parameters_that_do_not_match_schema() -> Result<(), Box<dyn std::error::Error>> {
        let schema = json!({
            "type": "object",
            "properties": {
                "count": { "type": "integer" }
            },
            "required": ["count"],
            "additionalProperties": false
        });
        let validator = validator_for(&schema)?;
        let result = intent("data/item", json!({ "count": "many" })).canonicalize(Some(&validator));

        assert!(matches!(
            result,
            Err(DeadboltError::JsonSchemaValidation(_))
        ));
        Ok(())
    }
}

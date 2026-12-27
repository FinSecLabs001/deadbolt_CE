use std::collections::BTreeMap;

use regex::Regex;
use serde::Deserialize;
use serde_json::Value;
use sha2::{Digest, Sha256};
use thiserror::Error;

const COMMERCIAL_FIELDS: [&str; 3] = ["sqlRules", "jitCredentials", "containment"];

#[derive(Debug, Error)]
pub enum CompilerError {
    #[error("invalid policy YAML: {0}")]
    Yaml(#[from] serde_yaml::Error),
    #[error("could not serialize a Rego literal: {0}")]
    Json(#[from] serde_json::Error),
    #[error("invalid regular expression for {field}: {source}")]
    InvalidRegex {
        field: String,
        #[source]
        source: regex::Error,
    },
    #[error("commercial feature `{0}` requires a Deadbolt commercial edition")]
    CommercialFeatureRequired(String),
    #[error("invalid policy: {0}")]
    InvalidPolicy(String),
    #[error("generated Rego failed validation: {0}")]
    InvalidRego(String),
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentPolicy {
    #[serde(default, rename = "schemaVersion")]
    pub schema_version: Option<String>,
    #[serde(rename = "apiVersion")]
    pub api_version: ApiVersion,
    pub kind: AgentPolicyKind,
    pub metadata: PolicyMetadata,
    pub spec: PolicySpec,
}

#[derive(Clone, Copy, Debug, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ApiVersion {
    #[serde(rename = "deadbolt.io/v1alpha1")]
    DeadboltV1Alpha1,
}

#[derive(Clone, Copy, Debug, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub enum AgentPolicyKind {
    AgentPolicy,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyMetadata {
    pub name: String,
    pub version: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicySpec {
    #[serde(rename = "defaultAction")]
    pub default_action: DefaultAction,
    pub tools: Vec<ToolPolicy>,
    #[serde(default, rename = "circuitBreaker")]
    pub circuit_breaker: Option<CircuitBreakerPolicy>,
    #[serde(default, rename = "responseScanner")]
    pub response_scanner: Option<ResponseScannerPolicy>,
    #[serde(default, rename = "metadataHygiene")]
    pub metadata_hygiene: Option<MetadataHygienePolicy>,
    #[serde(default, rename = "inlineRego")]
    pub inline_rego: Option<String>,
}

#[derive(Clone, Copy, Debug, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DefaultAction {
    Deny,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CircuitBreakerPolicy {
    #[serde(default = "default_circuit_window", alias = "windowSeconds")]
    pub window_seconds: u64,
    #[serde(default, alias = "maxCallsPerWindow")]
    pub max_calls_per_window: u64,
    #[serde(default, alias = "maxMutationsPerWindow")]
    pub max_mutations_per_window: u64,
    #[serde(default, alias = "maxRequestBytes")]
    pub max_request_bytes: u64,
    #[serde(default, alias = "maxResponseBytes")]
    pub max_response_bytes: u64,
    #[serde(default, alias = "maxSessionEgressBytes")]
    pub max_session_egress_bytes: u64,
    #[serde(default = "default_circuit_cooldown", alias = "cooldownSeconds")]
    pub cooldown_seconds: u64,
}

const fn default_circuit_window() -> u64 {
    60
}

const fn default_circuit_cooldown() -> u64 {
    30
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResponseScannerPolicy {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub action: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MetadataHygienePolicy {
    #[serde(default)]
    pub strict: bool,
    #[serde(default, alias = "toolNameAllowlist")]
    pub tool_name_allowlist: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolPolicy {
    pub name: String,
    pub protocol: Protocol,
    #[serde(default, rename = "httpRules")]
    pub http_rules: Option<HttpRules>,
    #[serde(default, rename = "argumentConstraints")]
    pub argument_constraints: BTreeMap<String, ArgumentConstraint>,
}

#[derive(Clone, Copy, Debug, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Protocol {
    Mcp,
    Http,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HttpRules {
    pub methods: Vec<String>,
    #[serde(rename = "urlPattern")]
    pub url_pattern: String,
    #[serde(default, rename = "argumentConstraints")]
    pub argument_constraints: BTreeMap<String, ArgumentConstraint>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArgumentConstraint {
    #[serde(default)]
    pub eq: Option<Value>,
    #[serde(default)]
    pub equals: Option<Value>,
    #[serde(default)]
    pub neq: Option<Value>,
    #[serde(default)]
    pub lte: Option<Value>,
    #[serde(default)]
    pub gte: Option<Value>,
    #[serde(default, rename = "in")]
    pub in_values: Option<Vec<Value>>,
    #[serde(default)]
    pub regex: Option<String>,
    #[serde(default)]
    pub prefix: Option<String>,
    #[serde(default, alias = "notIn")]
    pub not_in_values: Option<Vec<Value>>,
    #[serde(default)]
    pub min: Option<Value>,
    #[serde(default)]
    pub max: Option<Value>,
    #[serde(default, alias = "pathRoots")]
    pub path_roots: Option<Vec<String>>,
    #[serde(default, alias = "domainAllowlist")]
    pub domain_allowlist: Option<Vec<String>>,
    #[serde(default, alias = "notContains")]
    pub not_contains: Option<String>,
}

pub fn compile_yaml(yaml: &str) -> Result<String, CompilerError> {
    let yaml_document = match yaml.strip_prefix('\u{feff}') {
        Some(document) => document,
        None => yaml,
    };
    let yaml_value: serde_yaml::Value = serde_yaml::from_str(yaml_document)?;
    reject_commercial_fields(&yaml_value)?;
    let policy: AgentPolicy = serde_yaml::from_value(yaml_value)?;

    validate_policy(&policy)?;

    let api_version = match policy.api_version {
        ApiVersion::DeadboltV1Alpha1 => "deadbolt.io/v1alpha1",
    };
    let kind = match policy.kind {
        AgentPolicyKind::AgentPolicy => "AgentPolicy",
    };
    let default_action = match &policy.spec.default_action {
        DefaultAction::Deny => "deny",
    };
    let mut body = format!(
        "# policy_api_version: {}\n# policy_kind: {}\n# policy_name: {}\n# policy_version: {}\n# policy_default_action: {default_action}\npackage deadbolt.authz\n\nimport rego.v1\n\ndefault allow := false\n",
        literal(api_version)?,
        literal(kind)?,
        literal(&policy.metadata.name)?,
        literal(&policy.metadata.version)?,
    );
    for (index, tool) in policy.spec.tools.iter().enumerate() {
        append_tool_rule(&mut body, index, tool)?;
    }
    if let Some(inline_rego) = policy.spec.inline_rego.as_deref()
        && !inline_rego.trim().is_empty()
    {
        body.push('\n');
        body.push_str(inline_rego.trim());
        body.push('\n');
    }

    let yaml_sha256 = hex::encode(Sha256::digest(yaml.as_bytes()));
    let rego_bundle_sha256 = hex::encode(Sha256::digest(body.as_bytes()));
    let output =
        format!("# yaml_sha256: {yaml_sha256}\n# rego_bundle_sha256: {rego_bundle_sha256}\n{body}");

    let mut engine = regorus::Engine::new();
    engine
        .add_policy("compiled_policy.rego".to_owned(), output.clone())
        .map_err(|error| CompilerError::InvalidRego(error.to_string()))?;

    Ok(output)
}

fn reject_commercial_fields(value: &serde_yaml::Value) -> Result<(), CompilerError> {
    let Some(root) = value.as_mapping() else {
        return Ok(());
    };
    let Some(spec) = root.get(serde_yaml::Value::String("spec".to_owned())) else {
        return Ok(());
    };
    let Some(spec) = spec.as_mapping() else {
        return Ok(());
    };
    let Some(tools) = spec.get(serde_yaml::Value::String("tools".to_owned())) else {
        return Ok(());
    };
    let Some(tools) = tools.as_sequence() else {
        return Ok(());
    };
    for tool in tools {
        if let Some(fields) = tool.as_mapping() {
            for field in COMMERCIAL_FIELDS {
                if fields.contains_key(serde_yaml::Value::String(field.to_owned())) {
                    return Err(CompilerError::CommercialFeatureRequired(field.to_owned()));
                }
            }
        }
    }
    Ok(())
}

fn validate_policy(policy: &AgentPolicy) -> Result<(), CompilerError> {
    if let Some(version) = &policy.schema_version
        && version != "0.1.0"
    {
        return Err(CompilerError::InvalidPolicy(format!(
            "unsupported schemaVersion {version:?}; expected \"0.1.0\""
        )));
    }
    if policy.metadata.name.trim().is_empty() {
        return Err(CompilerError::InvalidPolicy(
            "metadata.name must not be empty".to_owned(),
        ));
    }
    if policy.metadata.version.trim().is_empty() {
        return Err(CompilerError::InvalidPolicy(
            "metadata.version must not be empty".to_owned(),
        ));
    }
    for (tool_index, tool) in policy.spec.tools.iter().enumerate() {
        if tool.name.trim().is_empty() {
            return Err(CompilerError::InvalidPolicy(format!(
                "tools[{tool_index}].name must not be empty"
            )));
        }
        match (&tool.protocol, &tool.http_rules) {
            (Protocol::Http, None) => {
                return Err(CompilerError::InvalidPolicy(format!(
                    "tools[{tool_index}] uses protocol http but has no httpRules"
                )));
            }
            (Protocol::Mcp, Some(_)) => {
                return Err(CompilerError::InvalidPolicy(format!(
                    "tools[{tool_index}] uses protocol mcp and cannot have httpRules"
                )));
            }
            _ => {}
        }
        if let Some(http_rules) = &tool.http_rules {
            Regex::new(&http_rules.url_pattern).map_err(|source| CompilerError::InvalidRegex {
                field: format!("tools[{tool_index}].httpRules.urlPattern"),
                source,
            })?;
            if http_rules.methods.is_empty() {
                return Err(CompilerError::InvalidPolicy(format!(
                    "tools[{tool_index}].httpRules.methods must not be empty"
                )));
            }
        }
        for (argument, constraint) in &tool.argument_constraints {
            validate_argument_constraint(tool_index, argument, constraint)?;
        }
        if let Some(http_rules) = &tool.http_rules {
            for (argument, constraint) in &http_rules.argument_constraints {
                validate_argument_constraint(tool_index, argument, constraint)?;
            }
        }
    }
    Ok(())
}

fn validate_argument_constraint(
    tool_index: usize,
    argument: &str,
    constraint: &ArgumentConstraint,
) -> Result<(), CompilerError> {
    if !constraint_has_operator(constraint) {
        return Err(CompilerError::InvalidPolicy(format!(
            "tools[{tool_index}].argumentConstraints[{argument:?}] has no operator"
        )));
    }
    if let Some(pattern) = &constraint.regex {
        Regex::new(pattern).map_err(|source| CompilerError::InvalidRegex {
            field: format!("tools[{tool_index}].argumentConstraints[{argument:?}].regex"),
            source,
        })?;
    }
    Ok(())
}

fn constraint_has_operator(constraint: &ArgumentConstraint) -> bool {
    constraint.eq.is_some()
        || constraint.equals.is_some()
        || constraint.neq.is_some()
        || constraint.lte.is_some()
        || constraint.gte.is_some()
        || constraint.in_values.is_some()
        || constraint.regex.is_some()
        || constraint.not_contains.is_some()
        || constraint.prefix.is_some()
        || constraint.not_in_values.is_some()
        || constraint.min.is_some()
        || constraint.max.is_some()
        || constraint.path_roots.is_some()
        || constraint.domain_allowlist.is_some()
}

fn append_tool_rule(
    output: &mut String,
    index: usize,
    tool: &ToolPolicy,
) -> Result<(), CompilerError> {
    output.push_str(&format!(
        "\nallow if {{\n    input.protocol == {}\n",
        literal(match tool.protocol {
            Protocol::Mcp => "mcp",
            Protocol::Http => "http",
        },)?
    ));
    match (&tool.protocol, &tool.http_rules) {
        (Protocol::Mcp, _) => {
            output.push_str(&format!(
                "    input.action == {}\n",
                literal(&mcp_action(&tool.name))?
            ));
        }
        (Protocol::Http, Some(http_rules)) => {
            let methods = http_rules
                .methods
                .iter()
                .map(|method| literal(&method.to_ascii_lowercase()))
                .collect::<Result<Vec<_>, _>>()?
                .join(", ");
            output.push_str(&format!("    input.action in {{{methods}}}\n"));
            output.push_str(&format!(
                "    regex.match({}, input.resource)\n",
                literal(&http_rules.url_pattern)?
            ));
        }
        (Protocol::Http, None) => {
            return Err(CompilerError::InvalidPolicy(format!(
                "tools[{index}] uses protocol http but has no httpRules"
            )));
        }
    }
    for (argument, constraint) in &tool.argument_constraints {
        append_argument_constraints(output, argument, constraint)?;
    }
    if let Some(http_rules) = &tool.http_rules {
        for (argument, constraint) in &http_rules.argument_constraints {
            append_argument_constraints(output, argument, constraint)?;
        }
    }
    output.push_str("}\n");
    Ok(())
}

fn mcp_action(name: &str) -> String {
    let normalized = name.to_ascii_lowercase();
    match normalized.split(['_', '-', '.', ':']).next() {
        Some(candidate) => candidate.to_owned(),
        None => normalized,
    }
}

fn append_argument_constraints(
    output: &mut String,
    argument: &str,
    constraint: &ArgumentConstraint,
) -> Result<(), CompilerError> {
    let parameter = format!("input.parameters[{}]", literal(argument)?);
    output.push_str(&format!("    {parameter}\n"));
    if let Some(value) = &constraint.eq {
        output.push_str(&format!("    {parameter} == {}\n", literal(value)?));
    }
    if let Some(value) = &constraint.equals {
        output.push_str(&format!("    {parameter} == {}\n", literal(value)?));
    }
    if let Some(value) = &constraint.neq {
        output.push_str(&format!("    {parameter} != {}\n", literal(value)?));
    }
    if let Some(value) = &constraint.lte {
        output.push_str(&format!("    {parameter} <= {}\n", literal(value)?));
    }
    if let Some(value) = &constraint.gte {
        output.push_str(&format!("    {parameter} >= {}\n", literal(value)?));
    }
    if let Some(values) = &constraint.in_values {
        output.push_str(&format!("    {parameter} in {}\n", literal(values)?));
    }
    if let Some(pattern) = &constraint.regex {
        output.push_str(&format!(
            "    regex.match({}, {parameter})\n",
            literal(pattern)?
        ));
    }
    if let Some(value) = &constraint.not_contains {
        output.push_str(&format!(
            "    not contains({parameter}, {})\n",
            literal(value)?
        ));
    }
    if let Some(value) = &constraint.prefix {
        output.push_str(&format!(
            "    startswith({parameter}, {})\n",
            literal(value)?
        ));
    }
    if let Some(values) = &constraint.not_in_values {
        output.push_str(&format!("    not {parameter} in {}\n", literal(values)?));
    }
    if let Some(value) = &constraint.min {
        output.push_str(&format!("    {parameter} >= {}\n", literal(value)?));
    }
    if let Some(value) = &constraint.max {
        output.push_str(&format!("    {parameter} <= {}\n", literal(value)?));
    }
    if let Some(roots) = &constraint.path_roots {
        for root in roots {
            output.push_str(&format!(
                "    startswith({parameter}, {})\n",
                literal(root)?
            ));
        }
    }
    if let Some(domains) = &constraint.domain_allowlist {
        output.push_str(&format!("    {parameter} in {}\n", literal(domains)?));
    }
    Ok(())
}

fn literal<T: serde::Serialize + ?Sized>(value: &T) -> Result<String, CompilerError> {
    Ok(serde_json::to_string(value)?)
}

#[cfg(test)]
mod tests {
    use super::{CompilerError, compile_yaml};
    use sha2::{Digest, Sha256};

    const VALID_POLICY: &str = r#"
apiVersion: deadbolt.io/v1alpha1
kind: AgentPolicy
metadata:
  name: example
  version: "1"
spec:
  defaultAction: deny
  tools:
    - name: read_file
      protocol: mcp
      argumentConstraints:
        path:
          regex: "^safe/"
"#;

    #[test]
    fn compiles_policy_and_embeds_both_hashes() -> Result<(), Box<dyn std::error::Error>> {
        let rego = compile_yaml(VALID_POLICY)?;

        assert!(rego.starts_with("# yaml_sha256: "));
        assert!(rego.contains("# rego_bundle_sha256: "));
        assert!(rego.contains("# policy_api_version: \"deadbolt.io/v1alpha1\""));
        assert!(rego.contains("# policy_kind: \"AgentPolicy\""));
        assert!(rego.contains("# policy_name: \"example\""));
        assert!(rego.contains("# policy_version: \"1\""));
        assert!(rego.contains("# policy_default_action: deny"));
        assert!(rego.contains("package deadbolt.authz"));
        assert!(rego.contains("import rego.v1"));
        assert!(rego.contains("default allow := false"));
        assert!(rego.contains("input.action == \"read\""));
        let bundle_hash = rego
            .lines()
            .nth(1)
            .and_then(|line| line.strip_prefix("# rego_bundle_sha256: "))
            .ok_or("missing Rego bundle hash")?;
        let body = rego
            .splitn(3, '\n')
            .nth(2)
            .ok_or("missing generated Rego body")?;
        assert_eq!(bundle_hash, hex::encode(Sha256::digest(body.as_bytes())));
        Ok(())
    }

    #[test]
    fn identity_is_hashed_and_required_metadata_is_validated()
    -> Result<(), Box<dyn std::error::Error>> {
        let rego = compile_yaml(VALID_POLICY)?;
        let different_identity =
            compile_yaml(&VALID_POLICY.replace("name: example", "name: other"))?;
        assert_ne!(rego, different_identity);
        assert_ne!(
            rego.lines().nth(1),
            different_identity.lines().nth(1),
            "the generated bundle hash must cover policy identity"
        );

        for invalid in [
            VALID_POLICY.replace("name: example", "name: '   '"),
            VALID_POLICY.replace("version: \"1\"", "version: ''"),
        ] {
            assert!(matches!(
                compile_yaml(&invalid),
                Err(CompilerError::InvalidPolicy(_))
            ));
        }
        for invalid in [
            VALID_POLICY.replace("deadbolt.io/v1alpha1", "deadbolt.io/v2"),
            VALID_POLICY.replace("kind: AgentPolicy", "kind: Other"),
        ] {
            assert!(matches!(
                compile_yaml(&invalid),
                Err(CompilerError::Yaml(_))
            ));
        }
        Ok(())
    }

    #[test]
    fn accepts_utf8_bom_in_yaml() -> Result<(), Box<dyn std::error::Error>> {
        let yaml = format!("\u{feff}{VALID_POLICY}");

        assert!(compile_yaml(&yaml)?.contains("package deadbolt.authz"));
        Ok(())
    }

    #[test]
    fn validates_optional_policy_schema_version() -> Result<(), Box<dyn std::error::Error>> {
        assert!(compile_yaml(VALID_POLICY)?.contains("package deadbolt.authz"));
        let versioned = VALID_POLICY.replace(
            "apiVersion: deadbolt.io/v1alpha1",
            "schemaVersion: \"0.1.0\"\napiVersion: deadbolt.io/v1alpha1",
        );
        assert!(compile_yaml(&versioned)?.contains("package deadbolt.authz"));

        for version in ["9.9.9", "not-a-version", ""] {
            let invalid = VALID_POLICY.replace(
                "apiVersion: deadbolt.io/v1alpha1",
                &format!("schemaVersion: \"{version}\"\napiVersion: deadbolt.io/v1alpha1"),
            );
            assert!(matches!(
                compile_yaml(&invalid),
                Err(CompilerError::InvalidPolicy(_))
            ));
        }
        Ok(())
    }

    #[test]
    fn yaml_strings_cannot_inject_rego() -> Result<(), Box<dyn std::error::Error>> {
        let yaml = VALID_POLICY.replace("name: read_file", "name: 'read\"\\nallow if { true }'");
        let rego = compile_yaml(&yaml)?;

        assert!(!rego.contains("\nallow if { true }"));
        assert!(rego.contains("allow if { true }"));
        Ok(())
    }

    #[test]
    fn compiles_http_rules_and_argument_constraints() -> Result<(), Box<dyn std::error::Error>> {
        let yaml = r#"
apiVersion: deadbolt.io/v1alpha1
kind: AgentPolicy
metadata:
  name: web
  version: "1"
spec:
  defaultAction: deny
  tools:
    - name: service
      protocol: http
      httpRules:
        methods: [GET, POST]
        urlPattern: "^/safe/"
        argumentConstraints:
          account:
            in: [3, 5]
"#;

        let rego = compile_yaml(yaml)?;

        assert!(rego.contains("input.action in {\"get\", \"post\"}"));
        assert!(rego.contains("regex.match(\"^/safe/\", input.resource)"));
        assert!(rego.contains("input.parameters[\"account\"] in [3,5]"));
        Ok(())
    }

    #[test]
    fn compiles_not_contains_spellings() -> Result<(), Box<dyn std::error::Error>> {
        for spelling in ["not_contains", "notContains"] {
            let yaml = VALID_POLICY.replace(
                "          regex: \"^safe/\"",
                &format!("          {spelling}: \"forbidden\""),
            );

            let rego = compile_yaml(&yaml)?;

            assert!(rego.contains("not contains(input.parameters[\"path\"], \"forbidden\")"));
        }
        Ok(())
    }

    #[test]
    fn rejects_unknown_argument_constraint_fields() {
        let yaml = VALID_POLICY.replace(
            "          regex: \"^safe/\"",
            "          notContainz: \"forbidden\"",
        );

        assert!(matches!(compile_yaml(&yaml), Err(CompilerError::Yaml(_))));
    }

    #[test]
    fn rejects_unknown_fields() {
        let yaml = VALID_POLICY.replace("version: \"1\"", "version: \"1\"\n  unexpected: true");

        assert!(matches!(compile_yaml(&yaml), Err(CompilerError::Yaml(_))));
    }

    #[test]
    fn reports_commercial_features_explicitly() {
        let yaml = VALID_POLICY.replace("protocol: mcp", "protocol: mcp\n      sqlRules: []");

        assert!(matches!(
            compile_yaml(&yaml),
            Err(CompilerError::CommercialFeatureRequired(feature)) if feature == "sqlRules"
        ));
    }
}

# AgentPolicy YAML Reference

All supported policy files use `apiVersion: deadbolt.io/v1alpha1`,
`kind: AgentPolicy`, and `spec.defaultAction: deny`. The compiler defaults Rego
to `default allow := false`; unknown fields are rejected by
`#[serde(deny_unknown_fields)]`.

## Root schema

```yaml
apiVersion: deadbolt.io/v1alpha1
kind: AgentPolicy
metadata:
  name: example
  version: "1.0.0"
spec:
  defaultAction: deny
  inlineRego: ""
  tools: []
```

## ArgumentConstraint

Each tool argument constraint may contain:

- `equals` or `eq`
- `neq`
- `prefix`
- `regex`
- `in`
- `not_in` or `notIn`
- `not_contains` or `notContains`
- `min`
- `max`
- `path_roots` or `pathRoots`
- `domain_allowlist` or `domainAllowlist`

`path_roots` describes root prefixes for compiled Rego; it is not a complete OS
filesystem sandbox. Runtime canonical containment and symlinks are enforced
separately by MCP `allowed_roots`. `domain_allowlist` restricts an explicit
host/domain argument in the Rego constraint.

Unknown fields at the policy, spec, tool, HTTP rule, and argument-constraint
levels are rejected by `deny_unknown_fields`. `eq` and `equals` are aliases for
an exact match; `neq` rejects a matching value; `prefix` emits a Rego
`startswith` check; `regex` emits `regex.match`; `in` and `not_in`/`notIn`
test membership; `not_contains`/`notContains` rejects substrings; `min` and
`max` emit lower/upper numeric comparisons. `path_roots`/`pathRoots` emit
`startswith` checks only in the compiled Rego. Canonical containment and
symlink-safe filesystem checks for MCP arguments are separately provided by
the proxy's `allowed_roots` runtime configuration.

## Response, metadata, and circuit breakers

```yaml
spec:
  responseScanner:
    enabled: true
    action: redact_and_forward
  metadataHygiene:
    strict: true
  circuitBreaker:
    windowSeconds: 60
    maxCallsPerWindow: 120
    maxMutationsPerWindow: 30
    maxRequestBytes: 1048576
    maxResponseBytes: 1048576
    maxSessionEgressBytes: 10485760
    cooldownSeconds: 30
```

Supported response actions are `redact_and_forward`, `fail_closed_block`, and
`shadow`. Metadata hygiene removes unsafe hidden controls and prompt delimiters;
strict mode rejects or quarantines unsafe catalogs. Circuit breakers expose
`CIRCUIT_BREAKER_VELOCITY` and `CIRCUIT_BREAKER_VOLUME`.

The YAML sections are accepted by the AgentPolicy compiler; proxy runtime
settings are in TOML:

```toml
[response_scanner]
enabled = true
action = "redact_and_forward"

strict_metadata_hygiene = true
tool_name_allowlist = []
pinned_tool_names = []

[circuit_breaker]
window_seconds = 60
max_calls_per_window = 120
max_mutations_per_window = 30
max_request_bytes = 1048576
max_response_bytes = 1048576
max_session_egress_bytes = 10485760
cooldown_seconds = 30
```

Keep YAML and TOML values aligned. The AgentPolicy compiler does not copy YAML
response/metadata/circuit fields into proxy runtime state; the Rego evaluator
receives circuit configuration at `input.circuit_breaker` when constructed by
the CLI, while enforcement is driven by the core breakers and proxy hooks.

Response inspection redacts credentials and private-key material, removes
prompt-injection tags and hidden Unicode, and supports
`redact_and_forward`, `fail_closed_block`, or shadow. Metadata hygiene removes
hidden Unicode, HTML/XML comments, and prompt delimiters; it also normalizes
tool names for exact/NFKC collision checks and Levenshtein edit distance 1–2.

## Discovery, schema pinning, and replay protection

`deadbolt scan` creates a local inventory. MCP tool schemas can be pinned and
revalidated through `SessionHandoffToken`; changing a pinned tool input schema
can be rejected or quarantined.

Risk signals use a signed envelope containing canonical `request_digest`,
UTC `expires_at`, and a UUIDv4 `nonce`, plus optional `issued_at` and a trusted
key ID. Expired, malformed, tampered, unsigned-where-required, or replayed
envelopes are rejected. The replay nonce journal is file-locked and persistent
when `risk_signals.nonce_journal_path` is configured.

## Enforcement modes

`--mode enforce` fails closed. `--mode shadow` records and logs hypothetical
blocks/redactions without changing forwarding behavior.

Starter packs:

```sh
deadbolt init --pack default
deadbolt init --pack owasp-mcp-starter
deadbolt init --pack read-only-local
```

Each pack writes `deadbolt.policy.yaml` and `deadbolt.toml`, validates the
policy through the production compiler, and prints SHA-256 digests for each
generated file. Generation refuses existing files unless `--force` is set.

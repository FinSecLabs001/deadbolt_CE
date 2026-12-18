# Deadbolt Community Edition: Ground-Truth System Map

This map describes the Rust source and manifests in this repository at the
time of inspection. Paths and line numbers are repository-relative and refer
to the inspected source; they should be refreshed when the code changes.
Generated `target/` files are not part of the source inventory.

## Workspace and crate inventory

The root workspace (`Cargo.toml:1-9`) uses resolver 2, Rust edition 2024,
version 0.1.0, and contains five packages. Workspace dependency versions and
features are declared at `Cargo.toml:11-35`; there are no workspace feature
declarations or package feature sections. Workspace Clippy denies
`unwrap_used`, `expect_used`, and `panic` (`Cargo.toml:37-40`).

| Crate / manifest | Source inventory | Responsibility and entry points |
|---|---|---|
| `deadbolt` (`cli/Cargo.toml`) | `cli/src/main.rs`, `cli/src/config.rs` | Binary entry point `main` (`cli/src/main.rs:76`); private Clap commands are declared at `:22-73`. Config loading and conversion live in `config.rs`. |
| `deadbolt-core` (`crates/deadbolt-core/Cargo.toml`) | `src/audit.rs`, `broker.rs`, `control.rs`, `error.rs`, `file_paths.rs`, `intent.rs`, `lib.rs`, `lineage.rs`, `policy.rs`, `proxy.rs`, `quota.rs`, `telemetry.rs` | Shared policy evaluation, canonical intent, mutation, path validation, quota, secret brokering, lineage, and audit. `telemetry` is private; other modules are public from `lib.rs:1-10,12`. |
| `deadbolt-compiler` (`crates/deadbolt-compiler/Cargo.toml`) | `src/lib.rs` | YAML AgentPolicy schema and `compile_yaml`, which emits validated Rego. |
| `deadbolt-mcp` (`crates/deadbolt-mcp/Cargo.toml`) | `src/lib.rs`, `src/protocol.rs`, `src/proxy.rs`; `tests/stdio_proxy.rs` | MCP JSON-RPC protocol types and the stdio proxy. Public proxy entry points include `McpStdioProxy::run` and `run_with_io`. |
| `deadbolt-http` (`crates/deadbolt-http/Cargo.toml`) | `src/lib.rs`, `src/proxy.rs`; `tests/reverse_proxy.rs` | Axum HTTP reverse proxy and its configuration. Public entry points include `HttpReverseProxy::router`, `serve`, and `serve_with_shutdown`. |

Dependency roles from the manifests:

| Package | Direct dependencies (manifest groups) |
|---|---|
| `deadbolt-core` | async-trait, chrono, ed25519-dalek, hex, http, jsonschema, regorus, secrecy, serde, serde_json, sha2, sqlparser, thiserror, tokio, tracing; dev: tempfile |
| `deadbolt-compiler` | hex, regex, regorus, serde, serde_json, serde_yaml, sha2, thiserror |
| `deadbolt-mcp` | async-trait, chrono, deadbolt-core (path), hex, serde, serde_json, secrecy, sha2, tokio, uuid, zeroize; dev: ed25519-dalek, http, tempfile |
| `deadbolt-http` | async-trait, axum, chrono, deadbolt-core (path), hex, hyper, reqwest, secrecy, serde_json, sha2, tokio, tower, tracing, uuid; dev: ed25519-dalek, tempfile |
| `deadbolt` | clap, deadbolt-core/compiler/http/mcp (paths), ed25519-dalek, figment, hex, rand_core, reqwest, serde, thiserror, tokio, tracing, tracing-subscriber, uuid; dev: tempfile |

## Public modules, types, and entry points

### `deadbolt-core`

`crates/deadbolt-core/src/lib.rs:13-25` re-exports:
`AuditEntry`, `AuditSink`, `JsonlHashChainSink`, `verify_audit_log`,
`verify_audit_logs`; `EnvSecretBroker`, `SecretBroker`; `ControlPlaneClient`,
`Ed25519BundleVerifier`, `LocalStandaloneClient`, `SignedBundle`;
`DeadboltError`, `FilePathGuard`, `CanonicalIntent`; `HandoffVerifier`,
`LineageSession`, `NodeSigner`, `SessionHandoffToken`; `EnforcementMode`,
`PolicyDecision`, `PolicyEvaluator`, `RegoEvaluator`; `HttpMutationContext`,
`NoopRequestMutator`, `RequestMutator`; `QuotaManager`, `QuotaMode`,
`QuotaSession`; and aliases `AuditEvent` and `CoreError`.

| Module | Public surface (declaration / entry point lines) |
|---|---|
| `audit` | `AuditEntry` (22), `AuditSink` (66), `JsonlHashChainSink` (76); `open` (179), `record_hashed` (244), `verify_audit_log` (401), `verify_audit_logs` (411). |
| `broker` | `SecretBroker` (7), `EnvSecretBroker` (12), `EnvSecretBroker::new` (17). |
| `control` | `SignedBundle` (8), `ControlPlaneClient` (14), `LocalStandaloneClient` (19), `Ed25519BundleVerifier` (29); constructors / verification at 34, 38. |
| `error` | `DeadboltError` (4), `is_fail_closed` (38). |
| `file_paths` | `FilePathGuard` (7), `new` (13), `validate_arguments` (26). |
| `intent` | `CanonicalIntent` (10), `shadow_telemetry` (25), `shadow_telemetry_with_allowlist` (30), `canonicalize` (45). |
| `lineage` | `NodeSigner` (19), `LineageSession` (25), `SessionHandoffToken` (172), `HandoffVerifier` (224); methods at 33, 59, 63, 67, 107, 129, 201, 232, 260. |
| `policy` | `EnforcementMode` (17), `PolicyDecision` (23), `PolicyEvaluator` (49), `RegoEvaluator` (67); `metadata` (31), `new` (73). |
| `proxy` | `HttpMutationContext` (7), `RequestMutator` (18), `NoopRequestMutator` (53). |
| `quota` | `QuotaMode` (24), `QuotaManager` (29), `QuotaSession` (304); methods at 61, 65, 98, 110, 131, 157, 164, 310. |
| `telemetry` | Private module; SQL telemetry extraction is used by shadow telemetry. |

### Other crates

| Crate | Public surface |
|---|---|
| `deadbolt-compiler` | In `crates/deadbolt-compiler/src/lib.rs`: `CompilerError` (12); `AgentPolicy` (33), `ApiVersion` (43), `AgentPolicyKind` (50), `PolicyMetadata` (56), `PolicySpec` (63), `DefaultAction` (73), `ToolPolicy` (79), `Protocol` (90), `HttpRules` (97), `ArgumentConstraint` (107); `compile_yaml` (124). |
| `deadbolt-mcp` | `crates/deadbolt-mcp/src/lib.rs:1-8` exposes `protocol`, `proxy`, and re-exports protocol types plus `McpStdioProxy`. `protocol.rs`: `JsonRpcRequest` (6), `JsonRpcResponse` (17), `JsonRpcError` (28), `ToolsCallParams` (37), `ResourceReadParams` (47), `McpOperation` (52); `validate` (60), `operation` (75), `JsonRpcResponse::error` (107). `proxy.rs`: `McpStdioProxy` (87); `new` (104), builders at 131, 138, 143, 148, 153, 158, 164; `run` (173), `run_with_io` (178). |
| `deadbolt-http` | `crates/deadbolt-http/src/lib.rs:1-3` exposes `proxy` and re-exports `SecretHeaderMapping`, `HttpProxyConfig`, `HttpReverseProxy`. `proxy.rs`: types at 33, 70, 116; `SecretHeaderMapping::new` (40); `HttpReverseProxy::new` (140), builders at 159, 164, 169, 174; `router` (179), `serve` (193), `serve_with_shutdown` (197). |
| CLI `deadbolt` | Binary `main` at `cli/src/main.rs:76`; command schema is private (`:22-73`). Config types `ConfigError` (cli/src/config.rs:23), `ConfigEnforcementMode` (32), `AppConfig` (49), `NodeIdentityConfig` (72), `HttpProxySettings` (95); `node_signer` (107), `load` (170), `http_proxy_config` (211). |

## Latest merged change: policy rule IDs in the audit chain

`HEAD` is merge commit `783fcd8` (`feat(audit): record rule_id in the audit
log, inside the hash chain`). It adds the optional policy rule identifier to
the persisted audit record and SHA-256 input, and passes policy rule IDs from
both proxy decision paths:

| Changed file | Change and current source locations |
|---|---|
| `crates/deadbolt-core/src/audit.rs` | `AuditEntry.rule_id: Option<String>` at `:33`; optional persisted `AuditLogLine.rule_id` at `:110`; optional `HashMaterial.rule_id` at `:150`; entry-to-line copy at `:343`; verifier/hash reconstruction at `:646`. Regression tests cover mixed legacy/new records at `:871-910` and rule-ID tampering at `:912-946`. |
| `crates/deadbolt-core/src/lineage.rs` | Lifecycle audit entries initialize `rule_id` to `None` at `:148-168`; they are not policy decisions. |
| `crates/deadbolt-http/src/proxy.rs` | Policy/canonicalization failures, allow, deny, and shadow-deny pass an identifier into `record_audit` at `:374-457`; post-policy secret/mutation failures pass `None` at `:473-557`; the builder stores it in `AuditEntry` at `:674-701`. |
| `crates/deadbolt-http/tests/reverse_proxy.rs` | `forwards_get_with_secret_and_blocks_delete` reads the persisted audit file, correlates the DELETE by request ID, asserts its deny decision and `default_deny` rule ID, and verifies the chain at `:404-518`. |
| `crates/deadbolt-mcp/src/proxy.rs` | Allow/shadow-deny and policy-deny branches pass the decision's ID at `:726-775`; passthrough/invalid records use `None` at `:547-548,670-671`; `audit_entry` stores the optional ID at `:818-845`. |
| `crates/deadbolt-mcp/tests/stdio_proxy.rs` | `allowed_tool_reaches_child_and_denied_tool_is_blocked` reads the audit file and checks deny/allow rule IDs before production verification at `:516-631`. |

`None` is omitted from JSONL and from `HashMaterial`, retaining the serialized
shape and hash input for legacy records that predate `rule_id`. Present values
are serialized in the same field order in the persisted line and hash
material, so changing or removing a rule ID invalidates that entry's hash.
The field remains optional for lifecycle events, passthrough/invalid requests,
and failures that do not originate from a policy rule.

## CLI commands and policy compilation

`cli/src/main.rs:76-103` dispatches the private CLI commands:

| Command | Runtime behavior |
|---|---|
| `policy compile --in <path> --out <path>` | Reads YAML, calls `deadbolt_compiler::compile_yaml`, writes generated Rego (`main.rs:35-66,101-112`). |
| `wrap-mcp --config <path> <command...>` | Loads config, policy text, evaluator, audit sink, quota, signer, and secret broker; configures and runs `McpStdioProxy` (`main.rs:113-143`). |
| `proxy-http --config <path>` | Builds corresponding HTTP dependencies and runs `HttpReverseProxy` (`main.rs:144-164`). |
| `verify-audit [files...]` / legacy `--file` | Calls `verify_audit_logs` (`main.rs:165-188`). |
| `--license` | Prints `NOTICE`; missing command is an error (`main.rs:76-103`). |

Compilation (`crates/deadbolt-compiler/src/lib.rs`) accepts a leading UTF-8
BOM, rejects selected commercial-only fields, deserializes with unknown-field
rejection, validates protocol/HTTP/argument constraints, emits default-deny
Rego, appends nonblank inline Rego, hashes the source YAML and generated Rego
body, and validates generated Rego with Regorus (`:124-158,161-225,261-356`).
The compiler's typed `AgentPolicy`/`PolicySpec` schema is the deserialized
representation; the inspected source does not define a separate policy AST
crate or AST type.
`DefaultAction` currently only has `Deny` (`:73-75`); `PolicySpec.default_action`
is not read when emitting the hardcoded `default allow := false` (`:136-140`).
MCP tool actions are normalized to their first component separated by `_`, `-`,
`.` or `:`; HTTP methods are lowercased (`:311-317`).

Proxy startup does not compile YAML: both proxy commands read the configured
policy file as text and create a `RegoEvaluator` (`cli/src/main.rs:119-123,
151-155`). The YAML compiler is a separate CLI operation.

## End-to-end data flow

### A. AgentPolicy YAML to generated `policy.rego`

```mermaid
flowchart TD
    A["deadbolt.policy.yaml"] --> B["deadbolt policy compile --in --out"]
    B --> C["compile_yaml: BOM handling and YAML parse"]
    C --> D["Commercial-field rejection and strict serde schema"]
    D --> E["Validate protocol, HTTP rules, constraints"]
    E --> F["Emit default-deny Rego and policy rules"]
    F --> G["Append nonblank inline_rego (if present)"]
    G --> H["SHA-256 source YAML and generated Rego body"]
    H --> I["Regorus syntax / policy validation"]
    I --> J["CLI writes output policy.rego"]
    D -->|error| X["CompilerError; no output policy"]
    E -->|error| X
    I -->|error| X
```

```mermaid
sequenceDiagram
    actor User
    participant CLI as deadbolt CLI
    participant Compiler as deadbolt-compiler
    participant Regorus
    participant Disk
    User->>CLI: policy compile --in deadbolt.policy.yaml --out policy.rego
    CLI->>Disk: read YAML
    Disk-->>CLI: source text
    CLI->>Compiler: compile_yaml(source)
    Compiler->>Compiler: parse, reject unsupported fields, deserialize, validate
    Compiler->>Compiler: generate deny-by-default Rego and append inline Rego
    Compiler->>Regorus: parse and validate generated policy
    Regorus-->>Compiler: valid / error
    Compiler-->>CLI: Rego text or CompilerError
    CLI->>Disk: write policy.rego
```

### B. MCP stdio request, authorization, child process, and audit

```mermaid
flowchart TD
    A["stdin JSONL"] --> B["Parse JSON-RPC / validate / session token handling"]
    B --> C{"Operation?"}
    C -->|pass-through| D["Audit passthrough; rule_id absent"]
    C -->|invalid / unsupported| E["Audit invalid or denied; rule_id absent unless categorized"]
    C -->|tool / resource| F["Quota, sanitize, file-path guard"]
    F --> G["Build and canonicalize CanonicalIntent"]
    G --> H["Rego PolicyEvaluator"]
    H --> I["Audit decision and optional rule_id to JSONL hash-chain sink"]
    I --> J{"Decision"}
    J -->|Deny| L["JSON-RPC error to caller; do not forward"]
    J -->|Allow / ShadowDeny| M["Mutate request; validate path again"]
    M --> N["Add lineage metadata, serialize and write to child stdin"]
    D --> N
    E --> L
    B -->|invalid token / parse error| L
    M -->|mutation or path error| L
    O["MCP child stdout"] --> P["Relay response / attach session metadata"]
    P --> Q["stdout JSONL"]
```

```mermaid
sequenceDiagram
    actor Client
    participant Proxy as McpStdioProxy
    participant Guard as Quota / path guard / evaluator
    participant Audit as JsonlHashChainSink
    participant Child as MCP child process
    Client->>Proxy: JSON-RPC line on stdin
    Proxy->>Proxy: Parse, validate, handle session metadata
    Proxy->>Guard: quota, sanitize, validate path, canonicalize intent
    Guard->>Guard: evaluate Rego policy
    Guard-->>Proxy: Allow, ShadowDeny, or Deny
    Proxy->>Audit: append decision and optional rule_id (before mutation/forward)
    alt Deny
        Proxy-->>Client: JSON-RPC error; child does not receive request
    else Allow or shadow behavior
        Proxy->>Proxy: mutate request and re-check path
        Proxy->>Child: serialize and write request to child stdin
        Child-->>Proxy: response on child stdout
        Proxy-->>Client: relay response with session metadata where enabled
    end
```

MCP starts/configures the child and relays its output in `proxy.rs:178-260`.
Input validation/session handling is at `:262-435`; operation dispatch and
authorization are at `:535-775`; mutation, lineage decoration, and forwarding
are at `:408-529`; response relay is at `:843-919`. Enforced denial audit is
performed before an error response and includes the policy rule ID
(`:738-775,818-845`); the decision string remains the stable category `"deny"`.
Allow and shadow-deny records also include their rule IDs before
mutation/forwarding (`:726-736`). The MCP-specific request guard is
filesystem-path validation; the inspected MCP flow does not run the HTTP
proxy's DNS/IP SSRF checks.

### C. HTTP request, SSRF/policy checks, upstream, and audit

```mermaid
flowchart TD
    A["Inbound HTTP request"] --> B["Axum catch-all handler"]
    B --> C["Session token / lineage and quota"]
    C --> D["Sanitize headers; bound and read body"]
    D --> E["Build CanonicalIntent"]
    E --> F["Canonicalize and evaluate Rego"]
    F --> G["Audit decision and optional rule_id to JSONL hash chain"]
    G --> H{"Decision"}
    H -->|enforced deny or evaluation failure| X["Reject; no upstream request"]
    H -->|allow / shadow| J["Resolve configured credentials"]
    J --> K["Resolve upstream addresses; reject restricted IPs unless allowlisted"]
    K --> L["Strip hop-by-hop and Deadbolt headers; mutate; add trusted lineage"]
    L --> M["reqwest sends request to checked upstream"]
    M --> N["Strip hop-by-hop response headers; return response"]
    J -->|secret error| X
    K -->|SSRF / DNS / client error| X
```

```mermaid
sequenceDiagram
    actor Client
    participant Proxy as Axum / HttpReverseProxy
    participant Policy as RegoEvaluator
    participant Audit as Audit sink
    participant Guard as DNS/IP checked client
    participant Upstream
    Client->>Proxy: HTTP request
    Proxy->>Proxy: validate session, quota, headers and bounded body
    Proxy->>Proxy: build and canonicalize intent
    Proxy->>Policy: evaluate intent
    Policy-->>Proxy: decision / error
    Proxy->>Audit: append decision and optional rule_id before forwarding
    alt Deny or policy/canonicalization failure
        Proxy-->>Client: rejection response
    else Allow or shadow decision
        Proxy->>Proxy: select credentials and prepare outbound headers
        Proxy->>Guard: resolve upstream and check each resolved address
        Guard-->>Proxy: checked client / error
        Proxy->>Upstream: reqwest request using checked client
        Upstream-->>Proxy: response
        Proxy-->>Client: filtered response
    end
```

The HTTP sequence is session/quota, sanitization/body, intent, canonicalization,
policy, and decision audit; SSRF resolution/checking occurs after policy and
decision audit (`crates/deadbolt-http/src/proxy.rs:220-457,605-647`). Outbound
header/secret/mutation preparation and forwarding follow (`:469-586`). **HTTP
CONNECT tunneling is not implemented**: the Axum catch-all processes requests
as ordinary HTTP and uses `reqwest::Client::request(...).send()`; there is no
raw TCP tunnel or upgrade implementation (`proxy.rs:179-191,310-588`).

### D. Audit JSONL SHA-256 chain verification

```mermaid
flowchart TD
    A["audit.jsonl file(s)"] --> B["verify_audit_log(s)"]
    B --> C["Read newline-terminated JSONL records"]
    C --> D["Parse AuditLogLine"]
    D --> E["Check node/session lineage and sequence"]
    E --> F["Check prev_hash against prior entry"]
    F --> G["Build HashMaterial from persisted fields"]
    G --> H["Recompute SHA-256 entry hash"]
    H --> I{"All lines / chains valid?"}
    I -->|yes| J["Verification success"]
    I -->|no| K["Verification error; CLI exits nonzero"]
```

```mermaid
sequenceDiagram
    actor User
    participant CLI as verify-audit
    participant Verifier as verify_audit_logs
    participant File as audit.jsonl
    participant Hash as SHA-256 verifier
    User->>CLI: verify-audit file.jsonl [other logs...]
    CLI->>Verifier: verify paths
    loop each record
        Verifier->>File: read complete newline-terminated JSONL record
        File-->>Verifier: serialized AuditLogLine
        Verifier->>Verifier: parse; check sequence, previous hash and lineage
        Verifier->>Hash: hash HashMaterial (excluding entry_hash)
        Hash-->>Verifier: recomputed entry hash
        Verifier->>Verifier: compare stored hash and update chain state
    end
    Verifier-->>CLI: valid or verification error
    CLI-->>User: exit 0 for valid; nonzero for invalid/missing/truncated
```

`JsonlHashChainSink::open` validates an existing log before deriving its next
sequence and previous-hash state (`crates/deadbolt-core/src/audit.rs:179-241`).
`record_hashed` appends and flushes (`:244-393`). Verification validates
newlines, JSON, sequence, previous hashes, node/session lineage, and recomputed
hashes (`:401-586`); hash material is assembled at `:138-171,635-663`. The
hash includes all persisted fields other than `entry_hash`, including
`prev_hash` and the optional `rule_id`. The `#[serde(default)]` and
`skip_serializing_if` attributes on the optional field allow old JSONL records
to deserialize and reproduce their original hash material without `rule_id`.

## Field-to-sink traceability

**Status meanings:** `WIRED` means populated and consumed or persisted;
`DROPPED / UNUSED` means input/metadata is absent downstream or has no
meaningful consumer; `HARDCODED DEFAULT` means a fixed value is used instead of
an input/configured value. Multiple statuses call out different sinks. Line
numbers below refer to source expressions, not generated artifacts.

### Policy decision and metadata

| Field | Populated | Consumed / persisted | Status |
|---|---|---|---|
| `PolicyDecision::Allow.rule_id` | `crates/deadbolt-core/src/policy.rs:150-152` | Metadata at `policy.rs:31-35`; MCP/HTTP decision branches at `crates/deadbolt-mcp/src/proxy.rs:726-730` and `crates/deadbolt-http/src/proxy.rs:430-440`; copied into both audit entries (`mcp/proxy.rs:818-845`, `http/proxy.rs:674-701`). | `WIRED` to metadata and audit |
| `PolicyDecision::Deny.reason` | `policy.rs:80-86,130-162` | Metadata `:36-39`; MCP response `crates/deadbolt-mcp/src/proxy.rs:738-775`; not in HTTP denial body or either audit entry. | `WIRED` to MCP/metadata; `DROPPED / UNUSED` in audit and HTTP body |
| `PolicyDecision::Deny.rule_id` | `policy.rs:80-86,130-162` | Metadata `:36-39`; MCP error details and HTTP denial response (`mcp/proxy.rs:738-775`; `http/proxy.rs:418-430,719-728`); copied into both audit entries. | `WIRED` to response, metadata, and audit |
| `PolicyDecision::ShadowDeny.reason` | `policy.rs:80-86` | Metadata `:40-45`; proxy branches at `mcp/proxy.rs:732-736` and `http/proxy.rs:445-457` do not put it in audit. | `WIRED` to metadata; `DROPPED / UNUSED` in audit |
| `PolicyDecision::ShadowDeny.rule_id` | `policy.rs:80-86` | Metadata `:40-45`; proxy branches at MCP `:732-736`, HTTP `:445-457`; copied into both audit entries. | `WIRED` to metadata and audit |
| Metadata `decision` | Fixed variant strings in `policy.rs:31-46` | Passed to request mutators by both proxies. | `WIRED`; `HARDCODED DEFAULT` strings are the decision representation |
| Metadata `rule_id` | Copied from decision in `policy.rs:31-46` | Mutators; enforced MCP denial details (`mcp/proxy.rs:738-775`); also copied into MCP/HTTP audit records. | `WIRED` |
| Metadata `request_id` | Copied from intent in `policy.rs:31-46` | Mutators; HTTP denial body at `http/proxy.rs:719-728`. | `WIRED` |
| Metadata `reason` | Copied for deny variants in `policy.rs:36-45` | Mutators and MCP denial response; not HTTP denial body or audit. | `WIRED`; `DROPPED / UNUSED` in HTTP body and audit |
| `jit_credentials` metadata | Added after allow in `policy.rs:164-187` | HTTP checks mutator credential behavior at `crates/deadbolt-http/src/proxy.rs:457-468`. | `WIRED`; not a `PolicyDecision` field |

### Compiler schema: `AgentPolicy`, `PolicySpec`, and `ToolPolicy`

| Field | Populated | Consumed / persisted | Status |
|---|---|---|---|
| `AgentPolicy.api_version` | YAML serde, schema `crates/deadbolt-compiler/src/lib.rs:33-41` | No later read found (`:124-158`). | `DROPPED / UNUSED` |
| `AgentPolicy.kind` | YAML serde, schema `:33-41` | No later read found. | `DROPPED / UNUSED` |
| `AgentPolicy.metadata.name` | YAML serde, `:56-60` | No later read found. | `DROPPED / UNUSED` |
| `AgentPolicy.metadata.version` | YAML serde, `:56-60` | No later read found. | `DROPPED / UNUSED` |
| `AgentPolicy.spec` | YAML serde, `:33-41` | Compiler `:124-158`. | `WIRED` |
| `PolicySpec.default_action` | YAML serde; enum defaults to `Deny` (`:63-75`) | Compiler emits fixed `default allow := false` at `:136-140`; the field is not read. | `HARDCODED DEFAULT`; field `DROPPED / UNUSED` |
| `PolicySpec.tools` | YAML serde, `:63-70` | Iterated for validation and generation (`:131-134,189-229,261-309`). | `WIRED` |
| `PolicySpec.inline_rego` | YAML serde, `:63-70` | Appended if present and nonblank (`:134-140`), then validated (`:150-158`). | `WIRED` |
| `ToolPolicy.name` | YAML serde, `:79-88` | Checked and emitted to MCP action (`:190-195,270-285,311-317`). | `WIRED` |
| `ToolPolicy.protocol` | YAML serde, `:79-95` | Protocol validation and rule generation (`:196-209,267-309`). | `WIRED` |
| `ToolPolicy.http_rules` | YAML serde, `:79-88` | Required/rejected by protocol and read during HTTP rule generation (`:196-209,279-291`). | `WIRED` |
| `ToolPolicy.argument_constraints` | YAML serde, `:79-88` | Validated and emitted (`:221-229,292-301`). | `WIRED` |
| `HttpRules.methods` | YAML serde, `:97-104` | Nonempty check, lowercase normalization, action set generation (`:214-219,279-286`). | `WIRED` |
| `HttpRules.url_pattern` | YAML serde, `:97-104` | Regex validation and Rego resource condition (`:210-213,287-290`). | `WIRED` |
| `HttpRules.argument_constraints` | YAML serde, `:97-104` | Validation and emitted conditions (`:227-229,299-301`). | `WIRED` |
| `ArgumentConstraint.eq` | YAML serde, `:107-121` | Operator detection and Rego condition (`:251-259,319-353`). | `WIRED` |
| `ArgumentConstraint.neq` | YAML serde, `:107-121` | Operator detection and Rego condition (`:251-259,319-353`). | `WIRED` |
| `ArgumentConstraint.lte` | YAML serde, `:107-121` | Operator detection and Rego condition (`:251-259,319-353`). | `WIRED` |
| `ArgumentConstraint.gte` | YAML serde, `:107-121` | Operator detection and Rego condition (`:251-259,319-353`). | `WIRED` |
| `ArgumentConstraint.in_values` | YAML serde, `:107-121` | Operator detection and Rego condition (`:251-259,319-353`). | `WIRED` |
| `ArgumentConstraint.regex` | YAML serde, `:107-121` | Regex validation and emitted condition (`:238-248,319-353`). | `WIRED` |
| `ArgumentConstraint.not_contains` | YAML serde, `:107-121` | Operator detection and emitted condition (`:251-259,319-353`). | `WIRED` |
| `Protocol::Mcp`, `Protocol::Http` | YAML enum, `:90-95` | Validation and generation (`:196-209,267-309`). | `WIRED` |
| `DefaultAction::Deny` | YAML enum, `:73-75` | Not subsequently read; Rego default is emitted independently (`:136-140`). | `HARDCODED DEFAULT`; enum value `DROPPED / UNUSED` |

`CompilerError` variants and source are at
`crates/deadbolt-compiler/src/lib.rs:12-30`; `ApiVersion`, `AgentPolicyKind`,
and `PolicyMetadata` declarations are at `:43-60`.

### Canonical intent and persisted audit record

| Field | Populated | Consumed / persisted | Status |
|---|---|---|---|
| `CanonicalIntent.request_id` | MCP `crates/deadbolt-mcp/src/proxy.rs:921-952`; HTTP `crates/deadbolt-http/src/proxy.rs:369-382` | Evaluator/metadata `crates/deadbolt-core/src/policy.rs:31-46,114-125`; audit builders in MCP `:818-845` and HTTP `:674-701`. | `WIRED` |
| `CanonicalIntent.timestamp` | Intent constructors above | Evaluator RFC3339 input (`policy.rs:114-125`) and audit builders. | `WIRED` |
| `CanonicalIntent.actor` | MCP intent helper `mcp/proxy.rs:921-952`; HTTP fixed `"http-client"` at `http/proxy.rs:369-382` | Evaluator and audit. | `WIRED`; HTTP actor is `HARDCODED DEFAULT` |
| `CanonicalIntent.protocol` | MCP/HTTP intent helpers | Evaluator and audit. | `WIRED` |
| `CanonicalIntent.tool_name` | MCP sets for tool calls (`mcp/proxy.rs:592-626`); HTTP sets `None` (`http/proxy.rs:369-382`) | Evaluator and audit. | `WIRED` when present; `None` is protocol-specific |
| `CanonicalIntent.action` | MCP derives method/action (`mcp/proxy.rs:592-626`); HTTP lowercases method (`http/proxy.rs:369-382`) | Evaluator and audit. | `WIRED` |
| `CanonicalIntent.resource` | MCP arguments/URI (`mcp/proxy.rs:592-626,955-977`); HTTP URI path (`http/proxy.rs:369-382`) | Canonicalization `crates/deadbolt-core/src/intent.rs:45-61`, policy and audit. | `WIRED` |
| `CanonicalIntent.parameters` | MCP request data (`mcp/proxy.rs:592-626`); HTTP body (`http/proxy.rs:369-382,748-760`) | Evaluator `policy.rs:114-125`; telemetry `intent.rs:30-42`. | `WIRED` |
| `CanonicalIntent.raw_context_hash` | MCP raw request and HTTP body hash (`mcp/proxy.rs:921-952`; `http/proxy.rs:369-382`) | Evaluator input `policy.rs:114-125`; no `AuditEntry` field. | `WIRED` to policy; `DROPPED / UNUSED` in audit |
| `AuditEntry.timestamp` | MCP `mcp/proxy.rs:818-845`; HTTP `http/proxy.rs:674-701` | Audit line and hash material (`crates/deadbolt-core/src/audit.rs:98-171,340-365,635-663`). | `WIRED` |
| `AuditEntry.request_id` | Both audit builders above | Persisted and hashed at audit locations above. | `WIRED` |
| `AuditEntry.actor` | Both audit builders | Persisted and hashed. | `WIRED` |
| `AuditEntry.protocol` | Both audit builders | Persisted and hashed. | `WIRED` |
| `AuditEntry.tool_name` | Both audit builders | Persisted and hashed. | `WIRED` |
| `AuditEntry.action` | Both audit builders | Persisted and hashed. | `WIRED` |
| `AuditEntry.resource` | Both audit builders | Persisted and hashed. | `WIRED` |
| `AuditEntry.decision` | Both audit builders; MCP denial path records the stable category `"deny"` (`mcp/proxy.rs:746-758`) | Persisted and hashed through `audit.rs:98-171,340-365,635-663`. | `WIRED`; rule ID is a separate field |
| `AuditEntry.shadow_telemetry` | Only in shadow mode: MCP `mcp/proxy.rs:831-834`; HTTP `http/proxy.rs:685-692`; generated by `core/src/intent.rs:25-42` | Persisted and hashed at `audit.rs:98-171,340-365,635-663`. | `WIRED` conditionally |
| `AuditEntry.node_id` | Initialized `None` by builders (`mcp/proxy.rs:835-845`; `http/proxy.rs:693-701`); populated by lineage when enabled (`core/src/lineage.rs:107-126`) | Validated, persisted, hashed (`audit.rs:261-365,588-663`). | `WIRED` conditionally |
| `AuditEntry.node_seq_num` | Same builders; lineage `lineage.rs:107-126` | Validated, persisted, hashed. | `WIRED` conditionally |
| `AuditEntry.node_prev_hash` | Same builders; lineage `lineage.rs:107-126` | Validated, persisted, hashed. | `WIRED` conditionally |
| `AuditEntry.agent_id` | Initialized `None`; lineage session may populate (`lineage.rs:107-126`) | Persisted/hashed (`audit.rs:261-365,588-663`). | `WIRED` conditionally |
| `AuditEntry.session_id` | Initialized `None`; lineage session may populate | Persisted/hashed and checked for continuity. | `WIRED` conditionally |
| `AuditEntry.session_seq` | Initialized `None`; lineage may populate | Persisted/hashed and checked for continuity. | `WIRED` conditionally |
| `AuditEntry.prev_session_hash` | Initialized `None`; lineage may populate | Persisted/hashed and checked for continuity. | `WIRED` conditionally |
| `AuditEntry.pid` | Initialized `None`; lineage may populate | Persisted/hashed. | `WIRED` conditionally |
| `AuditEntry.rule_id` | Optional field at `audit.rs:33`; populated from policy decisions in MCP `proxy.rs:726-775,818-845` and HTTP `proxy.rs:420-457,674-701`; lifecycle/non-policy events use `None`. | Optional `AuditLogLine` field (`audit.rs:110`), copied at `:343`, and included in `HashMaterial` and hash reconstruction (`:150,646`). | `WIRED`; omitted for `None`, included in the hash when present |
| `AuditEntry.reason` / `raw_context_hash` | Fields do not exist in `audit.rs:22-58`. | Not in JSONL/hash material. | Missing / `DROPPED / UNUSED` decision and intent metadata |

### Request and context structs

| Struct.field | Populated | Consumed / persisted | Status |
|---|---|---|---|
| `JsonRpcRequest.jsonrpc` | Deserialized from stdin in `crates/deadbolt-mcp/src/proxy.rs:262-276` | Protocol validation `protocol.rs:60-105`; forwarded unless transformed (`proxy.rs:408-435`). | `WIRED` |
| `JsonRpcRequest.method` | Same JSON-RPC parse | Validation and dispatch (`protocol.rs:60-105`); intent/forwarding. | `WIRED` |
| `JsonRpcRequest.id` | Same JSON-RPC parse | Response correlation, dispatch, forwarding. | `WIRED` |
| `JsonRpcRequest.params` | Same JSON-RPC parse | Parsed into operation-specific parameters and policy inputs. | `WIRED` |
| `JsonRpcResponse.jsonrpc` | Generated by protocol response constructors (`protocol.rs:107-117`) or relayed from child | Written to MCP stdout (`mcp/proxy.rs:777-815,843-919`). | `WIRED` |
| `JsonRpcResponse.id` | Error constructor / child response | Written to stdout for correlation. | `WIRED` |
| `JsonRpcResponse.result` | Child response | Relayed to stdout; session metadata may be attached. | `WIRED` |
| `JsonRpcResponse.error` | Proxy error constructor or child | Relayed/written to stdout. | `WIRED` |
| `JsonRpcError.code` | `JsonRpcResponse::error` (`protocol.rs:107-117`) | Written to stdout. | `WIRED` |
| `JsonRpcError.message` | Same constructor | Written to stdout. | `WIRED` |
| `JsonRpcError.data` | Same constructor, optional | Written to stdout; MCP denial details may include policy metadata (`mcp/proxy.rs:738-775`). | `WIRED` when present |
| `ToolsCallParams.name` | Deserialized from `params`; validation `protocol.rs:75-88` | Dispatch, intent, policy. | `WIRED` |
| `ToolsCallParams.arguments` | Deserialized from `params` | Sanitized, path-checked, policy-evaluated, mutated and forwarded (`mcp/proxy.rs:408-435`). | `WIRED` |
| `ToolsCallParams.meta` | Deserialized optional `_meta` | Session token extraction/handling (`mcp/proxy.rs:313-435`). | `WIRED` when present |
| `ResourceReadParams.uri` | Deserialized and validated (`protocol.rs:89-95`) | Intent construction (`mcp/proxy.rs:621-632`). | `WIRED` |
| `McpOperation` variant | `operation` maps request method/params (`protocol.rs:75-105`) | Dispatch (`mcp/proxy.rs:535-681`). | `WIRED` |
| `HttpMutationContext.method` | HTTP request context (`crates/deadbolt-http/src/proxy.rs:521-529`) | Passed to mutator; default implementation delegates without context (`crates/deadbolt-core/src/proxy.rs:35-45`). | `WIRED` to custom mutator; `DROPPED / UNUSED` by default mutator |
| `HttpMutationContext.target_url` | Same construction | Same mutator/default behavior. | `WIRED` to custom mutator; `DROPPED / UNUSED` by default mutator |
| `HttpMutationContext.body` | Same construction | Same mutator/default behavior. | `WIRED` to custom mutator; `DROPPED / UNUSED` by default mutator |
| `SecretHeaderMapping.secret_name` | CLI config conversion (`cli/src/config.rs:222-236`) | Secret resolution and outbound header construction (`crates/deadbolt-http/src/proxy.rs:476-510`). | `WIRED` |
| `SecretHeaderMapping.header_name` | Same conversion | Outbound header construction (`http/proxy.rs:476-510`). | `WIRED` |
| `SecretHeaderMapping.value_prefix` | Same conversion | Prepended to resolved secret for outbound header (`http/proxy.rs:476-510`). | `WIRED` |
| `HttpProxyConfig.upstream_url` | CLI config (`cli/src/config.rs:211-229`) | URL/client/request target (`http/proxy.rs:70-78,197-218,605-647`). | `WIRED` |
| `HttpProxyConfig.bind_address` | CLI config (`config.rs:211-229`) | Server bind (`http/proxy.rs:70-78,193-218`). | `WIRED` |
| `HttpProxyConfig.max_body_bytes` | CLI config (`config.rs:230-236`) | Request body limit (`http/proxy.rs:70-78,357-365`). | `WIRED` |
| `HttpProxyConfig.secret_header` | CLI config (`config.rs:222-236`) | Secret resolve/header path (`http/proxy.rs:476-510`). | `WIRED` |
| `HttpProxyConfig.allowed_private_hosts` | CLI config (`config.rs:230-236`) | DNS/IP checks (`http/proxy.rs:605-640`). | `WIRED` |

### CLI configuration and defaults

| Struct.field | Populated | Consumed / persisted | Status |
|---|---|---|---|
| `AppConfig.policy_path` | TOML/environment parsing and path resolution (`cli/src/config.rs:170-210`) | Read by both proxy commands (`cli/src/main.rs:119,151`). | `WIRED` |
| `AppConfig.audit_log_path` | Config resolution (`config.rs:170-210`) | Sink opened by both proxy commands (`main.rs:126,158`). | `WIRED` |
| `AppConfig.enforcement_mode` | Serde default `Enforce` (`config.rs:32-46,49-55`) | Converted and passed to evaluator (`main.rs:121-124,153-156`). | `WIRED`; `HARDCODED DEFAULT` |
| `AppConfig.allowed_env_prefixes` | Config parse (`config.rs:49-69`) | Validates names and creates brokers (`config.rs:244-277`; `main.rs:128,160`). | `WIRED` |
| `AppConfig.mcp_secret_names` | Config parse | Prefix validation and MCP proxy (`config.rs:252-263`; `main.rs:133-136`). | `WIRED` |
| `AppConfig.shadow_value_allowlist` | Config parse | JSON-pointer validation and both proxies (`config.rs:247-250`; `main.rs:140,162`). | `WIRED` |
| `AppConfig.allowed_roots` | Config parse | Resolves relative roots and supplies MCP path guard (`config.rs:194-198`; `main.rs:141`). | `WIRED` |
| `AppConfig.http_proxy` | Config parse | HTTP command requires/builds it (`config.rs:211-238`; `main.rs:149`). | `WIRED` |
| `AppConfig.control_plane_url` | Config parse and syntax validation (`config.rs:265-267`) | No use found in CLI commands (`main.rs:113-164`). | `DROPPED / UNUSED` after validation |
| `AppConfig.node` | Config parse | Node signer construction (`config.rs:107-168`). | `WIRED` |
| `NodeIdentityConfig.node_id` | Config or generated persistent ID (`config.rs:107-126`) | Used to construct `NodeSigner` (`:164-168`). | `WIRED`; generated if absent |
| `NodeIdentityConfig.signing_key_hex` | Config or generated/persisted (`config.rs:129-148`) | Decoded and used for signer (`:148-168`); Debug redacts (`:81-92`). | `WIRED`; generated if absent |
| `NodeIdentityConfig.trusted_node_public_keys` | Config parse | Decoded and passed to signer (`config.rs:149-168`). | `WIRED` |
| `HttpProxySettings.bind_address` | Config (`config.rs:95-105`) | Parsed and copied to HTTP config (`:211-229`); bound by server. | `WIRED` |
| `HttpProxySettings.upstream_url` | Config (`:95-105`) | Parsed and copied (`:211-229`); used by proxy. | `WIRED` |
| `HttpProxySettings.max_body_bytes` | Config (`:95-105`) | Copied (`:230-236`), enforced (`http/proxy.rs:357-365`). | `WIRED` |
| `HttpProxySettings.upstream_secret_name` | Config (`:95-105`) | Mapped to secret header (`config.rs:222-236`), resolved (`http/proxy.rs:476-510`). | `WIRED` |
| `HttpProxySettings.outbound_secret_header` | Config (`:95-105`) | Mapped and used for header insertion (`config.rs:222-236`; `http/proxy.rs:476-510`). | `WIRED` |
| `HttpProxySettings.outbound_secret_prefix` | Config (`:95-105`) | Mapped and prepended to secret (`config.rs:222-236`; `http/proxy.rs:476-510`). | `WIRED` |
| `HttpProxySettings.allowed_private_hosts` | Config (`:95-105`) | Copied and used by checked-client allowlist (`config.rs:230-236`; `http/proxy.rs:605-640`). | `WIRED` |

## Fail-closed and silent-drop audit

The following are source occurrences that can discard a result, select a
fallback, or omit error/audit detail. This is not a claim that each is an
authorization bypass. In the reviewed enforcement paths, policy evaluation
failures, canonicalization failures, secret-resolution failures, quota/path
failures, and audit write/flush failures reject or propagate rather than
forwarding a request. `DeadboltError::is_fail_closed()` returns true
(`crates/deadbolt-core/src/error.rs:4-39`), but concrete proxy effects still
depend on each call site.

| Location | Behavior | Security / audit consequence |
|---|---|---|
| `crates/deadbolt-core/src/telemetry.rs:141` | `let _ = statement.visit(&mut visitor)` discards SQL telemetry visitor result. | May leave shadow telemetry incomplete; policy and audit append are separate. |
| `cli/src/config.rs:244` | `let _ = broker` keeps/drops an already-created broker after validation. | Not an ignored construction error; broker construction errors propagate. |
| `cli/src/config.rs:343` | Non-Unix `let _ = private` suppresses unused-variable warning in Unix-only permission branch. | Secret file permissions are not explicitly enforced through this branch on non-Unix. |
| `crates/deadbolt-mcp/src/proxy.rs:202` | Missing child working directory falls back with `unwrap_or_else` to current directory. | Explicit fallback, not a swallowed error; path roots then derive from configured roots/current directory (`:203-211`). |
| `mcp/src/proxy.rs:351` | Malformed session-token parse takes an error branch. | Returns a protocol error and does not process/forward that request. |
| `crates/deadbolt-http/src/proxy.rs:239-241` | Header/string/token parse errors become `None`. | Invalid token is rejected with 401; error detail is collapsed, not accepted. |
| `http/src/proxy.rs:357` | Body read failure maps to payload-too-large response. | Request is not forwarded. |
| `http/src/proxy.rs:383` | Canonicalization error detail is not returned to client. | Denial audit is attempted and request rejected (`:374-396`). |
| `http/src/proxy.rs:403` | Policy evaluator error detail is not returned. | Denial audit is attempted and request rejected (`:399-416`). |
| `http/src/proxy.rs:486` | Secret-resolution error detail is collapsed. | `secret_resolution_failed` audit is attempted; request rejected (`:473-499`). |
| `http/src/proxy.rs:634` | Unparseable allowlist entries do not match an IP. | Does not authorize the IP; malformed configuration can fail to grant the requested exception. |
| `http/src/proxy.rs:754` | Invalid `Content-Length` is omitted from copied header values. | Body is separately bounded; malformed value is normalized rather than rejected. |
| `http/src/proxy.rs:786,788` | Invalid hop-by-hop header tokens are omitted while parsing. | May fail to strip an additionally nominated header; hardening / malformed-input behavior needs a deliberate contract. |
| `cli/src/main.rs:200` | Invalid `RUST_LOG`/`EnvFilter` falls back to `"info"`. | Logging configuration fallback only; no authorization effect. |
| `http/src/proxy.rs:558-586` | Upstream send/response failures return errors after the decision audit. | No separate audit entry for the upstream-stage failure; decision record remains, but failure details are absent from JSONL. |
| `http/src/proxy.rs:473-529` | Some credential/header/mutation errors are returned with collapsed client details. | For the cited secret-resolution branch, an audit attempt exists; other outbound-header/mutator failures should be checked against audit completeness requirements. |

No production `.unwrap()` or `unwrap_or_default()` was found. The only
production `unwrap_or_else` found is the MCP working-directory fallback above.
Ignored values in tests are separate: HTTP test shutdown signal results are
ignored at `crates/deadbolt-http/tests/reverse_proxy.rs:198,249,261,307-309,
422,472,533,629`; underscore-bound quota sessions retain lifetimes in
`crates/deadbolt-mcp/tests/stdio_proxy.rs:361-363` and
`crates/deadbolt-core/src/lineage.rs:423`. These are test cleanup/lifetime
patterns, not production proxy decisions.

Other verified boundaries:

- The audit sink validates existing logs on open; append/flush errors propagate
  and poison the sink (`audit.rs:179-241,261-393`).
- HTTP audits its policy decision before SSRF address resolution
  (`http/proxy.rs:374-457,605-647`). A request rejected by later upstream
  checks therefore has a decision record, but not necessarily a distinct
  SSRF/upstream failure record.
- MCP audits the authorization decision before mutation and child forwarding.
  Mutation/path-check failures stop forwarding, but the prior decision entry
  remains (`mcp/proxy.rs:408-435,682-775`).
- HTTP does not implement CONNECT tunneling (`http/proxy.rs:179-191,310-588`).

## Cross-crate integration-test coverage and known boundary

`crates/deadbolt-mcp/tests/stdio_proxy.rs` covers session migration and response
metadata, notifications, quota-before-spawn, startup verifier gating,
environment clearing, allow/deny forwarding, mutation and mutation failure,
and sanitization success/failure (approximately `:175-719` and `:720-`).
The allow/deny test reads persisted records and checks the denied and allowed
rule IDs at `:601-631`; it runs `verify_audit_log` on the same file.
`crates/deadbolt-http/tests/reverse_proxy.rs` covers migration, private-target
and quota behavior, secret forwarding/DELETE denial, shadow mutation/failure,
and header sanitization/telemetry (approximately `:161-615` and `:616-`).
The GET/DELETE test checks the on-disk denial's `default_deny` rule ID and
verifies that file at `:502-518`.
Compiler unit tests cover hashes, BOM, literal serialization, HTTP constraints,
unknown fields, and commercial feature rejection (`compiler/src/lib.rs:360-456`);
MCP protocol and audit have their own crate/module tests.

These are not a single CLI-to-compiler-to-proxy end-to-end test. The inspected
sources do not establish that one test compiles a real YAML file, launches the
configured proxy path, reads its real JSONL audit file back from disk, and
asserts every security-relevant field. That integration test is a remediation
item in `INTERNAL_AUDIT_TODO.md`.

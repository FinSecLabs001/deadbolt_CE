# Deadbolt Community Edition: Ground-Truth System Map

This map describes the Rust source and manifests in this repository at the
time of inspection. Paths and line numbers are repository-relative and refer
to the inspected source; they should be refreshed when the code changes.
Generated `target/` files are not part of the source inventory.

## Workspace and crate inventory

The root workspace (`Cargo.toml:1-9`) uses resolver 2, Rust edition 2024,
version 0.1.0, and contains five packages. Workspace dependency versions and
features are declared at `Cargo.toml:11-36`; there are no workspace feature
declarations or package feature sections. Workspace Clippy denies
`unwrap_used`, `expect_used`, and `panic` (`Cargo.toml:37-40`).

| Crate / manifest | Source inventory | Responsibility and entry points |
|---|---|---|
| `deadbolt` (`cli/Cargo.toml`) | `cli/src/main.rs`, `cli/src/config.rs`, `cli/src/packs.rs`, `cli/tests/audit_pipeline.rs`, `cli/tests/scan.rs`, `cli/tests/release_workflow.rs` | CLI, starter packs, read-only inventory, audit verification, and disk-backed integration tests. |
| `deadbolt-core` (`crates/deadbolt-core/Cargo.toml`) | `src/audit.rs`, `broker.rs`, `circuit_breaker.rs`, `control.rs`, `discovery.rs`, `error.rs`, `file_paths.rs`, `intent.rs`, `lib.rs`, `lineage.rs`, `policy.rs`, `proxy.rs`, `quota.rs`, `response_scanner.rs`, `risk_signals.rs`, `telemetry.rs`, `tool_hygiene.rs` | Shared discovery, policy evaluation, canonical intent, mutation, path validation, quota, response/metadata scanners, circuit breakers, secret brokering, lineage, and audit. `telemetry` is private; discovery is public. |
| `deadbolt-compiler` (`crates/deadbolt-compiler/Cargo.toml`) | `src/lib.rs` | YAML AgentPolicy schema and `compile_yaml`, which emits validated Rego. |
| `deadbolt-mcp` (`crates/deadbolt-mcp/Cargo.toml`) | `src/lib.rs`, `src/protocol.rs`, `src/proxy.rs`; `tests/stdio_proxy.rs` | MCP JSON-RPC protocol types and the stdio proxy. Public proxy entry points include `McpStdioProxy::run` and `run_with_io`. |
| `deadbolt-http` (`crates/deadbolt-http/Cargo.toml`) | `src/lib.rs`, `src/proxy.rs`; `tests/reverse_proxy.rs` | Axum HTTP reverse proxy and its configuration. Public entry points include `HttpReverseProxy::router`, `serve`, and `serve_with_shutdown`. |

Dependency roles from the manifests:

| Package | Direct dependencies (manifest groups) |
|---|---|
| `deadbolt-core` | async-trait, chrono, ed25519-dalek, hex, http, jsonschema, regorus, secrecy, serde, serde_json, sha2, sqlparser, thiserror, tokio, tracing; dev: tempfile |
| `deadbolt-compiler` | hex, regex, regorus, serde, serde_json, serde_yaml, sha2, thiserror |
| `deadbolt-mcp` | async-trait, chrono, deadbolt-core (path), hex, serde, serde_json, secrecy, sha2, tokio, uuid, zeroize; dev: ed25519-dalek, http, tempfile |
| `deadbolt-http` | async-trait, axum, chrono, deadbolt-core (path), futures-util, hex, hyper, reqwest, secrecy, serde_json, sha2, tokio, tower, tracing, uuid; dev: ed25519-dalek, tempfile |
| `deadbolt` | clap, deadbolt-core/compiler/http/mcp (paths), ed25519-dalek, figment, hex, rand_core, reqwest, serde, thiserror, tokio, tracing, tracing-subscriber, uuid; dev: async-trait, axum, chrono, secrecy, serde_json, serde_yaml, sha2, tempfile, tower |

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
| `discovery` | `ScanPaths` (21), `scan` (47), `sign_inventory` (445), `draft_policy` (468), `verify_inventory` (492). |
| `error` | `DeadboltError` (4), `is_fail_closed` (38). |
| `file_paths` | `FilePathGuard` (7), `new` (13), `validate_arguments` (26). |
| `intent` | `CanonicalIntent` (10), `shadow_telemetry` (25), `shadow_telemetry_with_allowlist` (30), `canonicalize` (45). |
| `lineage` | `NodeSigner` (19), including read-only `for_inventory` and `sign_inventory` (60, 80); session handoff and lineage operations remain separate. |
| `policy` | `EnforcementMode` (17), `PolicyDecision` (23), `PolicyEvaluator` (49), `RegoEvaluator` (67); `metadata` (31), `new` (73). |
| `proxy` | `HttpMutationContext` (7), `RequestMutator` (18), `NoopRequestMutator` (53). |
| `quota` | `QuotaMode` (24), `QuotaManager` (29), `QuotaSession` (304); methods at 61, 65, 98, 110, 131, 157, 164, 310. |
| `telemetry` | Private module; SQL telemetry extraction is used by shadow telemetry. |

### Other crates

| Crate | Public surface |
|---|---|
| `deadbolt-compiler` | In `crates/deadbolt-compiler/src/lib.rs`: `CompilerError` (12); `AgentPolicy` (33), `ApiVersion` (43), `AgentPolicyKind` (50), `PolicyMetadata` (56), `PolicySpec` (63), `DefaultAction` (73), `ToolPolicy` (79), `Protocol` (90), `HttpRules` (97), `ArgumentConstraint` (107); `compile_yaml` (124). |
| `deadbolt-mcp` | `crates/deadbolt-mcp/src/lib.rs:1-8` exposes `protocol`, `proxy`, and `McpStdioProxy`. `proxy.rs` includes risk verifier builder at `:197`, ingress verification at `:212`, and launcher resolution at `:1220-1557`. |
| `deadbolt-http` | `crates/deadbolt-http/src/lib.rs:1-3` exposes the proxy types. `HttpReverseProxy::with_risk_signal_verifier` is at `proxy.rs:187`; envelope extraction, verification, and header removal are at `:402-451`. |
| CLI `deadbolt` | Binary `main` at `cli/src/main.rs:97`; config types include `AppConfig` (`cli/src/config.rs:52`), `RiskSignalSettings` (`:81`), `risk_signal_verifier` (`:153`), and required-mode lookup (`:185`). Both proxy commands pass the configured verifier (`cli/src/main.rs:170,198`). |

## Latest merged change: policy rule IDs in the audit chain

`HEAD` is merge commit `783fcd8` (`feat(audit): record rule_id in the audit
log, inside the hash chain`). It adds the optional policy rule identifier to
the persisted audit record and SHA-256 input, and passes policy rule IDs from
both proxy decision paths:

| Changed file | Change and current source locations |
|---|---|
| `crates/deadbolt-core/src/audit.rs` | Optional `AuditEntry` policy, schema, request-digest, MCP launch-resolution and risk-signal provenance fields are mirrored in `AuditLogLine` and `HashMaterial`; absent optional fields preserve legacy JSONL hashes. |
| `crates/deadbolt-core/src/lineage.rs` | Lifecycle audit entries set `schema_version` to `"0.1.0"` and initialize `reason` and `raw_context_hash` to `None` at `:172-185`; lifecycle events are not policy decisions or intent records. |
| `crates/deadbolt-http/src/proxy.rs` | HTTP verifies optional risk headers before Rego, stores only verified provenance, and never forwards the risk envelope. |
| `crates/deadbolt-http/tests/reverse_proxy.rs` | Disk-backed proxy tests cover valid, absent, expired, tampered, and replayed envelopes, Rego outcomes, and production chain verification. |
| `crates/deadbolt-mcp/src/proxy.rs` | MCP verifies risk metadata before mutation/evaluation, removes it before forwarding, and resolves supported interpreter/package launch targets before spawn. Enforce rejects unresolved targets; Shadow records safe metadata without raw CLI arguments. |
| `crates/deadbolt-mcp/tests/stdio_proxy.rs` | Disk-backed tests cover pinned target/lockfile hashes, floating `@latest` rejection, Shadow redaction, tamper detection, and signed/invalid/replayed risk inputs. |

Optional `None` fields are omitted from JSONL and `HashMaterial`, preserving
the serialized shape and original hash input for unversioned legacy `v0.1.0`
records. A missing schema version is accepted as legacy; newly produced
records carry `"0.1.0"`, and unsupported versions are rejected by the writer
and verifier. Present optional fields are serialized in deterministic order in
both the persisted line and hash material, so changing them invalidates the
entry hash.
The field remains optional for lifecycle events, passthrough/invalid requests,
and ordinary non-policy events. HTTP failures after policy evaluation use
separate, constant rejection categories for `rule_id` and `reason`; failures
while streaming an upstream response are audited before the body error is
surfaced. They never store dynamic error strings, credential values, response
bodies, or raw headers.
MCP launch target, package/lockfile hashes, resolution status, executable
basename, and argument count are hash protected; raw arguments are never
persisted. Risk-signal values and signatures are not copied into audit records;
only status, trusted key ID, and a digest of the signed envelope are stored.

## CLI commands and policy compilation

`cli/src/main.rs:122-258` dispatches the private CLI commands:

| Command | Runtime behavior |
|---|---|
| `init --pack <name> [--out <dir>] [--force]` | Generates `deadbolt.policy.yaml` and `deadbolt.toml` for `default`, `owasp-mcp-starter`, or `read-only-local`; validates YAML, refuses overwrite, stages files, and prints SHA-256 digests. |
| `policy compile --in <path> --out <path>` | Reads YAML, calls `deadbolt_compiler::compile_yaml`, writes generated Rego (`main.rs:124-132`). |
| `wrap-mcp --config <path> <command...>` | Loads config, policy text, evaluator, audit sink, quota, signer, and secret broker; configures and runs `McpStdioProxy` (`main.rs:133-170`). |
| `proxy-http --config <path>` | Builds corresponding HTTP dependencies and runs `HttpReverseProxy` (`main.rs:171-195`). |
| `verify-audit [files...]` / legacy `--file` | Calls `verify_audit_logs` (`main.rs:196-210`). |
| `scan [--out <path>] [--sign-config <path>] [--draft-policy <path>] [--proc-root <path>]` | Read-only local inventory; writes JSONL to stdout unless an output file is requested. Drafts are never applied. |
| `verify-scan --file <path> --public-key <hex>` | Verifies the complete signed inventory against a separately trusted Ed25519 public key. |
| `--license` | Prints `NOTICE`; missing command is an error (`main.rs:97-123`). |

Standalone Community Edition configuration rejects any set `control_plane_url`
with a `ConfigError`; it is not silently accepted as a telemetry/control-plane
integration (`cli/src/config.rs:274-280`).

## Per-session circuit breakers

The core `CircuitBreaker` maintains thread-safe sliding call and mutation
windows plus cumulative session egress bytes. It uses explicit session IDs
when available and otherwise uses a process-scoped fallback. Configurable
thresholds cover calls, mutations, request/response payload sizes, session
egress, window duration, and cooldown duration. MCP and HTTP proxy requests
and upstream responses are checked before payloads are forwarded.

Velocity trips use `CIRCUIT_BREAKER_VELOCITY`; payload trips use
`CIRCUIT_BREAKER_VOLUME`. Fail-closed trips return denial and remain locked
through cooldown. Shadow mode records `shadow_deny` with reason `would_block` and continues
execution. Telemetry persists session identity, window counts, cumulative
bytes, cooldown status, and rule ID in the hash-chained JSONL audit log.

Policy evaluators receive `CanonicalIntent.verified_session_id`, `is_mutation`,
and `circuit_observation`; Rego receives these under the same input keys. The
observation is the request-time snapshot, including the current request and
previously completed response bytes. Optional fields are omitted when absent,
so existing serialized intents and their hashes remain unchanged. Rust users
constructing `CanonicalIntent` with struct literals must initialize the new
fields.

Session IDs come from successfully established signed lineage sessions; when
lineage is disabled they use the existing `process-scoped` breaker key. That
fallback is not a globally unique or authenticated identity, and unsigned
HTTP session headers are never trusted. HTTP GET, HEAD, and OPTIONS are
read-only; all other methods count as mutations. MCP resource reads are
read-only, and tool calls are mutations unless explicitly marked read-only by
an accepted `tools/list` annotation or `with_read_only_tools`. An MCP server's
`readOnlyHint` is an untrusted assertion, not a security guarantee; deployments
should trust the server or enforce independently verified policy.

Both proxy builders accept an optional `ResponseObserver` through
`with_response_observer`. Its async `on_response` runs after scanning and
before forwarding, once per matched upstream response, with the session key,
original inbound request and upstream response byte counts, and policy
enforcement mode. HTTP counts body bytes; MCP counts JSON-RPC frame bytes
excluding line endings, including error responses. Locally generated denials,
notifications without responses, and failed/incomplete upstream responses do
not invoke the hook. A return value of `true` requests a
`CIRCUIT_BREAKER_VOLUME` denial in enforce mode or a `shadow_deny` /
`would_block` audit record in shadow mode. Observer and audit errors fail
closed. The hook must synchronize its own shared state and must not treat the
fallback key as a verified principal.

## Caller authentication metadata

`CanonicalIntent.caller_auth_header` is optional, unverified caller-supplied
metadata for policy evaluators; it is not an authenticated identity. HTTP
captures a single incoming `Authorization` header before request sanitization;
multiple or non-UTF-8 values are rejected. The existing upstream credential
mapping or request mutator controls whether the caller's HTTP header is replaced
or removed; a mapping to a different header does not itself strip it.

For MCP `tools/call`, `params._meta.authorization` is request-scoped and takes
precedence over the optional `DEADBOLT_MCP_CALLER_TOKEN` environment variable
read at proxy startup. Supply the complete value expected by the evaluator,
including `Bearer ` if appropriate. Non-string request values are rejected.
The metadata is removed before forwarding, including after request mutation.
It is separate from signed Deadbolt session handoff tokens; it is not retained
from one call to the next or automatically inherited by the MCP child.

`CanonicalIntent` serializes this field when present, so evaluators and other
consumers must treat serialized intents and debug output as sensitive. The CE
Rego input does not include it. Audit entries do not contain the field and the
proxy redacts the captured header and bearer value if echoed into decision
audit fields. Other independently supplied secrets and custom audit sinks
remain the operator's responsibility. When absent, the field is omitted and
legacy intent JSON and hashes remain unchanged; Rust struct literals must set it.

## Trusted user claims

`CanonicalIntent.trusted_user_claims` is an optional channel for claims supplied
by trusted integration code after verifying an OIDC/JWT identity. CE's HTTP and
MCP proxies initialize it to `None` and never populate it from client requests,
tool arguments, or caller authentication metadata. The public field and serde
deserialization do not verify claims: integrations must not deserialize
untrusted JSON as a trusted intent, and must assign claims only after verification.

When present, the complete claims value is available to Rego as top-level
`input.user`; untrusted tool arguments remain under `input.parameters` and
cannot override it. When absent, `input.user` is omitted, as is the intent
field, preserving legacy serialized JSON and hashes. Claims are not copied to
`AuditEntry` or shadow telemetry. Serialized intents and debug output can
contain claims and must be treated as sensitive; custom policy outputs and
audit integrations must independently sanitize any claims they record.
Rust struct literals must initialize this field.

## MCP tools/list metadata hygiene

The MCP proxy sanitizes every advertised `tools/list` description and
`inputSchema` property description before forwarding the catalog. Hidden
Unicode controls, bidirectional overrides, tag characters, HTML/XML comments,
and prompt-injection delimiters are removed. Configuration field
`strict_metadata_hygiene = true` rejects and quarantines the unsafe tool or
catalog instead.

Tool names are normalized for exact collision checks, NFKC/homoglyph
equivalence, and Levenshtein distance. Names at distance 1 or 2 from a pinned
name are quarantined unless listed in `tool_name_allowlist`; pinned names may
also be supplied by `pinned_tool_names`. MCP metadata findings are persisted
as `sanitized_tools_count`, `quarantined_tools`, and
`rule_id: tool_metadata_hygiene` in the canonical SHA-256 hash-chained JSONL
audit log.

## Starter packs and public distribution

FinSec Labs Ltd. publishes the Apache-2.0 standalone Community Edition from
https://github.com/FinSecLabs001/deadbolt_CE and public information is available
at https://dboltsec.tech and https://app.dboltsec.tech. Security reports go to
security@dboltsec.tech. External pull requests and contributions are closed.

`deadbolt init --pack <name>` generates deterministic policy and TOML
configurations for `default`, `owasp-mcp-starter`, and
`read-only-local`. Generation validates with `deadbolt-compiler`,
refuses overwrite unless `--force` is supplied, and prints SHA-256 file digests.

The standalone binary has no external runtime dependency. It uses local policy,
configuration, audit, quota, and optional signing state. The JSONL audit log is
SHA-256 hash chained; optional Ed25519 node signing adds independently
verifiable session/node attestations, not external full-log anchoring.

## Community Edition quotas and local usage integrity

The shared `deadbolt-core` quota manager enforces the CE limits in both proxy
execution paths: at most 5 distinct node IDs, 3 concurrent active agents, and
25,000 tool calls in the current UTC calendar month. The node limit counts the
local `node_id` and source node IDs only after successful handoff-token
verification against `trusted_node_public_keys`; unverified client-supplied
IDs are not counted as node identities. MCP agent concurrency is reserved for
the lifetime of its proxy session. HTTP identities remain active for the
60-second idle window. The 25,001st tool call and any request that would exceed
another cap is denied before forwarding, with an upgrade diagnostic for
https://app.dboltsec.tech.

Usage is stored at `~/.deadbolt/ce_usage_state.json` as an append-only sequence
of full state records. Each record links to the preceding record and carries an
HMAC-SHA-256 over deterministic serialized state. A separately HMAC-protected
tail anchor in `ce_usage_state.anchor` detects valid-prefix truncation; the
32-byte local key is stored in the sibling `ce_usage_state.key` file (mode
`0600` on Unix). Missing, malformed, or modified state/key/anchor material
fails closed. The state records a UTC high-water timestamp; a clock more than
five seconds behind that value fails closed rather than rolling counters
backward. Existing legacy `ce_usage.json` state is not silently discarded:
startup refuses to reset it; no automatic migration is provided.
Quota denials from both proxies are written to the canonical SHA-256
hash-chained JSONL audit log.

This local HMAC journal is tamper-evident when its key remains protected; it
does not provide an independent external trust anchor against an attacker who
can replace both local state and key material. Protect the local account and
state directory accordingly. The audit JSONL chain is independently verifiable
when retained, but is not a remote checkpoint service.

## Inbound response scanning

The shared `deadbolt-core` `ResponseScanner` inspects MCP `tools/call`
JSON-RPC result frames and fully buffered HTTP upstream response bodies before
they are returned to the agent. It removes prompt-injection delimiters and
override phrases, strips the specified hidden Unicode ranges, and replaces
credential, private-key, and password-bearing database URI material with
category labels such as `[REDACTED:AWS_ACCESS_KEY_ID]`. The policy action is
`redact_and_forward` by default; `fail_closed_block` returns an explicit policy
denial, while `shadow` logs `Would Have Redacted/Blocked` and leaves the
payload unchanged.

Response scanner findings are recorded in the canonical, SHA-256 hash-chained
JSONL audit log with `response_redactions_count`,
`redacted_categories`, `injection_markers_stripped`, and
`rule_id: inbound_response_scanner`. Categories and counts are persisted,
never raw leaked values or response bodies.

Compilation (`crates/deadbolt-compiler/src/lib.rs`) accepts a leading UTF-8
BOM, rejects selected commercial-only fields, deserializes with unknown-field
rejection, validates API version, kind, nonempty policy identity, protocol,
HTTP rules, and argument constraints, then emits identity/default-action
metadata comments and default-deny Rego. The generated Rego body (including
those comments and `default allow := false`) is hashed, and the result is
validated with Regorus (`:126-177,205-264,296-389`).
The compiler's typed `AgentPolicy`/`PolicySpec` schema is the deserialized
representation; the inspected source does not define a separate policy AST
crate or AST type.
`DefaultAction` currently only has `Deny` (`:73-75`); the compiler emits that
validated value as `policy_default_action: deny` and enforces it with
`default allow := false` (`:138-153`).
MCP tool actions are normalized to their first component separated by `_`, `-`,
`.` or `:`; HTTP methods are lowercased (`:311-317`).

Proxy startup does not compile YAML: both proxy commands read the configured
policy file as text and create a `RegoEvaluator` (`cli/src/main.rs:140-144,
178-182`). The YAML compiler is a separate CLI operation.

## Read-only discovery

```mermaid
flowchart LR
    C["Local MCP config files"] --> S["Read-only scanner"]
    P["Accessible procfs process names and socket tables"] --> S
    S --> I["Sorted, redacted JSONL inventory and visibility warnings"]
    I --> D["Optional deny-by-default draft policy"]
    I --> N["Optional NodeSigner signature record"]
    N --> V["verify-scan with separately trusted public key"]
```

`discovery.rs:47-146` reads Claude Desktop, Cursor, and VS Code user/workspace
MCP configurations; JSONC comments and trailing commas are accepted. It records
safe MCP server names, transport and counts, normalized executable/script paths,
and SHA-256 digests of resolved target files. Network MCP URLs contribute only
a lowercased hostname; configuration values, raw command arguments, environment
names/values, query strings, tokens, and raw socket addresses are never emitted
(`:148-287`). On Linux, accessible `/proc` process names identify a small set
of likely AI clients, and matching open socket inodes are compared against
local TCP and Unix socket tables (`:289-426`). Process classifications are
explicitly inferred; socket association is not proof of provider or outbound
direction. Inaccessible sources, process races, absent procfs, and the lack of
system-wide privileged/BPF visibility are represented as statuses or
`partial_visibility` warnings. No process is launched or signaled, no network
request is made, and no discovered input is modified. `--proc-root` may point
to a read-only procfs snapshot.

The scanner emits sorted canonical JSONL records. A signing config supplies an
explicit `[node]` `node_id` and `signing_key_hex`; loading it creates neither
quota nor audit files (`cli/src/config.rs:117-136`). Protect that configuration
as private key material. The signer appends an
identity record, signs the exact preceding inventory bytes including that
identity, and appends the signature record (`discovery.rs:445-466`). Verification
requires an independently trusted public key; the embedded key alone is not a
trust anchor (`:492-548`). Output and draft files must not already exist. For
example:

```text
deadbolt scan --out inventory.jsonl --sign-config node.toml --draft-policy draft.yaml
deadbolt verify-scan --file inventory.jsonl --public-key <trusted-public-key-hex>
```

The draft contains only an inventory digest/count and a deny-by-default empty
policy; it is compiled for validation but never applied or used to start a
process. Discovery inventories are separate from audit JSONL chains.

## Release provenance

The release workflow pins the Rust toolchain, uses `cargo build --locked`, and
sets `SOURCE_DATE_EPOCH` from the checked-out commit
(`.github/workflows/release.yml:39-58,133-136`). Archive entries, permissions,
ordering, and timestamps are normalized by
`.github/scripts/release_assets.py:61-95`. The final payloads (archives,
standalone binaries, SBOM, LICENSE, and NOTICE) are sorted and hashed in
`SHA256SUMS.txt`; the manifest excludes itself and its provenance files to
avoid circular checksums (`release_assets.py:19-58`).

Before any GitHub Release or R2 upload, the publish job signs every payload and
the checksum manifest with GitHub Actions OIDC and Sigstore Cosign, produces
`.sig`, `.pem`, and `.sigstore.json` files, and immediately verifies each
signature, certificate, bundle, issuer, and exact workflow identity
(`.github/workflows/release.yml`). Verification uses Sigstore Fulcio trust roots and the
Rekor transparency log; the `.pem` supplied beside an artifact is not a trust
root. The workflow fails before upload on missing or invalid provenance.
The host runner images and system linkers are not hermetically pinned, so
byte-for-byte binary reproducibility across different runner images is not
guaranteed even though dependencies, Rust version, and archive metadata are
fixed.

Tagged releases upload all payloads, `SHA256SUMS.txt`, and their Cosign
signature, certificate, and bundle files to the private R2 bucket under
`ce/<tag>/`. The three archives are also uploaded as `ce/<archive-name>`:
Console's download handler appends the catalog's slash-free artifact slug to a
fixed community storage URL, not to a version-specific path. Configure
`COMMUNITY_STORAGE_BUCKET_URL` to point to the same bucket's `ce/` prefix.
Tags must satisfy Console's version validation and archive slug length limit.
In archive names, `_` is escaped as `__` and `+` as `_p`; the catalog version
and versioned R2 prefix retain the original tag.
The workflow registers each archive with the Console CI release endpoint after
the uploads succeed, including its SHA-256, required SHA-384, and R2 keys for
its Cosign provenance in `signature_metadata`. Console maps `linux-arm64` to
its `linux-aarch64` catalog platform. A failed upload or registration fails the
release job; successful earlier registrations are not rolled back.

Set the repository variable `R2_BUCKET_NAME` and secrets `R2_ACCESS_KEY_ID`,
`R2_SECRET_ACCESS_KEY`, and either `R2_ENDPOINT_URL` or `CF_ACCOUNT_ID` (used
to construct the R2 endpoint). Set `CONSOLE_RELEASE_API_URL` to the HTTPS CI
registration endpoint and `CONSOLE_RELEASE_TOKEN` to its machine token. The
bucket must remain private. GitHub Releases contain release metadata only, not
new binary attachments; existing attachments on previously published releases
are not removed. Compliance sync retrieves the checksum manifest from R2.
The Windows archive is Cosign-signed; the workflow does not produce an
Authenticode signature.

From a release directory, verify the manifest signature with a regex pinned to
the actual repository, workflow, and release tag, then verify checksums:

```sh
identity='^https://github\.com/FinSecLabs001/deadbolt_CE/\.github/workflows/release\.yml@refs/tags/v0\.1\.0$'
cosign verify-blob --signature SHA256SUMS.txt.sig --certificate SHA256SUMS.txt.pem \
  --bundle SHA256SUMS.txt.sigstore.json --certificate-identity-regexp "$identity" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com SHA256SUMS.txt
sha256sum --check SHA256SUMS.txt
```

Replace `v0\.1\.0` with the escaped actual tag. Verify each artifact's
signature and matching certificate/bundle using the same identity and issuer:

```sh
artifact=deadbolt-ce-v0.1.0-linux-x86_64.tar.gz
cosign verify-blob --signature "$artifact.sig" --certificate "$artifact.pem" \
  --bundle "$artifact.sigstore.json" --certificate-identity-regexp "$identity" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com "$artifact"
```

## MCP child target resolution and signed risk signals

```mermaid
flowchart LR
    Cmd["MCP child command"] --> Inspect["Read-only launcher inspection"]
    Inspect -->|resolved| Evidence["Canonical target + target/lockfile SHA-256"]
    Inspect -->|unresolved| Mode{"Enforcement mode"}
    Mode -->|Enforce| Stop["Reject before child spawn"]
    Mode -->|Shadow| Safe["Record unresolved + executable basename + arg_count"]
    Evidence --> Intent["CanonicalIntent"]
    Safe --> Intent
    Intent --> Audit["AuditEntry / JSONL / HashMaterial"]
    Envelope["HTTP risk header or MCP _meta envelope"] --> Verify["Ed25519 + request digest + expiry + nonce"]
    Verify -->|valid| Rego["Read-only input.risk_signals"]
    Verify -->|invalid/required missing| Reject["Audit rejection; do not evaluate or forward"]
```

MCP startup inspection is local to `McpStdioProxy`; it does not install
system-wide hooks and does not execute a target to inspect it. Direct `node`
and `python` launches require an identifiable script and a nearby recognized
lockfile. `npx` resolution is limited to an exact pinned SemVer already present
in local `node_modules`, with a matching `package-lock.json` or
`npm-shrinkwrap.json` package entry. `uvx` resolution requires `--from` to name
a local package directory under `.uv-cache`, a `pyproject.toml` project name
and exact version, and a matching package entry in `uv.lock`. Unknown launcher
flags, floating versions, missing files/lockfiles, symlinks in package trees,
or other ambiguity result in `unresolved`. Enforce mode rejects that result
before spawn; Shadow mode can run but records only the executable basename and
argument count. Raw command-line arguments are never written to audit. Resolved
package trees are hashed in sorted relative-path order along with file bytes;
script and lockfile bytes are SHA-256 hashed. `npx` and `uvx` receive offline
mode environment settings so startup cannot fetch packages.

Risk envelopes are carried in the `x-deadbolt-risk-signals` HTTP header or
`params._meta.deadbolt_risk_signals` on MCP requests. Configure trust and
replay protection in the standalone CLI TOML:

```toml
[risk_signals]
required = true
nonce_journal_path = "risk-signal-nonces.jsonl"

[risk_signals.trusted_public_keys]
gateway = "<64 hexadecimal Ed25519 public-key characters>"
```

The signature covers
`deadbolt-risk-signal-v1` + NUL + canonical JSON containing `key_id`,
`request_digest`, UTC `expires_at`, UUID `nonce`, and the sorted `signals` map.
An optional UTC `issued_at` is included in the signed JSON when present; legacy
envelopes without it retain their original signing bytes.
HTTP binds `request_digest` to its canonical method/URI/body digest. MCP
canonicalizes the parsed request after removing the envelope's `signature` and
`request_digest` members; this leaves the signals and nonce bound to the request
without a circular hash. Envelopes expire exactly when `now >= expires_at`;
only `issued_at` may be up to 60 seconds in the future. Untrusted keys, invalid
signatures, malformed envelopes, missing required
envelopes, and reused nonces fail closed before Rego and forwarding. The
in-memory nonce cache is TTL-pruned and capped at 10,000 entries; an optional
JSONL journal preserves consumed nonces across verifier restarts. Each verifier
locks the journal file exclusively across its reread, replay check, and
durable append, coordinating independent processes that share the same file.
All writers must honor the advisory lock, and replacing or deleting the journal
while verifiers are running is unsupported. Only verified
signals reach `input.risk_signals`; the audit chain stores status, key ID, and
the signed-envelope digest, never raw signatures or signal values.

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
    J -->|Allow / ShadowDeny| S["If pins required, probe live tools/list"]
    S -->|schema rejection| L
    S -->|verified| M["Mutate request; validate path again"]
    M --> N["Add lineage metadata, serialize and write to child stdin"]
    D --> N
    E --> L
    B -->|invalid token / parse error| L
    M -->|mutation or path error| L
    O["MCP child stdout"] --> P["Correlate tools/list; pin and verify input schemas"]
    P --> R["Attach session metadata / relay or deny and audit"]
    R --> Q["stdout JSONL"]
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
        opt Required schema pins
            Proxy->>Child: internal tools/list probe
            Child-->>Proxy: current tool schemas
            Proxy->>Audit: record schema rejection before mutation, if any
        end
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

For each successful `tools/list` response, the stdio proxy hashes each tool's
`inputSchema` as compact JSON with object keys sorted recursively and arrays
kept in order (this is not RFC 8785 canonicalization). It pins the lowercase
SHA-256 digest by tool name for the live connection, and also in the active
`LineageSession` when lineage is enabled. The optional
`with_tool_schema_pin_callback` receives the session ID (absent without
lineage), tool name, prior approved digest, observed digest and pre-callback
status (`New`, `Matched`, `Mismatch` or `Quarantined`); an error rejects the
response. The existing `with_tool_schema_verifier` callback remains available.
Pins are committed only when the entire list passes. A changed or rejected
schema quarantines that tool for the remaining connection, and a malformed
list quarantines all tools. Rejections are audited, including subsequent denied
calls; calls and handoffs are denied while any list response is outstanding.

`with_required_tool_schema_pins(true)` denies and audits tool calls unless the
current connection has accepted and most recently observed the tool's pinned
schema. With lineage enabled, that digest must also match the active session
pin, including after a handoff; the new connection must first obtain a matching
`tools/list` result. In required-pin mode, a mutator cannot redirect a call to a
different tool after the pre-mutation verification.
The mode defaults to false for CE compatibility. Without lineage the pin scope
is the stdio connection. Signed handoff tokens carry session pins, and response
tokens are issued after response inspection. A token that would discard pins
already known to the current live session is rejected. Empty pin maps are
omitted from signed claims for compatibility with earlier tokens.

With required pins enabled, each authorized `tools/call` also triggers an
internal `tools/list` probe before request mutation or JIT credential resolution.
An unpinned or changed schema is denied and audited before the mutator runs. Synthetic
request IDs are correlated locally and their responses are not relayed. The
proxy follows pagination (up to 100 pages within a 10-second deadline), rejects
missing, changed or unpinned tools, and fails closed on malformed responses,
cursor loops, errors or timeouts. Probe failure quarantines the connection;
schema mismatch or removal quarantines the tool.

The optional `with_tool_schema_audit_hook` asynchronously receives
`ToolSchemaPinEvent` with session ID, tool name, optional approved and observed
digests, an outcome, and the persisted `AuditEntry` for pinning, verification
or rejection. Each such event is written first through the active session
lineage and audit sink when lineage is enabled, with fixed reason and rule
categories; its resource contains the approved and observed hashes (or `-`
when absent). A lineage audit sink must support returning its persisted entry.
Without lineage the event is written through the configured audit sink. Events for
successful lists are emitted after the entire list is accepted; failed lists
emit events only for rejected tools. A verified call emits one event immediately
before forwarding, after mutation checks. The hook is awaited and a failure is
audited and terminates the proxy without forwarding the call or list response.
The hook is responsible for persisting or signing its own checkpoints.
List-event hooks run while schema processing is serialized; they must not wait
for another request on the same proxy connection.

Only advertised input schemas are covered, not descriptions or output schemas.
The probe cannot prevent a child from changing behavior or its schema between
the probe and the call. Quarantine is connection-local and is not
carried by handoff tokens. Tokens are snapshots: independent connections can
still resume an older, unconsumed token until it expires. Cross-node rollback
prevention requires external coordination. Revalidation checks advertised
definitions, not changes that the child does not disclose in `tools/list`.

### C. HTTP request, SSRF/policy checks, upstream, and audit

```mermaid
flowchart TD
    A["Inbound HTTP request"] --> B["Axum catch-all handler"]
    B --> C["Session token / lineage and quota"]
    C --> D["Validate Content-Length and Connection tokens"]
    D -->|malformed| R["Audit deny category; return 400"]
    D --> E["Sanitize headers; bound body"]
    E --> F["Build CanonicalIntent"]
    F --> G["Canonicalize and evaluate Rego"]
    G --> H["Audit decision and optional rule_id to JSONL hash chain"]
    H --> I{"Decision"}
    I -->|enforced deny or evaluation failure| X["Reject; no upstream request"]
    I -->|allow / shadow| J["Select credentials"]
    J --> K["Resolve upstream addresses; reject restricted IPs unless allowlisted"]
    K --> L["Strip hop-by-hop and Deadbolt headers; mutate; add trusted lineage"]
    L --> M["reqwest sends request to checked upstream"]
    M --> N["Strip hop-by-hop response headers; return response"]
    J -->|credential error| R
    K -->|SSRF / DNS / client error| R
    L -->|header or mutation error| R
    M -->|transport error| R
    R --> X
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
    Proxy->>Proxy: validate session, quota, framing headers and bounded body
    alt Malformed Content-Length or Connection token
        Proxy->>Audit: append deny category; do not forward raw header value
        Proxy-->>Client: HTTP 400
    else Valid framing headers
    Proxy->>Proxy: build and canonicalize intent
    Proxy->>Policy: evaluate intent
    Policy-->>Proxy: decision / error
    Proxy->>Audit: append decision and optional rule_id before forwarding
    alt Deny or policy/canonicalization failure
        Proxy-->>Client: rejection response
    else Allow or shadow decision
        Proxy->>Proxy: select credentials and prepare outbound headers
        Proxy->>Guard: resolve upstream and check each resolved address
        Guard-->>Proxy: checked client / rejection
        opt Post-policy failure
            Proxy->>Audit: append deny with stable rule_id/reason category
            Proxy-->>Client: reject without forwarding
        end
        Proxy->>Upstream: reqwest request using checked client
        Upstream-->>Proxy: response
        Proxy-->>Client: filtered response
    end
    end
```

The HTTP sequence is session/quota, strict framing-header validation,
sanitization/body, intent, canonicalization, policy, and decision audit.
Malformed `Content-Length` or `Connection` values are rejected with a 400 and
a hashed category record (`crates/deadbolt-http/src/proxy.rs:310-394,1038-1077`).
SSRF/DNS, secret resolution, invalid outbound secret headers, mutation, and
upstream transport failures after an allow decision each add a `deny` record
with stable `rule_id` and `reason` categories before returning
(`proxy.rs:479-660,865-904`). A truncated upstream response stream gets a
hashed `upstream_response_failed` event before its body error is surfaced
(`proxy.rs:693-757`). Outbound header/secret/mutation preparation and
forwarding follow (`:479-660`). **HTTP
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
sequence and previous-hash state (`crates/deadbolt-core/src/audit.rs:198-261`).
`record_hashed` appends and flushes (`:263-411`). Verification validates
newlines, JSON, schema versions, sequence, previous hashes, node/session
lineage, and recomputed hashes (`:428-667`); hash material is assembled at
`:151-189,717-745`. The hash includes persisted optional fields when present,
including `rule_id`, `schema_version`, `reason`, and `raw_context_hash`.
`#[serde(default)]` and `skip_serializing_if` let old unversioned JSONL records
deserialize and reproduce their original hash material without injecting a
version or any of the new optional fields.

## Field-to-sink traceability

**Status meanings:** `WIRED` means populated and consumed or persisted;
`DROPPED / UNUSED` means input/metadata is absent downstream or has no
meaningful consumer; `HARDCODED DEFAULT` means a fixed value is used instead of
an input/configured value. Multiple statuses call out different sinks. Line
numbers below refer to source expressions, not generated artifacts.

### Policy decision and metadata

| Field | Populated | Consumed / persisted | Status |
|---|---|---|---|
| `PolicyDecision::Allow.rule_id` | `crates/deadbolt-core/src/policy.rs:150-152` | Metadata at `policy.rs:31-35`; MCP/HTTP decision branches at `crates/deadbolt-mcp/src/proxy.rs:734-739` and `crates/deadbolt-http/src/proxy.rs:451-461`; copied into both audit entries (`mcp/proxy.rs:839-870`, `http/proxy.rs:885-922`). | `WIRED` to metadata and audit |
| `PolicyDecision::Deny.reason` | `policy.rs:25-26,80-86,130-162` | Metadata `:36-39`; MCP denial and audit handling `crates/deadbolt-mcp/src/proxy.rs:751-785`; HTTP audit branch `crates/deadbolt-http/src/proxy.rs:438-450`; policy text is sanitized before persistence (`core/src/audit.rs:432-449`). | `WIRED` to metadata, MCP response, and sanitized audit reason; omitted from HTTP denial body |
| `PolicyDecision::Deny.rule_id` | `policy.rs:25-26,80-86,130-162` | Metadata `:36-39`; MCP error details and HTTP denial response (`mcp/proxy.rs:751-785`; `http/proxy.rs:438-450,874-886`); copied into both audit entries. | `WIRED` to response, metadata, and audit |
| `PolicyDecision::ShadowDeny.reason` | `policy.rs:26,80-86` | Metadata `:40-45`; proxy branches at `mcp/proxy.rs:864-885` and `http/proxy.rs:519-560` pass it to sanitized audit builders (`mcp/proxy.rs:963-983`; `http/proxy.rs:933-997`). | `WIRED` to metadata and sanitized audit reason |
| `PolicyDecision::ShadowDeny.rule_id` | `policy.rs:26,80-86` | Metadata `:40-45`; proxy branches at MCP `:740-750`, HTTP `:463-475`; copied into both audit entries. | `WIRED` to metadata and audit |
| Post-policy HTTP failure category | HTTP failure stages in `crates/deadbolt-http/src/proxy.rs:479-660` and streamed-response failures at `:693-757` | `record_audit_failure` / `ResponseStreamFailureAudit` write `decision: deny`, a stable category in `rule_id` and `reason`, and no raw failure details (`:693-757,865-904`). | `WIRED`; credentials, response bodies, and dynamic error strings are excluded |
| Metadata `decision` | Fixed variant strings in `policy.rs:31-46` | Passed to request mutators by both proxies. | `WIRED`; `HARDCODED DEFAULT` strings are the decision representation |
| Metadata `rule_id` | Copied from decision in `policy.rs:31-46` | Mutators; enforced MCP denial details (`mcp/proxy.rs:765-785`); also copied into MCP/HTTP audit records. | `WIRED` |
| Metadata `request_id` | Copied from intent in `policy.rs:31-46` | Mutators; HTTP denial body at `http/proxy.rs:874-886`. | `WIRED` |
| Metadata `reason` | Copied for deny variants in `policy.rs:36-45` | Mutators and MCP denial response; persisted as a sanitized policy category; HTTP post-policy failures use constant, non-sensitive failure categories (`mcp/proxy.rs:751-785,856-858`; `http/proxy.rs:438-475,693-757,865-904`). | `WIRED` to metadata, MCP response, policy and post-policy audit categories; omitted from HTTP denial body |
| `jit_credentials` metadata | Added after allow in `policy.rs:164-187` | HTTP checks mutator credential behavior at `crates/deadbolt-http/src/proxy.rs:479-494`. | `WIRED`; not a `PolicyDecision` field |
| `CanonicalIntent.risk_signals` | Verified at MCP metadata ingress (`crates/deadbolt-mcp/src/proxy.rs:212-230`) or HTTP header ingress (`crates/deadbolt-http/src/proxy.rs:402-451`) | Read-only Rego input at `crates/deadbolt-core/src/policy.rs:136`; never copied into audit or forwarded as ingress metadata. | `WIRED` only after successful signature, digest, expiry, and nonce validation |
| Risk envelope provenance | Domain-separated Ed25519, trusted key, digest, expiry, and nonce checks (`crates/deadbolt-core/src/risk_signals.rs:18-179`) | Verified/rejected status, key ID, and signed-envelope digest are hash protected in audit (`audit.rs:42-46,145-149,211-215,431-433,802-804`). | `WIRED`; raw signature and signal values are not persisted |

### Compiler schema: `AgentPolicy`, `PolicySpec`, and `ToolPolicy`

| Field | Populated | Consumed / persisted | Status |
|---|---|---|---|
| `AgentPolicy.schema_version` | Optional YAML `schemaVersion` via serde default (`crates/deadbolt-compiler/src/lib.rs:34-36`) | `validate_policy` accepts absent or `"0.1.0"` and rejects other values (`:205-211`); applied by `compile_yaml` (`:126-178`). | `WIRED`; legacy and current versions accepted, unsupported versions rejected |
| `AgentPolicy.api_version` | YAML enum, schema `crates/deadbolt-compiler/src/lib.rs:35-44` | Deserialization rejects unsupported values; compiler emits the validated version in a deterministic, hashed Rego comment (`:137-153`). | `WIRED` to policy identity |
| `AgentPolicy.kind` | YAML enum, schema `:46-53` | Deserialization rejects unsupported values; compiler emits the validated kind in a deterministic, hashed Rego comment (`:140-153`). | `WIRED` to policy identity |
| `AgentPolicy.metadata.name` | YAML serde, `:58-63` | Required to be nonempty and JSON-escaped into the generated Rego body (`:213-216,147-153`); included in the bundle hash. | `WIRED` to policy identity |
| `AgentPolicy.metadata.version` | YAML serde, `:58-63` | Required to be nonempty and JSON-escaped into the generated Rego body (`:218-221,147-153`); included in the bundle hash. | `WIRED` to policy identity |
| `AgentPolicy.spec` | YAML serde, `:33-42` | Compiler `:126-161`. | `WIRED` |
| `PolicySpec.default_action` | Required YAML enum (`:65-77`) | Validated enum value is emitted in a deterministic header comment, and `Deny` emits `default allow := false` (`:143-153`). Both are inside the bundle-hashed body. | `WIRED`; deny remains the only supported action |
| `PolicySpec.tools` | YAML serde, `:65-72` | Iterated for validation and generation (`:139,199-238,270-318`). | `WIRED` |
| `PolicySpec.inline_rego` | YAML serde, `:65-72` | Appended if present and nonblank (`:142-148`), then validated (`:150-160`). | `WIRED` |
| `ToolPolicy.name` | YAML serde, `:81-90` | Checked and emitted to MCP action (`:200-203,270-291,311-318`). | `WIRED` |
| `ToolPolicy.protocol` | YAML serde, `:81-97` | Protocol validation and rule generation (`:205-217,270-318`). | `WIRED` |
| `ToolPolicy.http_rules` | YAML serde, `:81-90` | Required/rejected by protocol and read during HTTP rule generation (`:205-218,291-303`). | `WIRED` |
| `ToolPolicy.argument_constraints` | YAML serde, `:81-90` | Validated and emitted (`:227-237,328-362`). | `WIRED` |
| `HttpRules.methods` | YAML serde, `:99-106` | Nonempty check, lowercase normalization, action set generation (`:223-227,291-296`). | `WIRED` |
| `HttpRules.url_pattern` | YAML serde, `:99-106` | Regex validation and Rego resource condition (`:219-222,296-300`). | `WIRED` |
| `HttpRules.argument_constraints` | YAML serde, `:99-106` | Validation and emitted conditions (`:233-237,328-362`). | `WIRED` |
| `ArgumentConstraint.eq` | YAML serde, `:109-123` | Operator detection and Rego condition (`:260-268,328-362`). | `WIRED` |
| `ArgumentConstraint.neq` | YAML serde, `:109-123` | Operator detection and Rego condition (`:260-268,328-362`). | `WIRED` |
| `ArgumentConstraint.lte` | YAML serde, `:109-123` | Operator detection and Rego condition (`:260-268,328-362`). | `WIRED` |
| `ArgumentConstraint.gte` | YAML serde, `:109-123` | Operator detection and Rego condition (`:260-268,328-362`). | `WIRED` |
| `ArgumentConstraint.in_values` | YAML `in` via `#[serde(rename = "in")]`, Rust field `in_values` (`:118-119`) | Operator detection and Rego condition (`:260-268,328-362`). | `WIRED` |
| `ArgumentConstraint.regex` | YAML serde, `:109-123` | Regex validation and emitted condition (`:241-257,328-362`). | `WIRED` |
| `ArgumentConstraint.not_contains` | YAML `not_contains` (no serde rename; `notContains` is not accepted; Rust field `not_contains`, `:122-123`) | Operator detection and emitted condition (`:260-268,328-362`). | `WIRED` |
| `Protocol::Mcp`, `Protocol::Http` | YAML enum, `:92-97` | Validation and generation (`:205-217,270-318`). | `WIRED` |
| `DefaultAction::Deny` | YAML enum, `:73-77` | Included in the hashed Rego header and enforced by the default-false rule (`:143-153`). | `WIRED`; intentional fail-closed default |

`CompilerError` variants and source are at
`crates/deadbolt-compiler/src/lib.rs:12-30`; `ApiVersion`, `AgentPolicyKind`,
and `PolicyMetadata` declarations are at `:45-62`.

### Canonical intent and persisted audit record

| Field | Populated | Consumed / persisted | Status |
|---|---|---|---|
| `CanonicalIntent.request_id` | MCP `crates/deadbolt-mcp/src/proxy.rs:965-982`; HTTP `crates/deadbolt-http/src/proxy.rs:351-370` | Evaluator/metadata `crates/deadbolt-core/src/policy.rs:31-46,114-125`; audit builders in MCP `:838-870` and HTTP `:885-922`. | `WIRED` |
| `CanonicalIntent.timestamp` | Intent constructors above | Evaluator RFC3339 input (`policy.rs:114-125`) and audit builders. | `WIRED` |
| `CanonicalIntent.actor` | MCP intent helper `mcp/proxy.rs:965-982`; HTTP fixed `"http-client"` transport identity at `http/proxy.rs:351-370` | Evaluator and audit. | `WIRED`; HTTP actor is a `HARDCODED DEFAULT`, not an authenticated user |
| `CanonicalIntent.protocol` | MCP/HTTP intent helpers | Evaluator and audit. | `WIRED` |
| `CanonicalIntent.tool_name` | MCP sets for tool calls (`mcp/proxy.rs:572-632`); HTTP sets `None` (`http/proxy.rs:351-370`) | Evaluator and audit. | `WIRED` when present; `None` is protocol-specific |
| `CanonicalIntent.action` | MCP derives the action at `mcp/proxy.rs:620-622` using `tool_action` (`:1009-1016`); HTTP lowercases the method (`http/proxy.rs:351-370`) | Evaluator and audit. | `WIRED` |
| `CanonicalIntent.resource` | MCP uses tool arguments and resource reads (`mcp/proxy.rs:565-648,985-1007`); HTTP URI path (`http/proxy.rs:351-370`) | Canonicalization `crates/deadbolt-core/src/intent.rs:45-61`, policy and audit. | `WIRED` |
| `CanonicalIntent.parameters` | MCP request data (`mcp/proxy.rs:565-648`); HTTP body (`http/proxy.rs:351-368,976-988`) | Evaluator `policy.rs:114-125`; telemetry `intent.rs:30-42`. | `WIRED` |
| `CanonicalIntent.raw_context_hash` | MCP raw-request SHA-256 (`mcp/proxy.rs:1129,1144-1159`); HTTP method/URI/body digest (`http/proxy.rs:369,388`) | Evaluator input `policy.rs:114-125`; both audit builders copy the digest (`mcp/proxy.rs:983`; `http/proxy.rs:997`). | `WIRED` to policy and persisted audit |
| `CanonicalIntent.risk_signals` | HTTP signed header and MCP signed `_meta` envelope (`http/proxy.rs:402-451`; `mcp/proxy.rs:212-230`) | Read-only `input.risk_signals` in `policy.rs:136`; never serialized into audit. | `WIRED` only after verification |
| `CanonicalIntent.raw_context_hash` with signed signals | HTTP's method/URI/body digest (`http/proxy.rs:369`); MCP canonicalizes the parsed request after removing envelope `signature` and `request_digest` (`mcp/proxy.rs:1144-1159`). | Envelope digest is checked by `RiskSignalVerifier::verify` (`core/risk_signals.rs:105-115`). | `WIRED`; signature field is excluded, avoiding circular hashing |
| `CanonicalIntent` MCP launch-resolution fields | `resolve_child_command` inspects npx/uvx/node/python before spawn (`mcp/proxy.rs:1220-1557`); intent metadata is attached at `:1008-1017`. | Target/lockfile paths and SHA-256, resolution status, executable basename and argument count flow to audit (`mcp/proxy.rs:963-993`). | `WIRED`; raw arguments are never stored |
| `AuditEntry.timestamp` | MCP `mcp/proxy.rs:839-870`; HTTP `http/proxy.rs:885-922` | Audit line and hash material (`crates/deadbolt-core/src/audit.rs:105-189,357-383,717-745`). | `WIRED` |
| `AuditEntry.request_id` | Both audit builders above | Persisted and hashed at audit locations above. | `WIRED` |
| `AuditEntry.actor` | Both audit builders | Persisted and hashed. | `WIRED` |
| `AuditEntry.protocol` | Both audit builders | Persisted and hashed. | `WIRED` |
| `AuditEntry.tool_name` | Both audit builders | Persisted and hashed. | `WIRED` |
| `AuditEntry.action` | Both audit builders | Persisted and hashed. | `WIRED` |
| `AuditEntry.resource` | Both audit builders | Persisted and hashed. | `WIRED` |
| `AuditEntry.decision` | Both audit builders; MCP denial path records the stable category `"deny"` (`mcp/proxy.rs:765-785`) | Persisted and hashed through `audit.rs:105-189,357-383,717-745`. | `WIRED`; rule ID is a separate field |
| `AuditEntry.shadow_telemetry` | Only in shadow mode: MCP `mcp/proxy.rs:859-861`; HTTP `http/proxy.rs:917-922`; generated by `core/src/intent.rs:25-42` | Persisted and hashed at `audit.rs:105-189,357-383,717-745`. | `WIRED` conditionally |
| `AuditEntry.node_id` | Initialized `None` by builders (`mcp/proxy.rs:862-870`; `http/proxy.rs:924-933`); populated by lineage when enabled (`core/src/lineage.rs:128-147`) | Validated, persisted, hashed (`audit.rs:280-383,605-745`). | `WIRED` conditionally |
| `AuditEntry.node_seq_num` | Same builders; lineage `lineage.rs:128-147` | Validated, persisted, hashed. | `WIRED` conditionally |
| `AuditEntry.node_prev_hash` | Same builders; lineage `lineage.rs:128-147` | Validated, persisted, hashed. | `WIRED` conditionally |
| `AuditEntry.agent_id` | Initialized `None`; lineage session may populate (`lineage.rs:128-147`) | Persisted/hashed (`audit.rs:280-383,605-745`). | `WIRED` conditionally |
| `AuditEntry.session_id` | Initialized `None`; lineage session may populate | Persisted/hashed and checked for continuity. | `WIRED` conditionally |
| `AuditEntry.session_seq` | Initialized `None`; lineage may populate | Persisted/hashed and checked for continuity. | `WIRED` conditionally |
| `AuditEntry.prev_session_hash` | Initialized `None`; lineage may populate | Persisted/hashed and checked for continuity. | `WIRED` conditionally |
| `AuditEntry.pid` | Initialized `None`; lineage may populate | Persisted/hashed. | `WIRED` conditionally |
| `AuditEntry.rule_id` | Optional field at `audit.rs:34`; populated from policy decisions in MCP `proxy.rs:857-885` and HTTP `proxy.rs:519-560`; lifecycle events use `None`, while post-policy and response-stream failure events use fixed categories. | Optional `AuditLogLine` field (`audit.rs:137`), copied at `:427-440`, and included in `HashMaterial` and reconstruction (`:203,798`). | `WIRED`; omitted for `None`, included in the hash when present |
| `AuditEntry.schema_version` | Optional field at `audit.rs:36`; proxies set `"0.1.0"` (`mcp/proxy.rs:981`; `http/proxy.rs:995`); lifecycle entries also set it (`core/lineage.rs:183`). | Persisted at `AuditLogLine.schema_version` (`audit.rs:139`) and hashed through `HashMaterial.schema_version` (`:205,787-823`). Writers and verifiers accept absent legacy `v0.1.0` or `"0.1.0"` and reject other versions (`:352-356,673-679,733-737`). | `WIRED`; legacy-optional and version-validated |
| `AuditEntry.reason` | Optional field at `audit.rs:38`; copied into the MCP audit entry (`mcp/proxy.rs:963-983`) and HTTP audit entry (`http/proxy.rs:976-997`); HTTP post-policy failures use constant, non-sensitive failure categories (`http/proxy.rs:956-974`). | Persisted at `AuditLogLine.reason` (`audit.rs:141`) and hashed through `HashMaterial.reason` (`:207,787-823`); absent on allow and ordinary lifecycle events. | `WIRED` for policy denials and categorized HTTP rejection events; optional and hash-protected |
| `AuditEntry.raw_context_hash` | Optional field at `audit.rs:40`; copied from `CanonicalIntent` in MCP and HTTP builders (`mcp/proxy.rs:983`; `http/proxy.rs:997`); lifecycle entries use `None` (`core/lineage.rs:185`). | Persisted at `AuditLogLine.raw_context_hash` (`audit.rs:143`) and hashed through `HashMaterial.raw_context_hash` (`:209,787-823`). | `WIRED` for intent records; optional and hash-protected |
| `AuditEntry.child_target_path`, `child_target_sha256`, `child_lockfile_path`, `child_lockfile_sha256` | MCP resolver and audit builder (`mcp/proxy.rs:1220-1557,963-993`) | Optional persisted fields and matching `HashMaterial` (`audit.rs:48-54,151-157,217-223,434-440,805-808`). | `WIRED` for recognized interpreter launches; legacy records omit fields |
| `AuditEntry.child_resolution_status`, `child_executable`, `child_arg_count` | Resolver records `resolved` or `unresolved`, basename, and count (`mcp/proxy.rs:1220-1259`); builder never serializes CLI arguments (`:963-993`). | Optional JSONL and hash material (`audit.rs:56-60,159-163,225-229,438-440,809-811`). | `WIRED`; Enforce fails before unresolved spawn; Shadow records safe metadata |
| `AuditEntry.risk_signal_status`, `risk_signal_key_id`, `risk_signal_digest` | HTTP/MCP verified and rejected ingress outcomes (`http/proxy.rs:402-451`; `mcp/proxy.rs:212-230,485-505`) | Optional persisted and hashed fields (`audit.rs:42-46,145-149,211-215,431-433,802-804`). | `WIRED`; raw signatures and signal maps are not persisted |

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
| `HttpMutationContext.method` | HTTP request context (`crates/deadbolt-http/src/proxy.rs:592-600`) | Default hook delegates to legacy `mutate_http_request`; custom overrides receive context (`crates/deadbolt-core/src/proxy.rs:7-15,49-60`). | Compatibility default intentionally ignores it; custom behavior tested end to end |
| `HttpMutationContext.target_url` | Same construction | Same default/custom behavior. | Compatibility default intentionally ignores it; custom behavior tested end to end |
| `HttpMutationContext.body` | Same construction | Same default/custom behavior. | Compatibility default intentionally ignores it; custom behavior tested end to end |
| `SecretHeaderMapping.secret_name` | CLI config conversion (`cli/src/config.rs:227-241`) | Secret resolution and outbound header construction (`crates/deadbolt-http/src/proxy.rs:543-590`). | `WIRED` |
| `SecretHeaderMapping.header_name` | Same conversion | Outbound header construction (`http/proxy.rs:572-590`). | `WIRED` |
| `SecretHeaderMapping.value_prefix` | Same conversion | Prepended to resolved secret for outbound header (`http/proxy.rs:565-573`). | `WIRED` |
| `HttpProxyConfig.upstream_url` | CLI config (`cli/src/config.rs:216-244`) | URL/client/request target (`http/proxy.rs:70-78,197-218,688-736,917-935`). | `WIRED` |
| `HttpProxyConfig.bind_address` | CLI config (`config.rs:216-244`) | Server bind (`http/proxy.rs:70-78,193-218`). | `WIRED` |
| `HttpProxyConfig.max_body_bytes` | CLI config (`config.rs:241-244`) | Request body limit (`http/proxy.rs:70-78,325-340`). | `WIRED` |
| `HttpProxyConfig.secret_header` | CLI config (`config.rs:227-241`) | Secret resolve/header path (`http/proxy.rs:543-590`). | `WIRED` |
| `HttpProxyConfig.allowed_private_hosts` | CLI config (`config.rs:241-244`) | DNS/IP checks (`http/proxy.rs:688-736`). | `WIRED` |

### SQL telemetry extraction status

SQL-looking argument strings are advisory shadow telemetry, not enforcement
inputs. A top-level `sql_dialect` argument can select `postgres` (also
`postgresql`), `mysql`, `sqlite`, `snowflake`, or `mssql` (also `tsql`). Without
a hint, the first successful parse in that order is reported; this is a
deterministic choice, not proof of the query's originating dialect. Unknown
hints produce incomplete telemetry instead of falling back. SQL-looking
strings never expose their raw contents through the shadow value allowlist
(`crates/deadbolt-core/src/telemetry.rs:15-76,111-216`).

| Field | Populated | Consumed / persisted | Status |
|---|---|---|---|
| `sql_dialect` | Optional top-level request hint or first successfully parsed dialect (`crates/deadbolt-core/src/telemetry.rs:15-18,111-168`) | Persisted in shadow telemetry; unknown hints are reported as `unknown`, and failed unhinted parses have no selected dialect. | `WIRED`; precedence is deterministic, not authoritative detection |
| `sql_extraction_status` | SQL-looking input strings are parsed in `crates/deadbolt-core/src/telemetry.rs:111-168` | `complete` on successful extraction, `parse_error` on parse failure, and `incomplete` on unknown hints or visitor breaks. | `WIRED`; failures are explicit |
| `table_extraction_status` | `statement_metadata` matches the `Visit` result (`telemetry.rs:218-276`) | `complete` or `incomplete` is attached per statement and contributes to overall SQL extraction status. | `WIRED`; visitor breaks cannot be reported as complete |

### CLI configuration and defaults

| Struct.field | Populated | Consumed / persisted | Status |
|---|---|---|---|
| `AppConfig.policy_path` | TOML/environment parsing and path resolution (`cli/src/config.rs:175-215`) | Read by both proxy commands (`cli/src/main.rs:123,161`). | `WIRED` |
| `AppConfig.audit_log_path` | Config resolution (`config.rs:175-215`) | Sink opened by both proxy commands (`main.rs:130,168`). | `WIRED` |
| `AppConfig.enforcement_mode` | Serde default `Enforce` (`config.rs:32-46,54-58`) | Converted and passed to evaluator (`main.rs:120-124,157-160,193-198`); default conversion is regression-tested (`main.rs:303-309`). | `WIRED`; `HARDCODED DEFAULT` is fail-closed |
| `AppConfig.allowed_env_prefixes` | Config parse (`config.rs:54-72`) | Validates names and creates brokers (`config.rs:253-286`; `main.rs:132,170`). | `WIRED` |
| `AppConfig.mcp_secret_names` | Config parse | Prefix validation and MCP proxy (`config.rs:261-272`; `main.rs:137-140`). | `WIRED` |
| `AppConfig.shadow_value_allowlist` | Config parse | JSON-pointer validation and both proxies (`config.rs:256-259`; `main.rs:144,172`). | `WIRED` |
| `AppConfig.allowed_roots` | Config parse | Resolves relative roots and supplies MCP path guard (`config.rs:199-203`; `main.rs:145`). | `WIRED` |
| `AppConfig.http_proxy` | Config parse | HTTP command requires/builds it (`config.rs:216-244`; `main.rs:158`). | `WIRED` |
| `AppConfig.control_plane_url` | Optional standalone config field (`cli/src/config.rs:69-71`) | `AppConfig::validate` rejects any set value with an explicit Community Edition error (`config.rs:247-252`). | `WIRED` to explicit unsupported-config rejection |
| `AppConfig.node` | Config parse | Node signer construction (`config.rs:107-168`). | `WIRED` |
| `NodeIdentityConfig.node_id` | Config or generated persistent ID (`config.rs:107-126`) | Used to construct `NodeSigner` (`:164-168`). | `WIRED`; generated if absent |
| `NodeIdentityConfig.signing_key_hex` | Config or generated/persisted (`config.rs:129-148,306-380`) | Decoded and used for signer (`:148-168`); Debug redacts (`:81-92`); generated key files use Unix mode 0600 or a Windows ACL restricted to the current user (`:383-438`). | `WIRED`; generated if absent and file permissions enforced |
| MCP child working directory | Optional `Command::current_dir` (`crates/deadbolt-mcp/src/proxy.rs:192-208`) | Relative paths resolve from proxy cwd; missing path defaults to proxy cwd (`:1027-1031`), with regression coverage at `:1061-1070`. | `HARDCODED DEFAULT`; documented and tested |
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
| `crates/deadbolt-core/src/telemetry.rs:111-168,218-276` | SQL parse failures and table-visitor breaks receive explicit `sql_extraction_status` / `table_extraction_status`; `statement.visit` is matched rather than discarded. | Partial/failed extraction is marked incomplete or parse_error in shape-only shadow telemetry; SQL-looking strings are not copied as raw values. |
| `cli/src/config.rs:244` | `let _ = broker` keeps/drops an already-created broker after validation. | Not an ignored construction error; broker construction errors propagate. |
| `cli/src/config.rs:306-438` | Generated private key files are opened with Unix mode 0600 or assigned a restrictive current-user Windows ACL; failures return `ConfigError`. | The prior non-Unix no-op is removed; key bytes are not logged. |
| `crates/deadbolt-mcp/src/proxy.rs:192-208,1027-1031` | Relative child working directories are resolved against the proxy process directory; omission uses that directory. | Explicit, tested fixed fallback; path roots derive from the same directory. |
| `mcp/src/proxy.rs:351` | Malformed session-token parse takes an error branch. | Returns a protocol error and does not process/forward that request. |
| `crates/deadbolt-http/src/proxy.rs:239-241` | Header/string/token parse errors become `None`. | Invalid token is rejected with 401; error detail is collapsed, not accepted. |
| `http/src/proxy.rs:357` | Body read failure maps to payload-too-large response. | Request is not forwarded. |
| `http/src/proxy.rs:383` | Canonicalization error detail is not returned to client. | Denial audit is attempted and request rejected (`:374-396`). |
| `http/src/proxy.rs:403` | Policy evaluator error detail is not returned. | Denial audit is attempted and request rejected (`:399-416`). |
| `http/src/proxy.rs:538-560` | Secret-resolution error detail is collapsed. | A separate `deny` audit event with stable `secret_resolution_failed` rule/reason category is appended before rejection. |
| `http/src/proxy.rs:634` | Unparseable allowlist entries do not match an IP. | Does not authorize the IP; malformed configuration can fail to grant the requested exception. |
| `http/src/proxy.rs:371-391,1038-1077` | Malformed/mismatched or duplicate `Content-Length`, and invalid `Connection` tokens, are rejected with HTTP 400 and a hashed category event. | Raw malformed header values are not persisted; the body limit remains independent of `Content-Length`. |
| `cli/src/main.rs:200` | Invalid `RUST_LOG`/`EnvFilter` falls back to `"info"`. | Logging configuration fallback only; no authorization effect. |
| `http/src/proxy.rs:479-660,693-757,865-904` | SSRF/DNS, credential selection/resolution, invalid secret-header value, mutator, upstream transport, and response-stream errors return collapsed client details. | Each post-policy failure adds a constant-category `deny` event with explicit rule ID/reason; no secret values, response bodies, or dynamic error strings are written. |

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
  (`http/proxy.rs:398-475,479-515`). Post-policy failures add a second,
  category-only `deny` event before returning; response-stream errors are
  audited before surfacing the body error (`:479-660,693-757,865-904`).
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
and header sanitization/telemetry. It also reads and verifies disk-backed
records for malformed framing headers, post-policy SSRF/secret/mutator/transport
failures, response-stream failures, and context-aware mutation (`:783-1495`).
The multidialect SQL case (`:989-1142`) reads shadow telemetry from disk,
checks five hinted dialects, precedence, failure states, and query redaction,
then verifies the chain and detects telemetry tampering.
Compiler tests cover schema and identity validation, deterministic generated
headers/hashes, BOM, literal serialization, HTTP constraints, and commercial
feature rejection (`compiler/src/lib.rs:402-490`).
`cli/tests/audit_pipeline.rs:54-234` invokes the real CLI compiler on a YAML file,
compares it with `compile_yaml`, sends allowed
and denied requests through `HttpReverseProxy`, closes and reads the JSONL
sink, asserts all audit security and lineage fields, runs the production
verifier, and proves a rule-ID mutation fails verification.

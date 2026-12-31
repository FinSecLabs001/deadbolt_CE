# Deadbolt Community Edition

Copyright © 2026 FinSec Labs Ltd. Licensed under the Apache License, Version 2.0.

Project: https://dboltsec.tech  
Application: https://app.dboltsec.tech  
Security: security@dboltsec.tech

External pull requests and contributions are closed. This repository is
open-source and open to issue reports only through the provided bug and
security/documentation templates. Use GitHub Issues for bug reports and
security/documentation questions; report suspected vulnerabilities privately
to [security@dboltsec.tech](mailto:security@dboltsec.tech).

Deadbolt is a policy enforcement layer for MCP stdio servers and HTTP
integrations. It evaluates requests with Rego, records decisions in a
hash-chained JSONL audit log, and resolves upstream secrets only from explicitly
allowlisted environment-variable prefixes.

## Security and audit guarantees

Deadbolt uses no external runtime dependency and runs as a single native binary.
It requires only the local host configuration and policy/audit files. Audit
records use a canonical, SHA-256 hash chain; mid-file tampering breaks
verification, while optional Ed25519 node signing provides independently
verified node/session attestations when the public key is protected externally.
Full-file rewrite detection requires an externally anchored final hash.

## Threat model

Deadbolt is intended to reduce the impact of an over-privileged MCP client or
integration by denying requests that do not satisfy the configured policy.
The default policy is fail-closed and permits only read-oriented actions on
paths that do not match its sensitive-path rules.

Deadbolt is not an operating-system sandbox. A wrapped child still runs with
the invoking user's OS privileges, and policy quality depends on correctly
mapping tool arguments and HTTP paths to intents. Audit hashes detect edits or
truncation in a chain, but a party able to rewrite the entire log can create a
new chain unless its final hash is anchored elsewhere.

## Architecture

```text
                  +--------------------------+
MCP client --stdio| deadbolt wrap-mcp         |--stdio--> MCP child
                  | Rego policy + audit sink |
                  +-------------+------------+
                                |
                                +---- allowlisted secret broker

HTTP client --> deadbolt proxy-http --> Rego policy + audit sink
                                           |
                                           +--> reqwest (rustls) --> upstream
                                           +--> allowlisted secret broker
```

The CLI writes structured JSON logs to `stderr`; MCP JSON-RPC on `stdout`
remains unpolluted.

## Build and run

The workspace package name is `deadbolt`, and its binary is named `deadbolt`.
From the repository root, build every workspace member with:

```sh
cargo build --release --workspace
```

The release binary is `target/release/deadbolt` on Unix-like systems and
`target/release/deadbolt.exe` on Windows. Prebuilt binaries are also published
in [GitHub Releases](https://github.com/FinSecLabs001/deadbolt_CE/releases);
verify downloaded archives using the release `SHA256SUMS.txt` and the published
Sigstore Cosign signatures/provenance for the release artifacts.

Run the built binary directly, for example:

```sh
target/release/deadbolt --license
target/release/deadbolt scan --out inventory.jsonl
target/release/deadbolt proxy-http --config deadbolt.toml
```

## Starter policy packs

Generate a fail-closed starter in a target directory:

```sh
target/release/deadbolt init --pack default --out ./starter
target/release/deadbolt init --pack owasp-mcp-starter --out ./starter
target/release/deadbolt init --pack read-only-local --out ./starter
```

Use `--force` to replace `deadbolt.policy.yaml` and `deadbolt.toml`. The CLI
prints the deterministic SHA-256 digest of every generated file.

Runnable examples are under [`examples/`](examples/). Compile a policy with:

```sh
target/release/deadbolt policy compile --in examples/filesystem-sandbox.yaml --out policy.rego
```

## CLI synopsis

- `init --pack default|owasp-mcp-starter|read-only-local [--out <dir>] [--force]`
- `policy compile --in <yaml> --out <rego>`
- `wrap-mcp --config <toml> [--mode enforce|shadow] -- <command> [args...]`
- `proxy-http --config <toml> [--mode enforce|shadow]`
- `verify-audit [--file <jsonl>] [<jsonl>...]`
- `scan [--out <jsonl>] [--sign-config <toml>] [--draft-policy <yaml>] [--proc-root <dir>]`
- `verify-scan --file <jsonl> --public-key <hex>`
- `--license`

## MCP quickstart

1. Create a TOML file next to your policy and audit directory:

   ```toml
   policy_path = "policies/default.rego"
   audit_log_path = "var/deadbolt-audit.jsonl"
   enforcement_mode = "enforce"
   allowed_env_prefixes = ["MCP_SECRET_"]
   mcp_secret_names = []
   ```

   Paths are resolved relative to the configuration file. The audit directory
   must already exist. For tools that need credentials, add their environment
   variable names to `mcp_secret_names`; only names matching
   `allowed_env_prefixes` are passed to the child.

   Library callers can additionally set `McpStdioProxy::with_extra_child_env`
   to pass an explicit map of child environment variables after the inherited
   environment is cleared. The map defaults to empty; brokered secrets take
   precedence if a name appears in both.

   MCP tool arguments that look like filesystem paths are checked against
   `allowed_roots`, a top-level list of existing directories (relative paths
   are resolved relative to the configuration file). When omitted, the current
   working directory is the only allowed root. Parent traversal, paths outside
   those roots, and tilde paths are denied. Existing symlinks are resolved before
   checking containment, including for nonexistent write targets. This check is
   not an OS sandbox: filesystem changes after validation can race the child.

2. Wrap your MCP server:

   ```sh
   cargo run -p deadbolt -- wrap-mcp --config deadbolt.toml -- <mcp-command> [args...]
   ```

   Replace the placeholder command and arguments with your MCP server's normal
   stdio invocation. Requests that fail policy evaluation are not forwarded.

## HTTP proxy configuration

Add these settings to the same TOML file to enable `proxy-http`:

```toml
[http_proxy]
bind_address = "127.0.0.1:8080"
upstream_url = "https://upstream.example.invalid"
max_body_bytes = 1048576
upstream_secret_name = "MCP_SECRET_UPSTREAM_TOKEN"
outbound_secret_header = "authorization"
outbound_secret_prefix = "Bearer "
# Optional exact hostnames or IP addresses allowed to resolve to private addresses.
allowed_private_hosts = []
```

The upstream URL, bind address, body limit, and secret-header mapping are
explicit configuration. The URL must not contain embedded credentials. An
optional `control_plane_url` can be set for future managed editions; Community
Edition currently runs standalone.

The proxy resolves the upstream for each request and rejects loopback, private,
link-local and cloud metadata addresses unless the hostname or the individual IP
address is explicitly listed in `allowed_private_hosts`. Every resolved address
must pass the check. Connections are pinned to the checked addresses; redirects
and environment-configured outbound proxies are disabled.

Override TOML values with environment variables prefixed by `DEADBOLT_`.
Nested HTTP settings use a double underscore, for example
`DEADBOLT_HTTP_PROXY__BIND_ADDRESS`.

Run the proxy with:

```sh
cargo run -p deadbolt -- proxy-http --config deadbolt.toml
```

HTTP shutdown is graceful on SIGINT and SIGTERM on Unix-like systems.

## Community Edition quotas

The standalone CLI enforces a maximum of three active sessions, 2,190
agent-hours and 25,000 tool calls per UTC calendar month. Accounting is shared
by CLI processes using the same advisory-locked `~/.deadbolt/ce_usage.json`
file. MCP sessions last for the wrapped process; each valid MCP `tools/call` and
HTTP request is counted, including denied requests. HTTP quota sessions use a
verified session ID when a signed token is supplied, otherwise a hash of the
peer IP and User-Agent; unsigned session and agent IDs are ignored.
They expire after 60 seconds of inactivity. Agent-hours
are rounded up from accumulated active seconds, and limits are checked when
sessions or calls are admitted.

This offline state is per host and home directory, not global multi-node
accounting; global concurrency requires the commercial control plane. The
fallback HTTP identity is not authenticated: clients may share an IP and
User-Agent or change their User-Agent. Local users able to modify or delete the state
file can alter accounting. A crashed MCP process can leave a session in the
state file, conservatively blocking new sessions; state errors fail closed.
Library integrations may opt into commercial soft-cap metering through
`QuotaMode::CommercialSoftCap`.

## Compile a policy

Community Edition can compile basic AgentPolicy YAML files into validated Rego:

```yaml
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
```

Compile it with:

```sh
cargo run -p deadbolt -- policy compile --in deadbolt.policy.yaml --out deadbolt.rego
```

The output includes SHA-256 hashes for the source YAML and generated Rego
bundle. Commercial-only policy fields are rejected by the Community Edition
compiler.

## Verify the audit chain

```sh
cargo run -p deadbolt -- verify-audit var/deadbolt-audit.jsonl [other-node.jsonl ...]
```

The command validates each local chain and any present cross-node session
lineage. It exits `0` for valid logs and `1` for missing, invalid or truncated
steps. The legacy `--file` form remains available for a single log.

## Node identity and session handoff

The CLI creates a persistent node ID and Ed25519 signing key in
`~/.deadbolt/node_id` and `~/.deadbolt/node_signing.key` when not configured.
The key file is created with mode `0600` on Unix. To configure identity and
trust explicitly, add:

```toml
[node]
node_id = "node-b"
signing_key_hex = "<32-byte Ed25519 private key as hex>"

[node.trusted_node_public_keys]
node-a = "<32-byte Ed25519 public key as hex>"
```

Keep signing keys secret. Each receiving node must trust the issuing node's
public key. HTTP clients pass the returned `X-Deadbolt-Session-Token` header
on the next request; MCP clients pass the token from response
`result._meta.deadbolt_session_token` (or `error.data._meta`) in
`params._meta.deadbolt_session_token` on `initialize` or `tools/call`.
Tokens expire after 30 seconds and are single-use on the receiving host.
Invalid tokens are rejected without issuing replacements. Cross-node handoffs
write `SESSION_MIGRATED` events; supply all relevant node logs to
`verify-audit`. Local nonce state cannot prevent replay across different nodes;
multi-node deduplication requires a commercial control plane. Concurrent
requests for the same session can produce stale tokens, which fail closed.
MCP notifications are recorded in the node chain without advancing the session
chain, since notifications cannot carry a refreshed response token.

## Embedding and request mutation

Library users can supply an `Arc<dyn RequestMutator>` with
`McpStdioProxy::with_request_mutator` or `HttpReverseProxy::with_request_mutator`.
The default mutator does nothing. Sanitization hooks run on MCP `tools/call`
params and HTTP headers before canonicalization and policy evaluation; sanitized
values are forwarded. Mutation hooks run after authorization and audit recording,
including for shadow-denied requests, and before forwarding; an error in either
hook prevents forwarding. MCP passes the complete `tools/call` params, including
`_meta`, while HTTP passes outbound headers after the configured secret is inserted.
Decision metadata contains `decision`, `rule_id`, and `request_id`; shadow
denials also include `reason`. Mutators are trusted to modify authorized
requests and must avoid logging injected credentials.

In shadow mode, audit entries include tool name, protocol, HTTP method, URL path,
and argument metadata. `args` maps RFC 6901 JSON pointers (relative to the
arguments or HTTP JSON body, with `""` denoting the root) to objects containing
`type`; strings also have `byte_length`, and numbers have `value`. String and
boolean values are omitted by default. To include literals for selected paths,
configure e.g. `shadow_value_allowlist = ["/region", "/items/0/enabled"]` at
the top level; the default is `[]`. For embedded proxies use
`with_shadow_value_allowlist`. Sensitive keys containing `password`, `secret`,
`token`, `api_key`, `authorization`, or `credential` (case-insensitive,
ignoring separators), and `_meta`, are omitted recursively even if allowlisted.

Strings parseable as SQL also include `sql_statements`, an array of metadata per
statement: `statement_type`, `tables_accessed`, `has_limit`, `limit_value`,
and `has_where_clause`. SQL literals are not recorded, except numeric limits.
The generic SQL parser may not recognize every dialect; unparseable strings have
no SQL metadata. WHERE and LIMIT describe the outer statement, not nested queries;
for set operations, WHERE is true only when every branch has one. Unknown
statement types are reported as `other`. Treat metadata as observation, not an
authorization decision; table names are inferred from the parsed syntax and
CTE references are excluded, without database schema resolution.

Audit logs can still contain sensitive information in paths, table names,
numeric values, or explicitly allowed literals. Existing logs are not rewritten.
Protect them accordingly. Custom policy evaluators should override
`PolicyEvaluator::shadow_mode` when running in shadow mode. The JSONL sink
includes present telemetry and tool names in the hash chain; absent fields are
omitted so existing logs and hashes remain compatible.

## Development checks

From the workspace root, run:

```sh
cargo fmt --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

## Security & Supply-Chain Integrity

See [SECURITY.md](SECURITY.md) for supported versions. Report vulnerabilities
privately to [security@dboltsec.tech](mailto:security@dboltsec.tech).

Versioned GitHub Releases include platform-specific `deadbolt` binaries and
archives, `SHA256SUMS.txt`, and a CycloneDX SBOM (`deadbolt-sbom.cdx.json`).
The archives are also published to the root of the `deadbolt-releases` R2
bucket. Publishing requires the `R2_ENDPOINT_URL`, `R2_ACCESS_KEY_ID`, and
`R2_SECRET_ACCESS_KEY` repository secrets. Download the checksum file and
the release assets you want to verify into the same directory, then verify
their SHA-256 digests:

```sh
sha256sum -c SHA256SUMS.txt
```

Use `sha256sum --ignore-missing -c SHA256SUMS.txt` if you downloaded only some
of the assets. On Windows PowerShell, verify an archive with:

```powershell
(Get-FileHash .\deadbolt-community-0.1.1-windows-x86_64.zip -Algorithm SHA256).Hash
```

Compare the reported hash with the matching entry in `SHA256SUMS.txt`. Review
the CycloneDX SBOM to inspect the components and dependency licenses included
in the release. CI checks Rust formatting, Clippy, tests, known RustSec
advisories, and dependency license compliance; tagged releases publish the
checksums and SBOM alongside the binaries.

## Licensing & Warranty Disclaimer

Deadbolt Community Edition is licensed under the Apache License, Version 2.0.
External pull requests and contributions are currently closed. Report bugs or
request changes through [GitHub Issues](https://github.com/FinSecLabs001/deadbolt_CE/issues);
for commercial support or commercial tiers, visit https://dboltsec.tech.

Pro and Enterprise
commercial binaries, management consoles, and hardened kernel modules are
proprietary software governed by the FinSec Labs Ltd. Commercial EULA
(https://app.dboltsec.tech).

Deadbolt Community Edition is provided AS-IS without warranty. See [LICENSE](LICENSE)
for the applicable Apache License, Version 2.0 terms.

## Links

- [Deadbolt site](https://dboltsec.tech)
- [Management console](https://app.dboltsec.tech)

Copyright © 2026 FinSec Labs Ltd. Licensed under the Apache License, Version 2.0.

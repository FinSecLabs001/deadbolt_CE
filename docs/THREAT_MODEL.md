# Threat Model

## Trusted components

- The native Deadbolt process, the policy compiler/evaluator, and protected local
  configuration and policy files.
- The protected audit directory, optional external hash anchor/checkpoint, and
  optional Ed25519 node/signing key material.
- The local OS, filesystem permissions, Rust runtime, network stack, and
  process identity used by Deadbolt.
- The local operating system account running Deadbolt and the audit directory.
- Optional Ed25519 node signing keys, when key material is protected outside the audit file.
- The Rego compiler and policy evaluator, which fail closed on malformed or undefined policy.

## Untrusted inputs

- MCP and HTTP client context, arguments, headers, and upstream response bodies.
- `LLM`-generated tool calls and returned tool metadata or descriptions.
- MCP child processes and HTTP upstream services.
- Model output containing secrets, hidden Unicode, prompt delimiters, or typosquatted tool names.

Built-in starter packs are untrusted defaults until reviewed: they demonstrate
fail-closed policy structure, MCP metadata and response controls, circuit
breakers, sensitive-tool restrictions, and private-IP/SSRF protections.

Deadbolt performs bounded inspection and canonicalization but does not execute tool arguments outside the configured policy and OS containment. MCP and HTTP payloads must remain within configured limits.

## Mandatory privilege separation

The wrapped agent and child process must run as an unprivileged UID that is not `uid 0`. Policy files, configuration files, audit directories, node signing keys, and SessionHandoff signing material must be protected from modification or replacement by that agent.

Recommended controls:

- Run Deadbolt and the agent under separate non-root users.
- Grant agent access only to its data roots and only read access to policy files.
- Anchor audit final hashes externally or publish signed inventory/node records.
- Restrict environment prefixes used to resolve secrets.

## Residual boundaries

Semantic intent inside valid-syntax tool calls is not reliably inferable. Deadbolt can enforce canonical arguments and known constraints, but cannot prove the meaning of every natural-language request. Pre-existing host compromise, root control, kernel compromise, or access to Deadbolt key material is outside the effective threat boundary. A full audit rewrite can evade local chain verification unless an external SHA-256 or Ed25519 anchor exists.

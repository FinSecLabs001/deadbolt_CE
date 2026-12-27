# Security Policy

Copyright © 2026 FinSec Labs Ltd.

## Reporting a vulnerability

Please report suspected security vulnerabilities privately to
[security@dboltsec.tech](mailto:security@dboltsec.tech). Include the
affected Deadbolt Community Edition (CE) version, the relevant configuration
and environment details, steps to reproduce, and the potential impact. Do not
include secrets or sensitive user data.

Please do not report vulnerabilities through public issues or disclose them
publicly before FinSec Labs Ltd. has had a reasonable opportunity to investigate
and coordinate a fix.

FinSec Labs Ltd. targets:

- Acknowledgment of a report within 48 hours.
- An initial assessment and severity estimate within five business days.
- Status updates at least every 14 days while a report remains open.

These are response targets, not a guarantee of a particular fix or release
date. Remediation timing depends on severity, affected versions, and the
complexity of a safe fix.

## Supported versions

The latest patch release in the `0.1.x` CE version line is supported. Older
patch releases and any version line not explicitly listed here or in a release
notice are unsupported; users should upgrade to the latest supported release.

## Scope

This policy covers security issues in the Deadbolt CE code and its
documented, standalone user-space functionality, including the CLI, policy
evaluation, MCP stdio proxy, HTTP proxy, secret handling, and audit logging.

Deadbolt CE is not an operating-system sandbox: issues that require control of
the invoking user's operating-system account, or arise solely from an
untrusted child process, upstream service, third-party dependency, or
user-authored policy/configuration are outside the product scope unless they
expose a vulnerability in CE itself.

Commercial-tier products and services are outside the scope of this CE policy.
This includes hosted services, management consoles, control planes, and
commercial-only integrations. Report issues affecting those products through
their own published security channel.

Copyright © 2026 FinSec Labs Ltd. Licensed under the Apache License, Version 2.0.

## Public project and support

FinSec Labs Ltd. public website: https://dboltsec.tech  
Hosted application: https://app.dboltsec.tech

For reproducible bugs or security/documentation questions, use the GitHub
Issues templates. Suspected vulnerabilities must be reported privately to
[security@dboltsec.tech](mailto:security@dboltsec.tech); do not disclose an
uncoordinated vulnerability publicly.

## Audit verification

Verify one or more hash-chained JSONL audit files:

```sh
deadbolt verify-audit --file var/deadbolt-audit.jsonl
deadbolt verify-audit var/deadbolt-audit.jsonl
```

Mid-file tampering, truncation, or hash-chain rewrites break the SHA-256 chain
verification. Rewriting the entire file and recomputing every hash is not
detected by local verification alone. Anchor the final hash externally or use
optional Ed25519 node signing and separately protected keys for external
attestation.

## Security scope and non-goals

Deadbolt provides policy enforcement and auditing for MCP stdio and HTTP
traffic from a single native binary with no external runtime service dependency;
it is not an operating-system sandbox. Pre-existing root compromise,
kernel compromise, control of policy/key/audit storage, or bypass of the host
runtime are out of scope. External pull requests and contributions are closed;
use private security reporting or the security/documentation issue templates.

Starter packs are local configuration scaffolds, not certifications or fleet
policy distribution. Generate and review `default`,
`owasp-mcp-starter`, or `read-only-local` before use.

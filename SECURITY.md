# Security Policy

SecretStore is security-sensitive software. Please report vulnerabilities privately before publishing details.

## Reporting a vulnerability

Email: security@studioparkar.com

Please include:

- affected commit or release
- a concise reproduction path
- expected vs observed behavior
- whether raw secret material can reach the CLI, logs, receipts, diagnostics, or agent output
- any relevant crash logs or redacted receipts

Do not include real tokens, private keys, `.p8` files, passphrases, or production vault data in a report.

## Scope

In scope:

- Keychain custody failures
- secure-file material exposure
- authorization/header leakage to CLI or agent output
- redaction bypasses, including encoded variants
- forged or client-supplied identity being trusted for authorization
- exact-rule widening or incorrect rule reuse
- receipt persistence failures that return response bodies anyway
- IPC peer-authentication bypasses
- diagnostics exports containing sensitive material
- lock, pause, revoke, or token/file-version recheck failures

Out of scope:

- attacks requiring a fully compromised local macOS user account with arbitrary code execution and Keychain access already granted
- denial-of-service without secret exposure or policy bypass
- social engineering against users or maintainers
- vulnerabilities in third-party services called through user profiles

## Threat model summary

SecretStore assumes local AI agents are useful but not trusted with raw secret material.

Security boundaries:

- The CLI is an integration surface, not a secret reader.
- The app owns profile secrets and secure-file material.
- The app derives agent identity server-side and ignores client-supplied identity for authorization.
- The broker owns authentication headers and derived credentials.
- Saved rules must be exact and narrow.
- Redaction happens before agent-facing output.
- Receipt failures fail closed before returning response bodies.

Non-goals:

- cloud sync
- remote telemetry
- browser extension injection
- dotenv writing
- secret export paths
- protecting secrets after a user intentionally reveals them outside SecretStore

## Secure development checks

Before proposing security-sensitive changes, run:

```bash
swift build
swift run AgentSecretsCoreChecks
Scripts/package_app.sh
Scripts/smoke_packaged_cli.sh
Scripts/smoke_cli_parser.sh
```

Add or update checks for every broker, redaction, rule, receipt, identity, lock, or secure-file behavior change.

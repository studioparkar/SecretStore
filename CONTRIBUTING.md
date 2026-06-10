# Contributing

Thanks for helping improve SecretStore.

## Security-sensitive changes

Changes to these areas require tests and careful review:

- IPC peer authentication
- agent identity resolution
- Keychain custody
- secure-file encryption and operation execution
- broker validation and error precedence
- exact-rule matching
- redaction
- receipt writing
- lock, pause, revoke, and in-flight rechecks
- diagnostics export

Do not add secret export paths, dotenv writers, environment injection, browser extensions, cloud sync, telemetry, analytics, crash upload, or remote diagnostics.

## Local checks

Run the narrow checks relevant to your change and, before opening a PR, run:

```bash
swift build
swift run AgentSecretsCoreChecks
```

For packaging or CLI changes also run:

```bash
Scripts/package_app.sh
Scripts/smoke_packaged_cli.sh
Scripts/smoke_cli_parser.sh
```

## Coding style

- Prefer fail-closed behavior over fallback behavior.
- Keep rules exact, never broad.
- Keep agent-facing output redacted.
- Keep receipts useful but free of raw secret material.
- Avoid abstractions that obscure the security boundary.

## Disclosure

If you believe you found a vulnerability, do not open a public issue first. See [SECURITY.md](SECURITY.md).

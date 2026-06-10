# SecretStore

SecretStore is a local macOS credential firewall for AI agents. It keeps API tokens and sensitive credential files in app custody while agents request approved, brokered use through a signed CLI.

The design goal is simple: agents may use secrets through narrow, auditable operations, but they should not receive raw secret material.

## What it does

- Stores secret profile values in Apple Keychain.
- Stores sensitive file material as encrypted local blobs with keys held in Keychain.
- Brokers HTTPS profile calls through `agent-secrets` without exposing auth headers to agents.
- Supports exact saved rules for repeat approvals.
- Redacts sensitive response material before returning output to an agent.
- Writes a local receipt for every allow, deny, block, failure, import, replacement, and revoke decision.
- Fails closed when identity, validation, policy, redaction, or receipt persistence is uncertain.

## Trust model

SecretStore is open source so the custody, broker, redaction, and receipt paths can be inspected. Open source does not by itself prove that an App Store or TestFlight binary was built from a particular commit. Official binaries are signed by Studio Parkar; forks and local builds are not official releases.

See:

- [SECURITY.md](SECURITY.md) for threat model and disclosure policy.
- [PRIVACY.md](PRIVACY.md) for local-only data handling.
- [BUILDING.md](BUILDING.md) for local builds.
- [RELEASE.md](RELEASE.md) for signing and App Store release notes.

## Requirements

- macOS 26+
- Swift 6+
- Xcode command line tools

## Quick start

```bash
swift build
swift run AgentSecretsCoreChecks
swift run agent-secrets version --json
Scripts/package_app.sh
```

The packaged app is written to `.build/package/SecretStore.app` by default.

## Repository layout

- `Sources/AgentSecretsApp/` — macOS SwiftUI app.
- `Sources/AgentSecretsCLI/` — `agent-secrets` CLI.
- `Sources/AgentSecretsCore/` — broker, IPC, identity, Keychain, SQLite metadata, redaction, diagnostics, secure-file runtime.
- `Sources/AgentSecretsCoreChecks/` — executable acceptance/core checks.
- `Resources/` — entitlements and app bundle Info.plist.
- `Scripts/` — local packaging and smoke checks.
- `skills/agent-secrets/` — installable agent instructions.
- `docs/` — user-facing documentation.

## License

Apache License 2.0. See [LICENSE](LICENSE).

The SecretStore name, app icon, and Studio Parkar marks are trademarks of Studio Parkar. The code is open source; the official product branding is not a grant to publish confusingly similar official-looking builds.

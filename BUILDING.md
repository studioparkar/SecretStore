# Building SecretStore

## Requirements

- macOS 26+
- Swift 6+
- Xcode command line tools

Install command line tools if needed:

```bash
xcode-select --install
```

## Build with SwiftPM

```bash
swift build
swift run AgentSecretsCoreChecks
swift run agent-secrets version --json
```

## Package a local app bundle

```bash
Scripts/package_app.sh
```

This writes `.build/package/SecretStore.app` and embeds the matching `agent-secrets` CLI at:

```text
SecretStore.app/Contents/Resources/bin/agent-secrets
```

By default the package script uses ad-hoc signing (`AGENTSECRETS_SIGN_IDENTITY=-`) and strips app entitlements for local smoke testing.

## Smoke checks

```bash
Scripts/package_app.sh
Scripts/smoke_packaged_cli.sh
Scripts/smoke_cli_parser.sh
```

## Xcode project

The repository includes `AgentSecrets.xcodeproj` for app development. If you regenerate it from `project.yml`, set your own development team and bundle identifiers.

## Signing variables

Useful environment variables:

```bash
AGENTSECRETS_BUNDLE_ID=com.example.agentsecrets
AGENTSECRETS_CLI_IDENTIFIER=com.example.agentsecrets.cli
AGENTSECRETS_APP_IDENTIFIER_PREFIX=YOURTEAMID.
AGENTSECRETS_SIGN_IDENTITY="Developer ID Application: Example Team"
```

For App Store or Developer ID releases, use your own App Identifier Prefix, provisioning setup, Keychain access group, and hardened-runtime signing identity.

## Runtime paths

Default local runtime paths:

```text
~/Library/Application Support/AgentSecrets/metadata.sqlite
~/Library/Application Support/AgentSecrets/SecureFiles/
~/Library/Group Containers/<app-group-id>/daemon.sock
~/Library/Group Containers/<app-group-id>/bin/agent-secrets
~/.local/bin/agent-secrets
```

Official Studio Parkar builds use Studio Parkar identifiers. Forks should use their own identifiers to avoid confusing local data, Keychain groups, and bundle ownership.

# Building SecretStore

This guide is for reviewing and testing SecretStore from source. A self-built copy is not the Mac App Store product: it is not signed by Studio Parkar, it uses a separate vault, and it is not supported as a replacement for the App Store build.

## Requirements

- macOS 26 or later. `Package.swift` and `project.yml` both target macOS 26.0.
- Xcode 26 with its Swift 6 toolchain (`Package.swift` uses `swift-tools-version: 6.0`). For SwiftPM builds the Xcode command line tools are enough:

  ```bash
  xcode-select --install
  ```

- `python3`, `sips` and `iconutil` for `Scripts/package_app.sh`. `sips` and `iconutil` ship with macOS.

## Build with SwiftPM

```bash
swift build
swift run agent-secrets version --json
```

SwiftPM products, from `Package.swift`:

| Product | Source | Purpose |
| --- | --- | --- |
| `AgentSecretsApp` | `Sources/AgentSecretsApp/` | SecretStore macOS app |
| `agent-secrets` | `Sources/AgentSecretsCLI/` | the CLI agents call |
| `AgentSecretsCore` | `Sources/AgentSecretsCore/` | broker, IPC, identity, Keychain, SQLite metadata, redaction, secure files |
| `AgentSecretsCoreChecks` | `Sources/AgentSecretsCoreChecks/` | executable core checks |

## Run the core checks

```bash
swift run AgentSecretsCoreChecks
```

The checks are an executable target rather than an XCTest bundle. The Keychain runtime checks skip when the host process lacks the Keychain entitlement, which is expected for an unsigned `swift run`. The other checks still run.

## Package an app bundle

```bash
Scripts/package_app.sh
```

The script builds `AgentSecretsApp` and `agent-secrets` with SwiftPM, assembles `.build/package/SecretStore.app`, embeds the CLI at:

```text
SecretStore.app/Contents/Resources/bin/agent-secrets
```

and copies in the agent skill (`skills/agent-secrets/SKILL.md`), the privacy manifest and a generated app icon. It signs the CLI, the app executable and the bundle with the hardened runtime, then runs `codesign --verify --deep --strict` and prints the bundle path. The build number is a UTC timestamp (`YYYYMMDDHHMM`).

By default the script signs ad hoc (`AGENTSECRETS_SIGN_IDENTITY=-`). Ad-hoc builds are signed with an empty entitlements file, so they run without the sandbox, the app group and the Keychain access group. Set a real signing identity to sign with `Resources/Entitlements/AgentSecretsApp.entitlements` and `Resources/Entitlements/AgentSecretsCLI.entitlements` and a secure timestamp.

### Environment variables read by `Scripts/package_app.sh`

| Variable | Default | Effect |
| --- | --- | --- |
| `CONFIGURATION` | `debug` | `debug` or `release`. `release` refuses ad-hoc signing. |
| `AGENTSECRETS_SIGN_IDENTITY` | `-` (ad hoc) | `codesign` identity, for example a Developer ID Application identity. |
| `AGENTSECRETS_APP_IDENTIFIER_PREFIX` | Studio Parkar's prefix | Replaces `$(AppIdentifierPrefix)` in the app entitlements (your Team ID followed by a `.`). Used only with a real signing identity. |
| `AGENTSECRETS_BUNDLE_ID` | `com.studioparkar.agentsecrets` | App bundle identifier and signing identifier. |
| `AGENTSECRETS_CLI_IDENTIFIER` | `com.agentsecrets.cli` | CLI signing identifier, also written to `Info.plist`. |
| `AGENTSECRETS_CLI_TEAM_ID` | unset | Optional; written to `Info.plist` as `AgentSecretsCLITeamIdentifier`. |
| `AGENTSECRETS_CLI_REQUIREMENT` | unset | Optional; written to `Info.plist` as `AgentSecretsCLIDesignatedRequirement`. |
| `MARKETING_VERSION` | `1.0` | `CFBundleShortVersionString`. |
| `OUTPUT_DIR` | `.build/package` | Where `SecretStore.app` is written. |

Example with a Developer ID identity:

```bash
CONFIGURATION=release \
AGENTSECRETS_SIGN_IDENTITY="Developer ID Application: Example (TEAMID1234)" \
AGENTSECRETS_APP_IDENTIFIER_PREFIX="TEAMID1234." \
Scripts/package_app.sh
```

`Scripts/notarize_app.sh` packages a release build, submits it with `xcrun notarytool`, staples it and checks it with `spctl`. It requires `AGENTSECRETS_SIGN_IDENTITY` and `AGENTSECRETS_NOTARY_PROFILE` (the name of a `notarytool` keychain profile).

## Smoke checks for a packaged app

```bash
Scripts/package_app.sh
Scripts/smoke_cli_parser.sh
Scripts/smoke_packaged_cli.sh
```

Both smoke scripts default to `.build/package/SecretStore.app` and accept a bundle path as their first argument. `Scripts/smoke_packaged_cli.sh` launches the packaged app and talks to it over its IPC socket. It exits if a SecretStore broker is already running, so run it in a clean macOS user account.

`Scripts/run_local_verification.sh` runs `swift build`, the core checks, packaging and both smoke scripts in sequence.

## Xcode project

`AgentSecrets.xcodeproj` is described by `project.yml`. Open the project and use the shared `AgentSecretsApp` scheme, which builds the app and the `agent-secrets` CLI. Run uses the Debug configuration and Archive uses Release. A second shared scheme, `AgentSecretsCoreChecks`, runs the core checks.

The Xcode build embeds the CLI at `SecretStore.app/Contents/MacOS/agent-secrets`. Release builds compile with the `APP_STORE` condition, which selects the Mac App Store behaviour (for example, the CLI is run from inside the app instead of installed as a managed copy). SwiftPM builds and `Scripts/package_app.sh` do not set `APP_STORE`, so they produce the standalone variant.

The project is configured for Studio Parkar's development team. Signing it yourself requires your own team, and the app group and Keychain access group in the entitlements are bound to Studio Parkar's Team ID, so a build signed by another team cannot use those identifiers unchanged.

### App icon

The app icon is the layered Icon Composer file `Sources/AppIcon-agent.icon` (SVG layers on a blue fill). Xcode compiles it into `Assets.car`, so macOS renders the Liquid Glass, dark and tinted variants. The flat PNGs in `Sources/AppIcon.xcassets/AppIcon.appiconset/` and the site icons are fallbacks rendered from it; they also feed the `.icns` built by the "Generate app icon" phase and by `Scripts/package_app.sh`. After editing the `.icon` in Icon Composer, regenerate them:

```bash
Scripts/render_app_icon.sh
```

## Why a self-built copy starts with a fresh vault

SecretStore keeps secrets in a Keychain access group bound to Studio Parkar's Team ID, and the sandboxed app keeps its metadata in its own container. A self-built copy does not carry that team-bound Keychain access group, so it cannot read the vault of an installed App Store copy. It shows **Set Up Vault** and starts empty. This is intended: one signed app cannot open another app's secrets.

Do not move vault files between builds by hand. Quit every running SecretStore process before launching a different build, because a stale process can keep serving the old vault.

A self-built standalone copy also cannot use **Install CLI** to install a managed CLI. The installer only accepts a CLI signed with Studio Parkar's CLI identifier and Team ID (see `Sources/AgentSecretsCore/CLISignatureMetadata.swift`). Run the bundled CLI by its full path instead:

```bash
.build/package/SecretStore.app/Contents/Resources/bin/agent-secrets version --json
```

## Runtime paths

Standalone builds keep their data under `~/Library/Application Support/AgentSecrets/` (SQLite metadata and encrypted secure files) and `~/Library/Group Containers/ZS25A3DDRL.com.studioparkar.agentsecrets/` (the IPC socket `daemon.sock` and the managed CLI at `bin/agent-secrets`). Sandboxed builds use the app container for Application Support. **Settings → Runtime Info** shows the exact paths the running app uses.

## Self-built copies are not the product

The paid, signed SecretStore on the Mac App Store is the product Studio Parkar supports. Builds from this repository are for reading, reviewing and testing the code. Don't redistribute them under the SecretStore name or icon; see [NOTICE](NOTICE).

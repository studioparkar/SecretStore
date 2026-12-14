# Repository Guidelines

## Project Overview

This repository implements **SecretStore** (originally specified as "Agent Secrets Manager"): a local macOS credential firewall that lets AI agents call HTTPS APIs through a signed Swift CLI without receiving raw secrets. The product is `SecretStore.app` plus the `agent-secrets` CLI, with secrets in Apple Keychain, metadata in local SQLite, user approval prompts, exact saved rules, redacted responses, and receipts for every attempt.

Naming: **SecretStore** is the only public product name (app, App Store, docs, UI copy, marketing). `agent-secrets` is used only as the CLI command and skill name. `AgentSecrets*` survives only in internal identifiers: SwiftPM/Xcode module and target names, `com.studioparkar.agentsecrets` bundle/group identifiers, the Keychain access group, `~/Library/Application Support/AgentSecrets/`, and the group-container paths. Do not rename those identifiers, because doing so orphans existing vaults and Keychain items. Do not reintroduce "Agent Secrets" as a user-facing name.

## Architecture & Data Flow

Target architecture from the PRD:

```text
Agent process
  -> signed agent-secrets CLI
    -> local IPC
      -> SecretStore.app IPCServer
        -> server-side peer authentication
        -> server-side invoking process identity resolution
        -> LocalBroker
          -> AppLock / pause / validation checks
          -> MetadataStore exact-rule check
          -> SwiftUI approval if needed
          -> KeychainStore reads secret inside app process
          -> HTTPBrokerClient sends HTTPS request
          -> in-flight safety re-check
          -> Redactor cleans result
          -> ReceiptWriter records attempt
    <- redacted JSON response
<- agent receives response without secret
```

Key target modules:

- `SecretStore.app` / SwiftUI app: vault UI, approval prompts, receipts, agents, settings, menu bar, lock state.
- `agent-secrets` / signed Swift CLI: supported agent integration surface.
- `IPCServer`: local-only IPC with mandatory server-side peer authentication.
- `AgentIdentityResolver`: derives CLI peer and invoking parent process identity server-side.
- `LocalBroker`: validation, policy, approvals, HTTP execution, in-flight rechecks.
- `KeychainStore`: secret CRUD in Apple Keychain only.
- `MetadataStore`: SQLite profiles, agents, rules, receipts, settings, retention.
- `Redactor`: fail-closed redaction before any agent-facing output, errors, receipts, or diagnostics.

Non-negotiable data-flow rules: CLI never reads Keychain; app never trusts client-supplied identity; broker owns auth headers; saved rules are exact and narrow; receipt failures fail closed before returning response bodies.

## Key Directories

Main implementation paths:

- `Sources/AgentSecretsApp/` — macOS SwiftUI app target, app model/runtime, and required screens.
- `Sources/AgentSecretsCLI/` — `agent-secrets` executable target and CLI contract.
- `skills/agent-secrets/SKILL.md` — installable agent-facing instructions for safe CLI preflight, supported JSON/flag contracts, no-auth-header rules, and response handling.
- `Sources/AgentSecretsCore/` — shared modules: broker, IPC, identity, Keychain, SQLite metadata, redaction, diagnostics, utilities.
- `Sources/AgentSecretsCoreChecks/` — executable acceptance/core checks used because this toolchain lacks XCTest/Swift Testing modules.
- `Resources/Entitlements/` and `Resources/Packaging/` — signing entitlements and app bundle Info.plist.
- `Scripts/package_app.sh` — release/debug app bundling and codesigning script.
- `agent_secrets_manager_build_ready_prd_v3.md` — authoritative product/security specification.

Do not add cross-platform shells, Rust, Tauri/Electron, Node/Bun tooling, cloud services, OAuth flows, browser extensions, dotenv writers, or secret export paths.

## Development Commands

Use SwiftPM. Verified commands:

```bash
swift build
swift run AgentSecretsCoreChecks
swift run agent-secrets version --json
Scripts/package_app.sh
```

CLI contract to implement:

```bash
agent-secrets profiles --json
agent-secrets files --json
agent-secrets call --json < request.json
agent-secrets call --profile <id-or-name> --purpose <text> --method <GET|POST|PUT|PATCH|DELETE> --path <path> [--body <file>] [--header "Name: Value"]
agent-secrets operate --json < operation.json
agent-secrets version --json
```

Forbidden commands must never exist: `get-secret`, `export-secret`, `reveal-secret`, `copy-secret`, `inject-env`, `write-dotenv`, `print-token`, `dump-keychain`, or equivalents under other names.

## Code Conventions & Common Patterns

- Language/platform: Swift and SwiftUI only; macOS native app only.
- Security default: fail closed when identity, validation, policy, redaction, or receipt writing is uncertain.
- Secrets: store secret values only in Keychain with device-only accessibility and app-bound access control; never store secrets in SQLite, logs, receipts, diagnostics, environment variables, or CLI output.
- Identity: derive direct IPC peer and invoking process identity server-side; ignore client-supplied fingerprints, paths, PIDs, signing status, or display names except as diagnostics.
- Request context (`request_context`, `AGENTSECRETS_HARNESS_NAME`, `AGENTSECRETS_HARNESS_SESSION_ID`, and compatible harness env vars) is sanitized audit metadata only. It must never carry secrets and must never replace server-derived agent identity.
- Rules: exact-match only on server-derived agent fingerprint, profile, method, host, exact path including query, request body SHA-256, auth type, and token version.
- Validation precedence matters: peer auth, protocol version, lock/pause, profile resolution/status, request validation, URL/header/body checks, exact rule, approval, HTTP, response validation, in-flight recheck, redaction, receipt write.
- HTTP broker: HTTPS only; path must start with `/`; reject fragments/userinfo/cross-host redirects; allow only `GET`, `POST`, `PUT`, `PATCH`, `DELETE`; warn on destructive methods.
- Headers: agents may provide only safe headers. Broker owns `Authorization`, `Cookie`, `Proxy-Authorization`, `X-API-Key`, `X-Auth-Token`, `Host`, length/transfer/connection headers, and custom auth header names.
- Redaction: scan raw, bearer, percent-encoded, JSON-escaped, and Base64 token variants; remove sensitive response headers; if redaction fails, return no body.
- Persistence: SQLite writes involving token rotation, profile deletion, rule revocation, and receipts should be transactional.
- UI/state: app locks on launch, idle timeout, manual lock, macOS session lock, and sleep; locked or paused state blocks saved rules and drops in-flight responses.

## Important Files

- `Package.swift` — SwiftPM targets/products for app, CLI, core library, and checks.
- `Sources/AgentSecretsApp/AgentSecretsApp.swift` — macOS app entry point and menu bar commands.
- `Sources/AgentSecretsCore/LocalBroker.swift` — PRD error precedence, policy, approval, HTTP, redaction, receipt flow.
- `Sources/AgentSecretsCore/IPCServer.swift` — local Unix-socket IPC with peer UID/PID and code-signing policy.
- `Sources/AgentSecretsCore/MetadataStore.swift` — SQLite schema, migrations, profiles, agents, rules, receipts, retention.
- `Sources/AgentSecretsCore/KeychainStore.swift` — Keychain secret and lock-item custody.
- `Sources/AgentSecretsCLI/main.swift` — supported CLI commands only.
- `skills/agent-secrets/SKILL.md` — canonical installable skill for agents; keep it aligned with the CLI contract, forbidden-command list, and security boundaries in this file.
- `Scripts/package_app.sh` — builds `SecretStore.app`, embeds `agent-secrets`, signs both, and verifies the bundle.
- `agent_secrets_manager_build_ready_prd_v3.md` — complete product specification and definition of done.
- `LICENSE.md` — FSL-1.1-ALv2 for the repository. `Sources/AgentSecretsCLI/LICENSE` and `skills/agent-secrets/LICENSE` put those directories under MIT; the CLI binary still links the FSL-licensed core.
- `SECURITY.md` — private vulnerability reporting, response targets, and scope. Keep its scope aligned with the PRD threat model and the security invariants above.

Important target runtime paths from the PRD:

- App support: `~/Library/Application Support/AgentSecrets/`
- SQLite: `~/Library/Application Support/AgentSecrets/metadata.sqlite`
- Shared group container: `~/Library/Group Containers/ZS25A3DDRL.com.studioparkar.agentsecrets/`
- Managed CLI binary: `~/Library/Group Containers/ZS25A3DDRL.com.studioparkar.agentsecrets/bin/agent-secrets`
- IPC socket: `~/Library/Group Containers/ZS25A3DDRL.com.studioparkar.agentsecrets/daemon.sock`
- If `agent-secrets` is not on `PATH`, invoke the managed binary by full path or add `~/Library/Group Containers/ZS25A3DDRL.com.studioparkar.agentsecrets/bin` to `PATH` manually.

## Runtime/Tooling Preferences

 - Required runtime/toolchain: macOS, Swift, SwiftUI, Apple Keychain, SQLite, LocalAuthentication, URLSession, code signing/hardened runtime/notarization for release.
 - Package/build system: SwiftPM. `Scripts/package_app.sh` builds app and CLI from the same Swift project, embeds the CLI in the app bundle, applies hardened-runtime codesigning, and verifies the bundle. Set `AGENTSECRETS_SIGN_IDENTITY` for Developer ID signing; default `-` performs ad-hoc local signing.
 - For local developer installs that must reuse an existing vault in `~/Library/Application Support/AgentSecrets/` and the existing Keychain access group, use the Xcode `Debug` build with `Resources/Entitlements/AgentSecretsApp.Debug.entitlements` and `Resources/Entitlements/AgentSecretsCLI.Debug.entitlements`. The ad-hoc `package_app.sh` output is suitable for packaging smoke checks and clean-user testing, but it will not reopen an existing vault because it does not carry the team-bound Keychain access group entitlement.
 - IPC must support server-side peer credentials and code-signing validation. A raw Unix socket path with `0600` permissions is not sufficient identity proof; use signed local XPC if public macOS socket APIs cannot provide the required peer identity.
 - No telemetry, analytics, crash upload, cloud sync, account login, remote diagnostics, generated network clients, or cross-platform abstractions.
 - Development signing is acceptable for local testing only when the app and CLI keep the intended runtime paths and Keychain access group. Release builds must be signed, hardened, sandboxed as required, and notarized.

## Testing & QA

Run `swift run AgentSecretsCoreChecks` for current automated coverage. This environment lacks XCTest/Swift Testing modules, so checks are packaged as an executable target.

Minimum unit coverage:

- Keychain create/read/replace/delete attributes and access-control failure.
- SQLite migrations, constraints, token rotation, deletion cleanup, retention purge.
- Purpose normalization, profile resolution, base64/body limits, URL resolution, unsafe-header rejection.
- Exact rule matching and revoked/expired/token-version mismatch behavior.
- Redaction variants and fail-closed behavior.
- Receipt writing for every decision type.

Minimum integration coverage:

- Fake IPC clients cannot forge identity and are rejected before request processing.
- Official CLI peer authenticates; invoking parent identity is derived server-side.
- CLI profile listing never returns secrets.
- Error precedence cases: incompatible version, locked vault, paused state, unknown/ambiguous profile, unsafe headers, oversized body.
- Approval decisions, prompt timeout/rate limit, exact temporary/persistent rules, body-hash changes, token rotation.
- Unsupported/binary/oversized responses, encoded-token redaction, in-flight lock/pause/revoke/drop behavior.
- Diagnostics export contains no secrets, auth headers, bodies, Keychain references, passphrase verifier material, or LocalAuthentication tokens.

Manual acceptance must run on a clean macOS user account after implementation: install/launch app, create passphrase, add GitHub profile, install CLI, list profiles, make approved call, verify receipts/rules/pause/revoke/token rotation/diagnostics/delete flow, and confirm `secret_exposed:false` throughout.

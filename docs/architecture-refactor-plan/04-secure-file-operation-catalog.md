# Phase 4 — Finish Secure File Operation Catalog

## Goal

Make secure file operation behavior local to a deep catalog module. Adding or enabling a secure file operation should not require edits across broker flow, CLI preflight, descriptor construction, approval facts, execution dispatch, and redaction-sensitive value handling.

## Problem

Secure file operation knowledge is currently split across modules:

- request validation in CLI preflight and server-side code
- descriptor construction in broker/catalog code
- operation dispatch in `DefaultSecureFileOperator`
- material inspection in `SecretMaterialInspector`
- metadata collection in SwiftUI import views
- sensitive derived values in execution results

This is shallow because each operation is a cross-file convention rather than a deep module.

## Desired depth

The secure file operation catalog should own operation-specific:

- request shape validation
- supported/unsupported decision
- material type requirements
- descriptor facts
- approval facts
- plaintext requirement
- execution dispatch
- sensitive values for redaction
- result facts used by Receipt audit

The brokered attempt flow should consume a prepared operation plan. It should not know App Store Connect host names, whether plaintext is required, or how operation descriptors are built.

## Current operation expectations

Supported:

- `public_fingerprint`
- `app_store_connect_call`

Unsupported until deliberately implemented:

- `apns_request`
- `google_service_account_call`

## Work plan

1. Confirm `SecureFileOperationCatalog.swift` is the module seam.

   It should expose a small interface to prepare and execute an operation plan. Callers should not need operation-specific switch logic.

2. Move server-side validation fully behind the catalog.

   Server-side validation must remain authoritative. CLI validation is only preflight.

   Preserve rules:

   - `public_fingerprint`: no method, no path, no headers, no body
   - `app_store_connect_call`: requires method and path, validates HTTPS path through fixed App Store Connect host, rejects unsafe headers, enforces body limit
   - unsupported operations return `UNSUPPORTED_OPERATION`

3. Make catalog own approval facts.

   Approval facts include:

   - destructive flag
   - operation label
   - any operation-specific display facts that do not belong in SwiftUI

4. Make catalog own descriptor facts.

   The catalog should produce the secure file operation descriptor used by Exact rules. The descriptor should include operation-specific canonical facts, including request headers when they affect exactness.

5. Clarify execution Adapter.

   Either keep `DefaultSecureFileOperator` as an execution Adapter behind the catalog seam, or fold dispatch into catalog if the current split remains shallow. The key is that callers should not switch on operation type to execute.

6. Move sensitive value handling into operation result facts.

   App Store Connect JWTs and future derived credentials must travel as sensitive values for redaction. Callers must not reconstruct or guess them.

7. Align CLI preflight with catalog rules.

   CLI should call shared validation helpers from the catalog or protocol model where practical. The app must still validate server-side.

8. Add operation-focused checks.

   Cover:

   - public fingerprint plan has no method/path/body hash
   - public fingerprint requires no plaintext
   - public fingerprint returns only public fingerprint facts
   - App Store Connect plan uses `api.appstoreconnect.apple.com`
   - App Store Connect rejects wrong material type
   - App Store Connect generated JWT is redacted from body/header results
   - unsupported APNs returns `UNSUPPORTED_OPERATION`
   - unsupported Google returns `UNSUPPORTED_OPERATION`
   - changing body changes input hash
   - changing operation path changes operation descriptor hash
   - unsafe headers are rejected server-side

## Files likely touched

- `Sources/AgentSecretsCore/SecureFileOperationCatalog.swift`
- `Sources/AgentSecretsCore/DefaultSecureFileOperator.swift`
- `Sources/AgentSecretsCore/SecureFileOperations.swift`
- `Sources/AgentSecretsCore/LocalBroker.swift`
- `Sources/AgentSecretsCore/BrokeredAttemptFlow.swift` if Phase 1 exists
- `Sources/AgentSecretsCLI/main.swift`
- `Sources/AgentSecretsCore/SecretMaterialInspector.swift`
- `Sources/AgentSecretsCoreChecks/main.swift`

## Non-goals

- Do not add generic file read operations.
- Do not add arbitrary signing.
- Do not expose plaintext Secure file bytes.
- Do not expose generated JWTs or access tokens.
- Do not implement APNs or Google unless separately planned.
- Do not broaden Exact rules for secure file operations.

## This phase is considered done when

- `LocalBroker` / `BrokeredAttemptFlow` does not contain operation-specific switch logic for descriptor facts, approval facts, plaintext requirements, or execution dispatch.
- Secure file operation validation is authoritative server-side behind the catalog seam.
- CLI preflight is aligned with catalog validation without becoming trusted validation.
- App Store Connect sensitive derived values are redacted through operation result sensitive values.
- Adding a future operation would primarily add one operation implementation and catalog registration.
- Focused checks cover all supported and unsupported operation behavior listed above.
- `swift build` passes.
- `swift run AgentSecretsCoreChecks` passes.
- `swift run agent-secrets version --json` passes.
- `Scripts/smoke_cli_parser.sh` passes.

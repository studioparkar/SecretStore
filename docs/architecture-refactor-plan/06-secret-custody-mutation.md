# Phase 6 — Concentrate Secret Custody Mutations

## Goal

Create one deep module for Secret profile and Secure file custody mutations. The module should own sequencing across SQLite metadata, Keychain material, encrypted blobs, Exact rule revocation, Receipt audit, rollback, and returned snapshots.

## Problem

Custody side effects are split across several modules:

- `MetadataStore.rotateToken` knows about Keychain.
- `MetadataStore.deleteProfile` knows about Keychain.
- `SecureFileVault` knows about encrypted blobs, Keychain file keys, metadata rows, rule revocation, and rollback.
- `VaultActions` knows about app mutation sequencing and Receipt construction.
- `AppModel` still applies UI state and sometimes owns mutation edge behavior.

This is shallow because persistence modules own workflow decisions and callers must understand sequencing across multiple storage mechanisms.

## Desired depth

Create a module such as:

- `Sources/AgentSecretsCore/SecretCustodyMutations.swift`

or app-scoped if app concerns remain:

- `Sources/AgentSecretsApp/SecretCustodyActions.swift`

Prefer core if the module can stay UI-free.

The module should own:

- Secret profile create
- Secret profile metadata update
- token replace/rotation
- Secret profile disable/enable
- Secret profile delete
- Secret profile rule revocation
- Secure file import
- Secure file replace
- Secure file metadata update
- Secure file disable/enable
- Secure file delete
- Secure file rule revocation
- rollback for multi-store writes
- Receipt audit calls
- post-mutation snapshot or delta

Adapters behind the seam:

- `MetadataStore` for SQLite rows
- `KeychainStore` for raw secret values and Secure file keys
- blob storage for encrypted Secure file material
- `ReceiptWriting` or `ReceiptAudit` for receipts
- `ExactRules` / metadata persistence for revocation

## Work plan

1. Identify current custody workflows.

   Inventory methods in:

   - `VaultActions.swift`
   - `MetadataStore.swift`
   - `SecureFileVault.swift`
   - `AppModel.swift`

2. Pull Keychain-aware profile workflows out of `MetadataStore`.

   `MetadataStore` should not accept `KeychainStore` as a parameter for profile rotation or deletion. Move these workflows to custody mutation module:

   - load previous secret
   - update metadata token version
   - update Keychain secret
   - revoke Exact rules
   - write Receipt
   - rollback metadata/Keychain on failure

3. Pull Secure file lifecycle workflow up from `SecureFileVault` where appropriate.

   Decide the deeper split:

   - `SecureFileVault` may remain the encrypted blob/key helper.
   - custody mutation module owns the lifecycle transaction: blob write, key write, metadata row, rule revocation, Receipt audit, cleanup/rollback.

   Avoid leaving `SecureFileVault` as a second workflow owner if it continues to own both storage details and user-visible mutation sequencing.

4. Route receipts through `ReceiptAudit`.

   Custody mutation module should not construct Receipt fields manually.

5. Preserve snapshot behavior for AppModel.

   The module should return enough projection for AppModel to update:

   - profiles
   - Secure files
   - access rules
   - operation rules
   - receipts
   - selected profile ID
   - selected Secure file ID
   - user-facing validation message where needed

6. Add failure-injection tests.

   Add focused checks with fake Adapters for:

   - profile create cleans Keychain if metadata write fails
   - token rotation restores previous Keychain secret if metadata transaction fails
   - token rotation revokes Exact rules only on success
   - profile deletion restores Keychain if metadata update fails
   - Secure file import removes blob and Keychain key if metadata write fails
   - Secure file replace restores previous blob/key if metadata write fails
   - Secure file delete handles missing blob/key without exposing secrets
   - all mutation receipts have `secretExposed == false`

## Files likely touched

- `Sources/AgentSecretsCore/SecretCustodyMutations.swift` or `Sources/AgentSecretsApp/SecretCustodyActions.swift` new
- `Sources/AgentSecretsApp/VaultActions.swift`
- `Sources/AgentSecretsApp/AppModel.swift`
- `Sources/AgentSecretsCore/MetadataStore.swift`
- `Sources/AgentSecretsCore/SecureFileVault.swift`
- `Sources/AgentSecretsCore/KeychainStore.swift`
- `Sources/AgentSecretsCore/ReceiptAudit.swift`
- `Sources/AgentSecretsCoreChecks/main.swift`

## Non-goals

- Do not add secret export paths.
- Do not write raw secrets to SQLite, receipts, diagnostics, logs, environment variables, or CLI output.
- Do not weaken Keychain custody.
- Do not move UI sheet state into core.
- Do not remove transactional behavior.

## This phase is considered done when

- `MetadataStore` no longer depends on `KeychainStore` for profile rotation or deletion workflows.
- Secure file lifecycle workflow has one clear owner; encrypted blob/key helpers are not also user-visible mutation workflow owners unless that depth is justified.
- Rollback behavior is tested through the custody mutation module Interface.
- Rule revocation and Receipt audit calls are local to the custody mutation workflow.
- `VaultActions` delegates custody work instead of manually sequencing SQLite, Keychain, blob, rules, and receipts.
- No raw secret material is introduced into non-Keychain persistence or output.
- `swift build` passes.
- `swift run AgentSecretsCoreChecks` passes.
- `swift run agent-secrets version --json` passes.

# Phase 2 — Make Receipt Audit Own All Production Receipts

## Goal

Make `ReceiptAudit` the locality point for every production Receipt, not only brokered attempt receipts.

## Problem

`ReceiptAudit` already improves brokered attempts, but production `Receipt(...)` construction still exists in app-facing mutation paths. That means receipt invariants are split across modules.

Current leakage likely includes:

- `VaultActions` user test receipts
- profile deletion / rotation receipts
- rule revoke receipts
- secure file import / replace / delete receipts
- CLI install receipts
- diagnostics export receipts
- pause/system receipts
- legacy approval prompt branch in `AppModel`

This is shallow because every caller must understand Receipt fields, target-kind normalization, redaction status, `secretExposed`, snapshots, source values, and result/error mapping.

## Desired module depth

`ReceiptAudit` should own:

- target kind normalization
- `secretExposed == false`
- profile-vs-secure-file field clearing
- request context validation and copying
- Agent profile snapshot enrichment
- decision mapping
- error mapping
- redaction status rules
- system/user mutation receipt shaping
- fail-closed persistence rules where a response body might otherwise be returned

Persistence remains behind the `ReceiptWriting` seam.

## Work plan

1. Inventory production Receipt construction.

   Run:

   ```bash
   rg "Receipt\\(" Sources/AgentSecretsApp Sources/AgentSecretsCore
   ```

   Classify each occurrence:

   - production receipt shaping
   - model initializer in `Models.swift`
   - test fixture
   - migration/sample data

2. Add audit methods for app-facing mutations.

   Add focused methods to `ReceiptAudit` for:

   - profile created/updated if a receipt is needed
   - profile tested
   - token rotated
   - profile deleted
   - profile rules revoked
   - agent rules revoked
   - secure file imported
   - secure file replaced
   - secure file deleted
   - CLI install attempted
   - diagnostics exported
   - global pause/resume system event

   Keep method names in domain language: Secret profile, Secure file, Agent profile, Exact rule, Receipt.

3. Refactor `VaultActions`.

   `VaultActions` should ask `ReceiptAudit` to record audit outcomes. It should not know receipt field layout.

4. Remove legacy approval receipt/rule path from `AppModel` if it is no longer reachable.

   If `AppModel.decideApproval` always completes a pending continuation from the brokered attempt path, delete the branch that manually writes rules and receipts. If it is still reachable, route it through `ReceiptAudit` and `ExactRules`.

5. Keep receipt write failures fail-closed.

   For mutations that do not return agent-facing bodies, user-facing error behavior can stay app-friendly. For any path that would return body/headers to an agent, receipt failure must still return no body and no headers.

6. Add checks.

   Add focused checks for all production receipt families:

   - `secretExposed` always false
   - profile receipts clear secure-file fields
   - secure-file receipts clear profile fields
   - diagnostics export receipt has no secret-bearing fields
   - CLI install failure receipt has no body or secret fields
   - rule revoke receipt links the rule ID where applicable
   - user test receipt records status and redaction status correctly without storing bodies

## Files likely touched

- `Sources/AgentSecretsCore/ReceiptAudit.swift`
- `Sources/AgentSecretsApp/VaultActions.swift`
- `Sources/AgentSecretsApp/AppModel.swift`
- `Sources/AgentSecretsCore/Models.swift`
- `Sources/AgentSecretsCoreChecks/main.swift`

## Non-goals

- Do not change the SQLite receipt schema unless a needed field is missing.
- Do not store response bodies or request bodies in receipts.
- Do not add secret material snapshots.
- Do not change CLI response JSON.

## This phase is considered done when

- `rg "Receipt\\(" Sources/AgentSecretsApp Sources/AgentSecretsCore` shows production Receipt construction only in `ReceiptAudit.swift` and unavoidable model/migration locations.
- `VaultActions` no longer manually shapes production receipt fields.
- `AppModel` no longer manually shapes approval receipts or Exact rules in a legacy branch.
- All production receipts pass through one audit module before persistence.
- Receipt invariant checks cover every receipt source in `ReceiptSource`.
- `swift build` passes.
- `swift run AgentSecretsCoreChecks` passes.
- `swift run agent-secrets version --json` passes.

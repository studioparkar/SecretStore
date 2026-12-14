# Phase 7 — Slim AppModel into UI State and Projections

## Goal

Make `AppModel` a UI state/projection module instead of a mixed security workflow module. By this phase, deeper modules should already own brokered attempt flow, Receipt audit, Exact rules, secure-file operation catalog, approval prompt queue, and secret custody mutations.

## Problem

`AppModel.swift` is still very large and shallow. It owns:

- route and selection
- filters and derived collections
- sheets and onboarding
- lock/unlock display state
- approval prompt mechanics
- mutation calls
- error mapping
- background timers
- local activity monitors
- workspace lock observers
- CLI install behavior
- diagnostics export panel
- snapshot application

Some of this belongs in AppModel. Much of it does not.

## Desired depth

After earlier phases, `AppModel` should own:

- route
- selection
- search/filter strings
- displayed sheets
- onboarding state
- lock/unlock text fields and display errors
- published arrays and derived projections
- window activation
- save panel presentation
- calling deeper modules
- applying returned snapshots/deltas

`AppModel` should not own:

- Keychain/SQLite/blob mutation sequencing
- production Receipt construction
- Exact rule save/reuse semantics
- approval continuation mechanics
- prompt rate limiting
- brokered attempt policy
- secure file operation descriptor construction

## Work plan

1. Establish AppModel ownership rules.

   Add a short comment near the top of `AppModel.swift` describing what AppModel owns and what it delegates. This keeps future edits from drifting back.

2. Move background lock observers into a small module if they remain bulky.

   Candidate module:

   - `AppLockObservation`

   It can own:

   - local activity monitor setup
   - workspace sleep/session notifications
   - periodic lock state refresh

   AppModel receives state updates and calls lock actions.

3. Move derived projections if they grow.

   Candidate module:

   - `VaultProjection`

   It can own:

   - filtered profiles
   - filtered Secure files
   - filtered Agent profiles
   - filtered receipts
   - active rule counts
   - rotation summaries

   Only extract this if it improves locality. Do not create a shallow pass-through just to reduce line count.

4. Keep AppKit-only UI seams in AppModel or app-level helpers.

   `NSSavePanel` and app activation can remain app-level. Do not push AppKit into core.

5. Remove dead helpers.

   After earlier phases, delete helpers related to:

   - manual receipt persistence
   - manual Exact rule construction
   - manual approval queue state
   - direct Keychain mutation sequencing

6. Re-check SwiftUI views.

   Views should still bind to simple published values and call intention-revealing AppModel methods. Avoid making SwiftUI views know about deeper module internals.

7. Add targeted checks only where practical.

   AppModel is UI-adjacent and harder to test in the current executable-check setup. Prefer testing extracted modules. Add only lightweight projection checks if a pure projection module exists.

## Files likely touched

- `Sources/AgentSecretsApp/AppModel.swift`
- `Sources/AgentSecretsApp/AppLockObservation.swift` optional new
- `Sources/AgentSecretsApp/VaultProjection.swift` optional new
- `Sources/AgentSecretsApp/Views.swift`
- `Sources/AgentSecretsApp/VaultActions.swift`
- `Sources/AgentSecretsApp/ApprovalPromptQueue.swift` from Phase 5

## Non-goals

- Do not chase line count for its own sake.
- Do not create one-method pass-through modules.
- Do not move SwiftUI/AppKit-only concerns into core.
- Do not weaken locking or approval behavior.

## This phase is considered done when

- `AppModel` has a clear documented ownership rule.
- AppModel no longer contains production Receipt construction.
- AppModel no longer contains manual Exact rule construction.
- AppModel no longer stores approval continuations or manages approval timeout tasks.
- AppModel no longer sequences Keychain/SQLite/blob mutation workflows directly.
- SwiftUI views still have stable, simple bindings.
- Extracted modules pass the deletion test: deleting them would move real behavior back into AppModel, not merely reduce indirection.
- `swift build` passes.
- `swift run AgentSecretsCoreChecks` passes.
- `swift run agent-secrets version --json` passes.

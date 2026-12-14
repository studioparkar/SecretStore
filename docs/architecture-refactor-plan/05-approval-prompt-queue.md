# Phase 5 — Deepen the Approval Prompt Queue

## Goal

Move approval prompt queue behavior out of `AppModel` and `AppRuntime` into one deeper module. AppModel should display prompts and report user decisions. It should not own continuation safety, timeout, prompt queueing, or prompt rate limiting.

## Problem

Approval behavior is split across several places:

- `AppRuntime` owns active prompt tracking and rate-limit history.
- `AppModel` owns pending prompt display state.
- `AppModel` owns continuation storage.
- `AppModel` owns approval timeout task.
- `AppModel` owns queueing.
- `AppModel` maps UI decision to `ApprovalOutcome`.
- A legacy branch in `AppModel.decideApproval` can manually create rules and receipts.

This is shallow because the Interface is not one module; it is a collection of mutable UI state, async continuation rules, and runtime counters.

## Desired depth

Create a module such as:

- `Sources/AgentSecretsApp/ApprovalPromptQueue.swift`

or a core module if it can be UI-free:

- `Sources/AgentSecretsCore/ApprovalPromptQueue.swift`

Prefer `AgentSecretsApp` if the module needs app activation or SwiftUI-facing prompt projection. Prefer core only if the Interface is pure Swift and UI-free.

The approval prompt queue module should own:

- prompt reservation
- max concurrent prompt policy
- per-Agent profile rate limiting
- prompt queue
- continuation lifecycle
- timeout scheduling
- cancellation on lock/pause/shutdown
- mapping approval button decision to `ApprovalOutcome`
- prompt view-model projection from approval facts

AppModel should own:

- current prompt published value
- user tapped allow/deny
- activating the app window
- error presentation

## Work plan

1. Inventory current approval state.

   Identify and move or replace:

   - `pendingApproval`
   - `approvalContinuation`
   - `approvalTimeoutTask`
   - `approvalQueue`
   - `ApprovalQueueItem`
   - `ApprovalPrompt`
   - `requestApproval`
   - `requestSecureFileApproval`
   - `decideApproval`
   - `failPendingApprovals`
   - `presentNextApprovalIfNeeded`
   - `scheduleApprovalTimeout`
   - `activePrompts`
   - `promptHistory`

2. Define prompt facts separately from display facts.

   Prompt facts come from brokered attempt target facts:

   - Agent profile display snapshot
   - target display name
   - method/operation
   - host/path or operation label
   - body hash/input hash
   - destructive flag
   - persistent rules allowed flag

   Display facts can remain app-facing.

3. Move rate limiting into the queue module.

   Preserve current policy unless deliberately changing it:

   - no duplicate active prompt per Agent fingerprint
   - cap recent prompts per Agent fingerprint
   - cap total active prompts

4. Move timeout behavior into the queue module.

   Preserve `AgentSecretsConstants.approvalTimeoutSeconds`.

   Timeout should resume the waiting brokered attempt with `APPROVAL_TIMEOUT` and advance queued prompts safely.

5. Move cancellation into the queue module.

   Locking the vault or pausing all access should cancel current and queued prompts with the right error code.

6. Delete legacy manual receipt/rule branch.

   `decideApproval` should complete a queued prompt. It should not manually save rules or receipts. Exact rule application belongs in `ExactRules`; Receipt shaping belongs in `ReceiptAudit`; the shared sequence belongs in brokered attempt flow.

7. Add focused checks.

   Add checks for:

   - prompt resolves continuation once
   - deny maps to `.deny`
   - allow once maps to `.allowOnce`
   - temporary maps to `.temporary15m`
   - persistent maps to `.persistentExact`
   - deny and pause maps to `.denyAndPause`
   - timeout resumes with approval timeout
   - lock cancellation resumes with vault locked or approval denied as currently intended
   - pause cancellation resumes with paused
   - rate limit rejects the sixth prompt in the configured window
   - queued prompt starts after current prompt completes

## Files likely touched

- `Sources/AgentSecretsApp/ApprovalPromptQueue.swift` new
- `Sources/AgentSecretsApp/AppModel.swift`
- `Sources/AgentSecretsApp/AppRuntime.swift`
- `Sources/AgentSecretsApp/Views.swift`
- `Sources/AgentSecretsCore/LocalBroker.swift`
- `Sources/AgentSecretsCore/BrokeredAttemptFlow.swift` if Phase 1 exists
- `Sources/AgentSecretsCoreChecks/main.swift`

## Non-goals

- Do not move SwiftUI rendering into core.
- Do not change approval button semantics.
- Do not broaden persistent Exact rule availability.
- Do not let the CLI influence prompt identity.
- Do not store secrets in prompt display facts.

## This phase is considered done when

- `AppModel` no longer stores approval continuations, prompt timeout tasks, or prompt queues directly.
- `AppRuntime` no longer owns prompt rate-limit state unless it is only an Adapter for the approval prompt queue.
- Approval decisions complete exactly one pending brokered attempt.
- Approval timeout and cancellation behavior have focused checks.
- The legacy manual Receipt/Exact rule branch in `AppModel.decideApproval` is removed or routed through the correct deep modules.
- SwiftUI views still render the same approval prompt information.
- `swift build` passes.
- `swift run AgentSecretsCoreChecks` passes.
- `swift run agent-secrets version --json` passes.

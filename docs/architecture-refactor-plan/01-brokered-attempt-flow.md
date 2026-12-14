# Phase 1 — Deepen the Brokered Attempt Flow

## Goal

Create one deep brokered attempt module so HTTPS profile calls and secure file operations share the same security sequence. `LocalBroker` should become a dispatch module. The brokered attempt module should be the locality point for validation order, approval order, execution order, redaction order, Receipt order, and fail-closed behavior.

## Problem

The current implementation still has two parallel brokered attempt implementations:

- `LocalBroker.handleCall` for HTTPS profile calls.
- `LocalBroker.handleOperateSecureFile` for secure file operations.

Both paths repeat the same algorithm:

1. protocol version check
2. vault lock check
3. Agent profile upsert
4. global/agent pause check
5. target resolution
6. target status check
7. request validation
8. Exact rule reuse
9. approval prompt
10. Exact rule save
11. execution
12. in-flight safety re-check
13. redaction
14. Receipt write
15. response shaping

This is shallow because the Interface to each path is nearly as complex as the Implementation. A maintainer has to audit two long flows to answer one brokered attempt question.

## New module

Create a core module such as:

- `Sources/AgentSecretsCore/BrokeredAttemptFlow.swift`

The exact file name can change, but the domain name should remain **brokered attempt**.

## Desired shape

The brokered attempt module should own the shared flow. Target-specific modules should provide facts and behavior through a seam.

The target Adapter for an HTTPS profile call provides:

- how to resolve the Secret profile
- how to validate method/path/header/body facts
- how to build the Exact rule descriptor
- how to build approval prompt facts
- how to execute the HTTPS call
- how to build the redaction context
- how to shape the success or failure response facts

The target Adapter for a secure file operation provides:

- how to resolve the Secure file
- how to validate operation/path/header/body facts
- how to build the secure file operation descriptor
- how to build approval prompt facts
- how to execute the operation
- how to build the redaction context
- how to shape the success or failure response facts

Do not erase security facts into a fake generic type if that hides Exact rule fields. The goal is one shared flow, not one vague descriptor.

## Work plan

1. Extract start checks from `LocalBroker`.

   Move these into the brokered attempt module:

   - protocol compatibility
   - vault lock
   - Agent profile upsert
   - global pause
   - agent pause

   Preserve current precedence exactly.

2. Extract shared authorization flow.

   The brokered attempt module should coordinate:

   - reusable Exact rule lookup
   - approval prompt reservation
   - prompt request
   - prompt completion
   - approval outcome application
   - deny-and-pause behavior

   `ExactRules` should own Exact rule semantics. The brokered attempt module coordinates when those semantics are used.

3. Extract shared post-execution flow.

   Move shared ordering into one place:

   - in-flight safety check
   - redaction
   - Receipt write
   - response return

   Receipt write failure must still fail closed before any body or headers are returned.

4. Convert HTTPS profile call into a target Adapter.

   Keep profile-specific facts visible:

   - Secret profile ID
   - HTTP method
   - base host
   - exact path including query
   - request body SHA-256
   - auth type
   - token version

5. Convert secure file operation into a target Adapter.

   Keep secure-file-specific facts visible:

   - Secure file ID
   - material type
   - operation type
   - operation descriptor SHA-256
   - input SHA-256
   - file version

6. Simplify `LocalBroker`.

   `LocalBroker` should dispatch:

   - profiles list
   - files list
   - HTTPS profile call target through brokered attempt flow
   - secure file operation target through brokered attempt flow

   It should not own the full brokered attempt algorithm twice.

7. Add focused checks.

   Cover behavior through the brokered attempt module seam:

   - incompatible version wins before lock
   - lock wins before target resolution
   - pause wins before request validation
   - unknown target writes a Receipt
   - unsafe header writes a Receipt
   - approval denial writes a Receipt
   - HTTP success redacts before returning
   - secure file success redacts sensitive derived values
   - receipt write failure returns no body and no headers
   - in-flight block drops body and records block reason

## Files likely touched

- `Sources/AgentSecretsCore/BrokeredAttemptFlow.swift` new
- `Sources/AgentSecretsCore/LocalBroker.swift`
- `Sources/AgentSecretsCore/ReceiptAudit.swift`
- `Sources/AgentSecretsCore/ExactRules.swift`
- `Sources/AgentSecretsCore/SecureFileOperationCatalog.swift`
- `Sources/AgentSecretsCore/SecureFileOperations.swift`
- `Sources/AgentSecretsCore/Models.swift`
- `Sources/AgentSecretsCoreChecks/main.swift`

## Non-goals

- Do not change the CLI contract.
- Do not broaden Exact rules.
- Do not move server-derived identity into the CLI.
- Do not weaken peer authentication.
- Do not return raw secrets or derived credentials.
- Do not introduce a broad abstraction that hides profile-vs-secure-file security facts.

## This phase is considered done when

- `LocalBroker.handleCall` and `LocalBroker.handleOperateSecureFile` no longer contain two copies of the brokered attempt sequence.
- Deleting the brokered attempt module would force the shared decision flow to reappear in both target paths.
- HTTPS profile calls and secure file operations both pass through the same module for approval, in-flight check, redaction, Receipt write, and fail-closed response ordering.
- The brokered attempt module has focused checks through its Interface.
- Existing CLI response shapes are unchanged.
- `swift build` passes.
- `swift run AgentSecretsCoreChecks` passes.
- `swift run agent-secrets version --json` passes.
- `Scripts/smoke_cli_parser.sh` passes.

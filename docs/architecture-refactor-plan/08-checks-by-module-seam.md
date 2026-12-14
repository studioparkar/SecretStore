# Phase 8 — Reorganize Checks by Module Seam

## Goal

Make executable checks reflect the new deep modules. The current `AgentSecretsCoreChecks/main.swift` is large and mirrors the old shallow architecture. It should become a set of focused checks that exercise module interfaces.

## Problem

`Sources/AgentSecretsCoreChecks/main.swift` is a mixed harness. It tests many concerns in one long file and uses `CheckRuntime` to satisfy many seams at once. That makes tests hard to read and easy to accidentally align with implementation details instead of module interfaces.

The interface is the test surface. If tests need to reach behind a module interface, the module shape is suspect.

## Desired shape

Keep the executable target if XCTest/Swift Testing are unavailable, but organize by module seam.

Possible file structure:

```text
Sources/AgentSecretsCoreChecks/
  main.swift
  CheckSupport.swift
  IPCProtocolChecks.swift
  ReceiptAuditChecks.swift
  ExactRulesChecks.swift
  SecureFileOperationCatalogChecks.swift
  BrokeredAttemptFlowChecks.swift
  ApprovalPromptQueueChecks.swift
  SecretCustodyMutationChecks.swift
  MetadataStoreChecks.swift
  KeychainAndAppLockChecks.swift
```

`main.swift` should only orchestrate check execution and print the result.

## Work plan

1. Create shared check support.

   Move common helpers to `CheckSupport.swift`:

   - `CheckFailure`
   - `expect`
   - `expectThrowsCode`
   - temporary file/database helpers
   - test process identity fixtures
   - fake URL protocols

2. Replace one giant `CheckRuntime` with smaller Adapters.

   Instead of one fake satisfying many protocols, create focused fake Adapters:

   - `ReceiptWriterSpy`
   - `ExactRulePersistenceSpy`
   - `VaultStateFake`
   - `AgentStoreFake`
   - `ApprovalPromptFake`
   - `SecretStoreFake`
   - `SecureFileMaterialFake`
   - `InFlightSafetyFake`

   One Adapter = hypothetical seam. Use multiple Adapters only where the seam is real and varies in tests.

3. Group checks by module Interface.

   Each check file should test one module through its public/internal Interface, not through unrelated end-to-end setup.

4. Keep integration checks, but make them explicit.

   Add a small integration section for full brokered attempts:

   - approved HTTPS profile call redacts
   - secure file operation redacts derived credential
   - receipt write failure fails closed
   - in-flight lock/pause/revoke blocks response

   These should be fewer than module checks.

5. Add source-layout checks sparingly.

   Existing checks that assert code no longer contains duplicate implementations can remain, but do not overuse text searches. Prefer behavior checks through module interfaces.

6. Run the full validation suite after each split.

   File movement should not change behavior.

## Files likely touched

- `Sources/AgentSecretsCoreChecks/main.swift`
- new files under `Sources/AgentSecretsCoreChecks/`
- possibly `Package.swift` only if SwiftPM needs explicit source handling; normally it should not

## Non-goals

- Do not rewrite tests into XCTest/Swift Testing unless the toolchain supports it.
- Do not delete integration coverage.
- Do not make tests depend on private implementation details just to verify file layout.
- Do not introduce network dependencies.

## This phase is considered done when

- `main.swift` is an orchestrator, not a giant mixed check file.
- Each deep module has a focused check file named after its module seam.
- Shared fake Adapters are small and purpose-specific.
- Integration checks are explicit and limited to cross-module behavior.
- The full suite still covers the PRD-critical cases: identity cannot be forged, profile listing returns no secrets, unsafe headers are rejected, body limits hold, Exact rules stay narrow, redaction catches variants, receipt failures fail closed, and in-flight blocks drop responses.
- `swift build` passes.
- `swift run AgentSecretsCoreChecks` passes.
- `swift run agent-secrets version --json` passes.
- `Scripts/smoke_cli_parser.sh` passes.

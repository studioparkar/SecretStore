# SecretStore Architecture Refactor Plan

This directory contains the phased plan to finish the architecture deepening properly. The recent changes improved locality in a few modules, but they did not complete the larger collapse. The work here treats those changes as preparation for deeper modules with smaller interfaces and stronger test surfaces.

Domain language comes from `CONTEXT.md`: **brokered attempt**, **Secret profile**, **Secure file**, **Agent profile**, **Exact rule**, and **Receipt**. Architecture language follows the review vocabulary: **Module**, **Interface**, **Implementation**, **Seam**, **Adapter**, **Depth**, **Leverage**, and **Locality**.

## Plan files

1. [`00-stabilize-current-branch.md`](00-stabilize-current-branch.md)
2. [`01-brokered-attempt-flow.md`](01-brokered-attempt-flow.md)
3. [`02-receipt-audit-all-receipts.md`](02-receipt-audit-all-receipts.md)
4. [`03-exact-rules.md`](03-exact-rules.md)
5. [`04-secure-file-operation-catalog.md`](04-secure-file-operation-catalog.md)
6. [`05-approval-prompt-queue.md`](05-approval-prompt-queue.md)
7. [`06-secret-custody-mutation.md`](06-secret-custody-mutation.md)
8. [`07-appmodel-slimming.md`](07-appmodel-slimming.md)
9. [`08-checks-by-module-seam.md`](08-checks-by-module-seam.md)
10. [`09-final-acceptance.md`](09-final-acceptance.md)

## Recommended order

The order matters because each phase creates locality needed by later phases.

1. Stabilize the current branch.
2. Finish Exact rules and secure-file operation catalog if the current working tree already contains that work.
3. Expand Receipt audit to all production receipts.
4. Build the deep brokered attempt flow.
5. Extract approval prompt queue.
6. Extract secret custody mutation.
7. Slim AppModel.
8. Reorganize executable checks by module seam.
9. Run final acceptance and regression gate.

## Program-level definition of done

This refactor program is considered done when all of the following are true:

- `LocalBroker` is a dispatch module, not the home of duplicated brokered attempt algorithms.
- One deep brokered attempt module owns the shared sequence: protocol check, lock/pause, Agent profile attribution, target facts, Exact rule reuse, approval, execution, in-flight safety, redaction, Receipt write, and response shaping.
- `ReceiptAudit` owns all production `Receipt` shaping. `VaultActions` and `AppModel` do not manually create production receipts.
- `ExactRules` owns all Exact rule semantics: descriptor matching, rule reuse preference, temporary expiry, persistent exact saves, allow-once behavior, linked rule IDs, and revoked/expired filtering.
- Secure file operation facts live behind the catalog seam: validation, descriptor facts, approval facts, execution dispatch, plaintext requirement, and sensitive values for redaction.
- Approval prompt queue behavior is outside `AppModel`: queueing, continuation safety, timeout, prompt rate limiting, cancellation, and decision mapping have one locality point.
- Secret custody mutations are not split across SQLite, Keychain, encrypted blob handling, and app UI code. The mutation module owns rollback, rule revocation, and Receipt audit calls.
- `AppModel` owns UI state and projections only: route, selection, filters, sheets, display errors, published collections, window activation, and applying returned snapshots.
- Checks exercise module interfaces rather than re-creating implementation detail in a giant mixed harness.
- The security contract remains intact: CLI never reads Keychain, app never trusts client-supplied identity, saved rules stay exact and narrow, receipt failures fail closed before returning bodies, and secrets never appear in SQLite, diagnostics, receipts, logs, or CLI output.

## Required validation before final merge

Run these after each phase and at the end:

```bash
swift build
swift run AgentSecretsCoreChecks
swift run agent-secrets version --json
Scripts/smoke_cli_parser.sh
```

Run packaging/signing validation when packaging, app bundle, entitlement, or CLI install behavior changes:

```bash
Scripts/package_app.sh
```

Run release acceptance before declaring the full program complete:

```bash
Scripts/run_release_acceptance.sh
```

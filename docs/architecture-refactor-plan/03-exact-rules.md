# Phase 3 — Finish Exact Rules as a Deep Module

## Goal

Make `ExactRules` the single locality point for saved-rule semantics across HTTPS profile calls and secure file operations.

## Problem

Exact rule logic has historically leaked into several places:

- broker flow deciding when reusable rules apply
- secure file operation descriptors
- SQLite lookup helpers
- test doubles hand-rolling match behavior

Even if `ExactRules.swift` exists, the phase is not complete until callers stop owning Exact rule semantics directly.

## Desired depth

`ExactRules` should own:

- exact descriptor facts
- reusable rule matching
- temporary expiry behavior
- persistent exact save behavior
- allow-once non-save behavior
- deny and deny-and-pause authorization outcomes
- linked rule ID return behavior
- revoked rule exclusion
- expired rule exclusion
- reusable rule preference

`MetadataStore` should become an Adapter for persistence. It should store and return rule records, but not be the architectural center of Exact rule meaning.

## Work plan

1. Confirm descriptors live in the Exact rules module.

   Profile descriptor facts:

   - Agent fingerprint hash
   - Secret profile ID
   - HTTP method
   - base host
   - exact path including query
   - request body SHA-256
   - auth type
   - token version

   Secure file descriptor facts:

   - Agent fingerprint hash
   - Secure file ID
   - material type
   - operation type
   - operation descriptor SHA-256
   - input SHA-256
   - file version

2. Keep separate descriptor shapes where security facts differ.

   Do not force profile calls and secure file operations into one vague descriptor if that hides required facts.

3. Make persistence module-facing.

   `ExactRulePersistence` should express what Exact rules need, not what SQLite happens to expose.

   Good persistence Adapter behavior:

   - map Agent fingerprint hash to Agent profile ID
   - load candidate profile rules for Agent/profile
   - save profile rule
   - load candidate secure file rules for Agent/Secure file
   - save secure file rule

4. Remove exact-rule matching from `MetadataStore` where practical.

   `MetadataStore.findExactActiveRule` and `findExactActiveOperationRule` can either delegate to `ExactRules` or be removed if no longer needed. The reusable matching logic should not live in SQL helper methods.

5. Remove exact-rule decisions from broker flow.

   `BrokeredAttemptFlow` should ask:

   - is there reusable authorization for this descriptor?
   - apply this approval outcome for this descriptor

   It should not compare rule fields.

6. Improve tests around Exact rules.

   Add focused checks for:

   - identical profile descriptor reuses rule
   - body hash change misses
   - path including query change misses
   - method change misses
   - auth type change misses
   - token version change misses
   - different Agent fingerprint misses
   - revoked rule misses
   - expired temporary rule misses
   - persistent exact preferred over temporary when both match
   - allow-once does not save
   - temporary saves 15-minute expiry
   - persistent save rejected when persistent rules are not allowed
   - secure file file-version change misses
   - secure file operation descriptor change misses
   - secure file input hash change misses

## Files likely touched

- `Sources/AgentSecretsCore/ExactRules.swift`
- `Sources/AgentSecretsCore/LocalBroker.swift`
- `Sources/AgentSecretsCore/BrokeredAttemptFlow.swift` if Phase 1 exists
- `Sources/AgentSecretsCore/MetadataStore.swift`
- `Sources/AgentSecretsCore/SecureFileOperations.swift`
- `Sources/AgentSecretsCoreChecks/main.swift`

## Non-goals

- Do not broaden saved rules.
- Do not add wildcard paths.
- Do not add host-level or method-level generalization.
- Do not allow rules to survive token rotation or Secure file replacement.
- Do not trust client-supplied identity.

## This phase is considered done when

- Exact rule descriptor types and matching helpers live in `ExactRules.swift` or a clearly named Exact rules module file.
- `LocalBroker` / `BrokeredAttemptFlow` does not manually match rule fields.
- `MetadataStore` is only an Adapter for rule persistence and no longer owns reusable Exact rule semantics.
- Both profile and secure-file Exact rule flows use the same Exact rules module for approval outcome application.
- Focused checks cover every Exact rule invariant listed above.
- `swift build` passes.
- `swift run AgentSecretsCoreChecks` passes.
- `swift run agent-secrets version --json` passes.

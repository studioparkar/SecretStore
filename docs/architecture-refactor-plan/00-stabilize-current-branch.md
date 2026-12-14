# Phase 0 — Stabilize the current branch

## Goal

Make the repository safe to refactor. The current working tree contains architecture work in progress. Before adding another deep module, separate finished changes from unfinished changes so later phases do not mix unrelated behavior.

## Current signals

Recent commits show partial deepening already landed:

- `d1fb455 Deepen brokered attempt pipeline`
- `17d8d64 Deepen receipt audit module`
- `fe5a0ae Deepen IPC protocol module`
- `a6bcfa9 Deepen vault mutation module`
- `9cfee76 Update docs for architecture modules`

Current uncommitted changes include Exact rules, secure-file operation catalog, broker, runtime, CLI, metadata, and checks. Treat those as a phase boundary risk until reviewed.

## Tasks

1. Inspect the working tree.

   ```bash
   git status --short
   git diff --stat
   git diff -- Sources/AgentSecretsCore/LocalBroker.swift
   git diff -- Sources/AgentSecretsCore/ExactRules.swift
   git diff -- Sources/AgentSecretsCore/SecureFileOperationCatalog.swift
   git diff -- Sources/AgentSecretsCoreChecks/main.swift
   ```

2. Classify every changed file into one of these groups:

   - Exact rules module work.
   - Secure file operation catalog work.
   - Receipt audit follow-up.
   - Vault mutation follow-up.
   - Incidental formatting or UI drift.
   - Bug fix needed to keep checks green.

3. Split commits by module seam.

   Good commit boundaries:

   - `Deepen exact rules module`
   - `Deepen secure-file operation catalog`
   - `Extend receipt audit coverage`
   - `Refine vault mutation module`

   Do not commit one broad “architecture cleanup” bundle.

4. Remove obsolete handoff docs only if their work is fully superseded by this plan. Otherwise leave them and add a note pointing here.

5. Run validation.

   ```bash
   swift build
   swift run AgentSecretsCoreChecks
   swift run agent-secrets version --json
   Scripts/smoke_cli_parser.sh
   ```

## Risks

- Mixing Exact rules, secure-file catalog, and brokered attempt flow into one commit makes rollback hard.
- If checks are updated to match a half-finished seam, later phases may pass while behavior regresses.
- Uncommitted generated docs can hide real Swift changes in review.

## This phase is considered done when

- `git status --short` is clean, or all remaining changes are intentionally staged for one named phase.
- Each committed change has one clear module seam.
- `swift build` passes.
- `swift run AgentSecretsCoreChecks` passes.
- `swift run agent-secrets version --json` returns JSON successfully.
- `Scripts/smoke_cli_parser.sh` passes.
- No file contains TODO-style placeholders for architecture decisions that are needed by Phase 1.

# Phase 9 — Final Acceptance and Regression Gate

## Goal

Prove the architecture refactor is complete without weakening SecretStore security behavior. This phase is not about adding more modules; it is the acceptance gate for the entire refactor program.

## Required source audits

Run these searches and inspect every result:

```bash
rg "Receipt\\(" Sources/AgentSecretsApp Sources/AgentSecretsCore
rg "KeychainStore" Sources/AgentSecretsCore/MetadataStore.swift Sources/AgentSecretsApp/AppModel.swift
rg "Authorization|Cookie|Proxy-Authorization|X-API-Key|X-Auth-Token" Sources/AgentSecretsCLI Sources/AgentSecretsCore
rg "get-secret|export-secret|reveal-secret|copy-secret|inject-env|write-dotenv|print-token|dump-keychain" .
rg "handleCall|handleOperateSecureFile|BrokeredAttempt" Sources/AgentSecretsCore
```

Expected results:

- Production `Receipt` shaping is localized in `ReceiptAudit`.
- `MetadataStore` does not own Keychain workflows.
- CLI rejects unsafe/auth headers and does not own broker authentication.
- Forbidden secret-export commands do not exist.
- Brokered attempt flow appears as one deep module, not two duplicated paths.

## Required automated validation

Run:

```bash
swift build
swift run AgentSecretsCoreChecks
swift run agent-secrets version --json
Scripts/smoke_cli_parser.sh
Scripts/run_local_verification.sh
```

Run packaging validation:

```bash
Scripts/package_app.sh
Scripts/smoke_packaged_cli.sh
```

Run release acceptance:

```bash
Scripts/run_release_acceptance.sh
```

## Manual acceptance

Use a clean macOS user account or a clean app support directory. Validate:

1. Launch `SecretStore.app`.
2. Create vault passphrase.
3. Add a GitHub Secret profile.
4. Install CLI.
5. Run `agent-secrets profiles --json` and confirm no raw secret material appears.
6. Make an approved HTTPS profile call.
7. Confirm approval prompt shows correct Agent profile, Secret profile, method, host, exact path, and purpose.
8. Confirm response has `secret_exposed:false`.
9. Confirm Receipt exists and contains no raw secret, auth header, request body, or response body.
10. Save a temporary Exact rule and verify identical call reuses it.
11. Change body/path/token version and verify Exact rule does not reuse.
12. Rotate token and verify old Exact rules are revoked.
13. Import a Secure file.
14. Run `public_fingerprint` operation and verify it returns only public fingerprint facts.
15. Run App Store Connect operation if configured and verify generated JWT is not exposed.
16. Pause all access and verify saved rules no longer execute.
17. Lock the vault during/after an approved attempt and verify in-flight response is dropped.
18. Export diagnostics and inspect for secrets/auth headers/bodies.
19. Delete Secret profile and Secure file and verify rules are revoked and receipts are safe.

## Architecture acceptance

The architecture refactor is considered complete only when the following deletion tests pass:

- Deleting brokered attempt flow would force the shared security sequence to reappear in both HTTPS profile call and secure file operation paths.
- Deleting Receipt audit would force receipt field invariants to reappear across broker, vault mutations, diagnostics, CLI install, and system event code.
- Deleting Exact rules would force exact-match semantics to reappear in broker, metadata, and secure file operation code.
- Deleting secure file operation catalog would force operation-specific validation, descriptor facts, approval facts, and execution dispatch to spread across broker, CLI, and operator code.
- Deleting approval prompt queue would force continuation safety, timeout, queueing, and rate limiting back into AppModel/AppRuntime.
- Deleting secret custody mutation would force rollback and multi-store sequencing back into MetadataStore, SecureFileVault, VaultActions, and AppModel.

## This phase is considered done when

- All source audits above are reviewed and acceptable.
- All automated validation commands pass.
- Manual acceptance passes on a clean environment.
- `secret_exposed:false` is preserved throughout agent-facing responses and receipts.
- No raw secret material appears in SQLite, receipts, diagnostics, logs, CLI output, docs, or tests.
- App behavior matches the PRD security ordering.
- The final architecture satisfies the program-level definition of done in `README.md`.

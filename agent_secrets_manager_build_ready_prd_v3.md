# Agent Secrets Manager PRD

**Status:** Ready for implementation  
**Revision:** v3, polish pass on v2  
**Date:** 2026-05-24  
**Product:** Agent Secrets  
**App:** `AgentSecrets.app`  
**CLI:** `agent-secrets`  
**Platform:** macOS only  
**Implementation:** Swift and SwiftUI only  
**Product promise:** Local agents can use approved API secrets without seeing the secrets.

## 1. Build Decision

Build a local macOS SwiftUI app that stores API secrets in Apple Keychain and lets local AI agents make approved HTTPS API requests through a signed Swift CLI. The app authenticates the CLI process, derives the invoking process identity server-side, checks policy, attaches the secret internally, sends the request, redacts the result, returns only the redacted response, and writes a local receipt.

This product is a local credential firewall for API-using agents. It is not a general password manager.

### 1.1 Locked decisions

| Area | Decision |
| --- | --- |
| Platform | macOS native app only. |
| Language | Swift and SwiftUI only. |
| Secret storage | Apple Keychain only. |
| Metadata storage | Local SQLite database. |
| Agent integration | Local signed Swift CLI named `agent-secrets`. |
| IPC | Local IPC only, with server-side peer authentication. |
| Agent secret access | Never allowed. Agents receive redacted API responses only. |
| Network model | Brokered HTTPS API requests only. |
| UI model | Password-manager-style vault plus approval prompts and receipts. |
| Sync model | No sync. Local Mac only. |
| Telemetry | No telemetry, analytics, crash upload, or remote diagnostics. |

### 1.2 Do not build

Do not build Rust components, Tauri/Electron UI, cloud sync, account login, OAuth connectors, browser extensions, SSH signing, website password filling, cookies, remote-agent support, environment-variable injection, dotenv writing, secret export, or any command that returns raw secret values.

## 2. Problem

Local agents often need API keys to get useful work done. The common pattern is to put secrets in `.env`, shell variables, config files, prompts, tool settings, or terminal history. That is fast but unsafe: agents, dependencies, subprocesses, prompt-injected content, crash logs, and shell logs can expose secrets.

Users need a local way to let agents complete API-backed tasks while preserving control and traceability.

## 3. Target User

The primary user is a Mac user running local AI coding or productivity agents that need to call APIs such as GitHub, Linear-compatible services, Notion-compatible services, OpenAI-compatible APIs, or private HTTP APIs.

The user is technical enough to create API tokens but does not want to manage raw secrets across shell sessions, config files, prompts, and agent tools.

## 4. Job to Be Done

When my local agent needs to call an API, I want it to use the right credential without seeing the credential, so that I can get the task done and still trace exactly what happened.

## 5. Product Goals

1. Let a user add an API secret and use it through an agent in one complete local flow.
2. Prevent agents from reading, printing, exporting, copying, logging, or injecting raw secrets.
3. Authenticate the local IPC peer server-side instead of trusting self-reported fingerprints.
4. Show the user a clear approval prompt before unruled secret-backed actions.
5. Save narrow rules so repeated exact requests can proceed with low friction.
6. Record a receipt for every allowed, denied, blocked, or failed secret-backed request.
7. Give the user immediate pause and revoke controls.
8. Keep the implementation small enough for agents to build without cross-platform or cloud complexity.

## 6. Non-Goals

The product does not manage website passwords, browser sessions, cookies, SSH keys, OAuth consent flows, cloud accounts, remote agents, multi-device sync, team sharing, enterprise policy, or generic secret export/import.

The product does not attempt to hide non-secret API response data from the agent. It hides stored secrets and authentication material. Response minimization is limited to redaction, text-only response handling, and size controls described in this PRD.

## 7. Threat Model and Security Invariants

### 7.1 In-scope threats

The design must assume:

- A same-user process can attempt to connect directly to the local IPC endpoint.
- A same-user process can attempt to forge a JSON identity payload.
- An agent can be prompt-injected into making broad or repeated requests.
- An API response can contain the secret value in raw, escaped, encoded, or header-like form.
- An agent can attempt to set authentication headers itself.
- A user can pause access, lock the app, rotate a token, or revoke a rule while a request is in flight.
- Receipts and diagnostics may be read later and must not become a second secret store.

### 7.2 Out-of-scope threats

The design does not claim to protect against:

- Malware with root privileges.
- Kernel compromise.
- A maliciously modified `AgentSecrets.app` binary that the user explicitly runs.
- Physical access to an already-unlocked macOS account.
- A user manually copying and leaking a secret outside the app.

### 7.3 Security invariants

These invariants are non-negotiable:

1. No API returns a raw secret.
2. The app never trusts an agent-supplied fingerprint, display name, executable path, PID, or signing status.
3. The IPC server derives the direct peer identity server-side.
4. Saved rules bind to server-derived identity, not user-facing names.
5. Keychain items are protected by device-only accessibility, app-bound access control, and release code signing.
6. Redaction runs before any agent-facing response, receipt summary, error, or diagnostic export leaves the app process.
7. If identity, policy, redaction, receipt writing, or request validation is uncertain, fail closed.

## 8. Product Scope

### 8.1 Included

| Area | Required behavior |
| --- | --- |
| Native app | SwiftUI app with locked vault, secret list, secret detail, approvals, receipts, agents, and settings. |
| App lock | App passphrase required; Touch ID supported when available and enabled. |
| Secret profiles | User can create Generic API and GitHub API profiles. |
| Keychain custody | Secret value is stored only in Keychain. SQLite stores metadata and Keychain references only. |
| Local CLI | Agents use `agent-secrets` to list profiles and request brokered API calls. |
| Peer authentication | App verifies the IPC peer server-side and refuses untrusted peers. |
| Brokered HTTPS | App sends approved HTTPS requests and attaches authentication internally. |
| Rules | User can allow once, allow for 15 minutes, or always allow the exact request. |
| Receipts | Every attempt creates a local receipt with decision, request summary, result, and `secret_exposed=false`. |
| Pause controls | User can pause all agents or pause one agent. |
| Revocation | User can revoke a rule, revoke all rules for a profile, delete a profile, or pause all access. |
| Redaction | Secrets and authentication headers are removed from responses, errors, receipts, and diagnostics. |
| Retention | Receipts are retained for a bounded time and row count. |

### 8.2 Excluded

| Area | Required behavior |
| --- | --- |
| Raw secret access | No CLI command, IPC method, log, receipt, diagnostic, or response exposes raw secrets. |
| Browser automation | No extensions, website filling, DOM access, cookies, or browser session control. |
| OAuth | No provider login, refresh tokens, or OAuth consent screens. User supplies API tokens manually. |
| Environment integration | No `.env` writing, shell variable injection, subprocess environment injection, or prompt injection of secrets. |
| Cloud | No server, account, sync, backup, team vault, or remote broker. |
| Cross-platform | No Windows, Linux, iOS, Android, web, Rust, or cross-platform abstraction. |

## 9. Core Concepts

### 9.1 Secret profile

A user-created API credential profile. It contains non-secret metadata in SQLite and a secret value in Keychain.

Examples:

- GitHub API token for `https://api.github.com`
- Generic bearer token for `https://api.example.com`
- Generic custom header token for `https://internal.example.com`

### 9.2 Agent profile

A local invoking process identity derived by the app from the authenticated CLI process and its parent process. The display name is a label only. Saved rules bind to the server-derived fingerprint hash.

If the agent launches `agent-secrets` through a shell, the parent shell may be the agent identity. The approval prompt must show the executable path and signing status so the user sees what is being trusted.

### 9.3 Brokered call

An HTTPS request made by the app on behalf of an agent. The agent supplies method, path, safe headers, body, and purpose. The app resolves the URL against the selected profile, attaches the secret internally, sends the request, redacts the result, and returns the redacted result to the CLI.

### 9.4 Exact request rule

A saved rule that matches only the same agent fingerprint, profile, method, host, exact path including query string, auth type, profile token version, and request body SHA-256. If the body changes, the rule does not match.

### 9.5 Receipt

A local record of an attempted secret-backed action. Receipts are for traceability and troubleshooting. They must not store raw secrets, full request bodies, or full response bodies.

## 10. Primary User Flows

### 10.1 First launch and unlock setup

1. User opens `AgentSecrets.app`.
2. App shows setup screen.
3. User creates an app passphrase.
4. App offers Touch ID unlock when available.
5. App creates local folders, SQLite database, Keychain lock records, and settings.
6. App opens the empty vault.

Acceptance criteria:

- The app cannot show vault contents until unlocked.
- Closing and reopening the app requires unlock.
- Touch ID unlock works only after passphrase setup.
- There is no account creation, network call, or cloud sync.

### 10.2 Add GitHub API profile

1. User clicks **New Secret**.
2. User selects **GitHub API**.
3. App pre-fills base URL as `https://api.github.com`.
4. User enters display name and token.
5. App validates token length and format minimums.
6. App stores token in Keychain.
7. App stores profile metadata in SQLite.
8. App optionally performs a test request to `/user` after explicit user click.
9. App shows profile in the vault list.

Acceptance criteria:

- Token is never stored in SQLite.
- Token field is masked by default.
- Token must be at least 16 Unicode scalar characters after trimming.
- Test request creates a receipt with source `user_test`.
- Profile can be disabled or deleted.

### 10.3 Add Generic API profile

1. User clicks **New Secret**.
2. User selects **Generic API**.
3. User enters display name, HTTPS base URL, auth type, and token.
4. Auth type options are **Bearer token** and **Custom header token**.
5. For custom header token, user enters header name.
6. App validates HTTPS base URL and header name.
7. App stores token in Keychain and metadata in SQLite.

Acceptance criteria:

- Non-HTTPS base URLs are rejected.
- Query-parameter secrets are not supported.
- Custom header name cannot be `Cookie`, `Authorization`, `Proxy-Authorization`, `X-API-Key`, `X-Auth-Token`, or any invalid HTTP header name.
- Token must be at least 16 Unicode scalar characters after trimming.

### 10.4 Agent lists available profiles

1. Agent runs `agent-secrets profiles --json`.
2. CLI connects to the app.
3. App authenticates the direct IPC peer as the signed AgentSecrets CLI.
4. App returns non-secret profile metadata.

Acceptance criteria:

- Output includes profile id, display name, service type, base URL host, and status.
- Output does not include token values, Keychain references, auth header values, or hidden metadata.
- If app is locked, the command returns `VAULT_LOCKED` unless the user enabled **Allow profile discovery while locked**. Default is disabled.

### 10.5 Agent requests a brokered API call

1. Agent runs `agent-secrets call` with profile, purpose, method, path, safe headers, and optional body.
2. CLI connects to the app over local IPC.
3. App authenticates the CLI peer server-side.
4. App derives the invoking process identity server-side.
5. App checks protocol version, lock state, pause state, profile status, request validity, safe headers, size limits, and saved rules in the required precedence order.
6. If no matching rule exists, app shows approval prompt.
7. User chooses **Deny**, **Allow once**, **Allow 15 min**, **Always allow exact request**, or **Deny and pause this agent for 15 minutes**.
8. If approved, app attaches the secret internally and sends the HTTPS request.
9. Before returning the response, app re-checks in-flight lock, pause, revocation, profile status, and token version.
10. App redacts response headers, response body, and errors.
11. App returns redacted response to CLI.
12. CLI prints JSON response for the agent.
13. App writes receipt.

Acceptance criteria:

- Agent never receives raw secret value.
- Agent never receives `Authorization`, `Cookie`, `Proxy-Authorization`, custom auth headers, Keychain references, or hidden authentication material.
- Denied, blocked, failed, and successful attempts all create receipts.
- Saved rules skip prompts only when every exact rule field matches.

### 10.6 User reviews and revokes activity

1. User opens **Receipts**.
2. User filters by date, agent, profile, decision, host, method, error code, or status code.
3. User opens one receipt.
4. User sees request summary, decision, result, and linked rule if any.
5. User revokes the linked rule from the receipt.

Acceptance criteria:

- Receipts never display raw secret values.
- Receipts store request and response byte counts, not full bodies.
- Revoked rules stop matching immediately.
- Rule revocation writes a receipt with source `rule_revoke`.

### 10.7 Pause all access

1. User clicks menu bar icon.
2. User selects **Pause All Agent Access**.
3. New CLI calls fail with `PAUSED`.
4. In-flight responses are dropped according to the in-flight lifecycle rule.
5. User selects **Resume Agent Access**.
6. Calls can proceed again subject to rules and approvals.

Acceptance criteria:

- Pause applies immediately to new requests.
- Pause blocks saved rules.
- Pause state is visible in app and menu bar.
- Resume does not create new rules.

## 11. Required Screens

### 11.1 Locked screen

Required elements:

- App name and local-only explanation.
- Passphrase field.
- Touch ID button when available and enabled.
- Failed-attempt delay message when active.
- Quit button.

### 11.2 Vault list

Required elements:

- Search field.
- New Secret button.
- Profile rows showing display name, service type, host, status, last used, and active rules count.
- Global pause banner when active.
- Empty state with one action: **Add your first API secret**.

### 11.3 New/Edit secret

Required elements:

- Profile type picker: GitHub API or Generic API.
- Display name.
- Base URL.
- Auth type.
- Header name field for custom header auth.
- Masked token field.
- Save button.
- Test button after save.
- Validation errors inline.

Editing rules:

- User can edit display name and metadata.
- User cannot reveal stored token.
- User can replace token.
- Replacing token increments token version, revokes all active rules for the profile with reason `token_rotated`, and creates a receipt with source `user_rotate`.

### 11.4 Secret detail

Required elements:

- Metadata summary.
- Status: active, disabled, or deleted.
- Active rules list.
- Receipts filtered to this profile.
- Disable profile button.
- Delete profile button.
- Replace token button.
- Revoke all rules button.

### 11.5 Approval prompt

Required elements:

- Agent display name.
- Server-derived executable path.
- Signing status: signed, unsigned, changed, or unknown.
- Purpose supplied by agent after normalization.
- Profile display name.
- Request method.
- Resolved host.
- Exact path including query.
- Request body byte count.
- Request body SHA-256 prefix, first 12 hex chars.
- Warning for destructive methods: `DELETE`, `PATCH`, `PUT`.
- Warning if invoking process is unsigned, changed, or unknown.
- Rate-limit state if this agent recently triggered prompts.
- Decision buttons: Deny, Allow once, Allow 15 min, Always allow exact request, Deny and pause this agent for 15 minutes.

Required copy:

```text
The app will attach the secret and send this request.
The agent will receive the API response after redaction.
The agent will not see the secret or authentication headers.
Always allow exact request applies only to this method, host, path, token version, and request body hash.
```

### 11.6 Receipts

Required elements:

- Timeline list.
- Filters.
- Receipt detail drawer.
- Decision badge.
- Status code or error code.
- Linked rule and revoke action.
- Redaction applied count.
- In-flight block reason when present.
- `Secret exposed: No` field.

### 11.7 Agents

Required elements:

- Agent list.
- Display name.
- Server-derived executable path.
- Signing status.
- First seen and last seen.
- Active rules count.
- Pause/resume agent.
- Pause-until timestamp when temporary pause is active.
- Revoke all rules for agent.

### 11.8 Settings

Required elements:

- Lock timeout setting: 5, 10, 30, or 60 minutes. Default 10.
- Touch ID enable/disable when available.
- Allow profile discovery while locked toggle. Default off. When off, `agent-secrets profiles --json` returns `VAULT_LOCKED` while the app is locked. When on, the command returns non-secret profile metadata only.
- CLI install path display.
- Install CLI button.
- Global pause toggle.
- Receipt retention setting: 30, 90, 180, or 365 days. Default 90.
- Receipt max rows setting: 1,000, 10,000, or 50,000. Default 10,000.
- Diagnostics export button that exports redacted local diagnostics only.

### 11.9 Menu bar

Required elements:

- Pause all agent access.
- Resume agent access.
- Open vault.
- Open receipts.
- Quit.

## 12. CLI Contract

The CLI is the only supported agent integration surface.

### 12.1 Commands

```bash
agent-secrets profiles --json
agent-secrets call --json < request.json
agent-secrets call --profile <id-or-name> --purpose <text> --method <GET|POST|PUT|PATCH|DELETE> --path <path> [--body <file>] [--header "Name: Value"]
agent-secrets version --json
```

### 12.2 Forbidden commands

These commands must not exist:

```text
agent-secrets get-secret
agent-secrets export-secret
agent-secrets reveal-secret
agent-secrets copy-secret
agent-secrets inject-env
agent-secrets write-dotenv
agent-secrets print-token
agent-secrets dump-keychain
```

### 12.3 `profiles` JSON response

```json
{
  "ok": true,
  "protocol_version": 1,
  "profiles": [
    {
      "id": "sec_01JZ8GITHUB",
      "display_name": "GitHub",
      "service_type": "github_api",
      "base_host": "api.github.com",
      "status": "active"
    }
  ]
}
```

### 12.4 `call` JSON request

```json
{
  "protocol_version": 1,
  "profile": "GitHub",
  "purpose": "Create an issue for the failing CI test",
  "method": "POST",
  "path": "/repos/acme/app/issues",
  "headers": {
    "Content-Type": "application/json",
    "Accept": "application/vnd.github+json"
  },
  "body_base64": "eyJ0aXRsZSI6IkZpeCBmYWlsaW5nIENJIHRlc3QifQ=="
}
```

### 12.5 `call` success response

```json
{
  "ok": true,
  "protocol_version": 1,
  "status": 201,
  "receipt_id": "rcp_01JZ8ABC",
  "secret_exposed": false,
  "redaction_applied": false,
  "redaction_replacements": 0,
  "headers": {
    "content-type": "application/json"
  },
  "body_text": "{\"number\":184,\"title\":\"Fix failing CI test\"}"
}
```

### 12.6 `call` error response

```json
{
  "ok": false,
  "protocol_version": 1,
  "error_code": "APPROVAL_DENIED",
  "message": "The user denied this request.",
  "receipt_id": "rcp_01JZ8DENY",
  "secret_exposed": false
}
```

### 12.7 Profile resolution

For `--profile <id-or-name>`:

1. Match exact profile id first.
2. If no id matches, match exact display name.
3. If exactly one non-deleted profile matches the display name, use it.
4. If zero profiles match, return `UNKNOWN_PROFILE`.
5. If more than one profile matches, return `AMBIGUOUS_PROFILE`.

Display names do not need to be unique. Agents should prefer profile ids.

### 12.8 Body input

- `--body <file>` reads raw bytes and base64-encodes them into `body_base64` before IPC.
- The 1 MB limit applies to raw bytes before base64 encoding.
- The app must enforce the same raw-byte limit even if the CLI already checked it.
- `--json` request mode is mutually exclusive with `--profile`, `--purpose`, `--method`, `--path`, `--body`, and `--header` flags.
- Invalid base64 returns `INVALID_REQUEST`.
- Body SHA-256 is computed over raw bytes.

### 12.9 Purpose string normalization

The app must normalize `purpose` before display and storage:

- Apply Unicode NFKC normalization.
- Remove C0 and C1 control characters.
- Remove bidirectional override and isolate controls.
- Replace tabs and newlines with a single space.
- Trim leading and trailing whitespace.
- Cap at 300 Unicode scalar characters.
- Reject empty purpose with `INVALID_REQUEST`.

The UI must render purpose as text, not HTML or attributed content supplied by the agent.

### 12.10 Version compatibility

- CLI sends `protocol_version` with every request.
- App supports exactly protocol version `1`.
- If the value is missing or not `1`, return `INCOMPATIBLE_VERSION`.
- CLI sends `cli_version` and build id in the IPC envelope.
- App shows installed CLI version in Settings.
- App rejects unsigned, ad-hoc-signed, wrong-team, wrong-bundle, or protocol-incompatible CLI peers before processing request content.

## 13. Error Codes and Check Precedence

### 13.1 Error codes

| Code | Meaning |
| --- | --- |
| `APP_NOT_RUNNING` | App could not be reached or launched. |
| `IPC_PEER_UNTRUSTED` | Direct IPC peer is not the signed AgentSecrets CLI or fails server-side identity checks. |
| `INCOMPATIBLE_VERSION` | CLI protocol version is missing or unsupported. |
| `VAULT_LOCKED` | Vault is locked and request cannot proceed. |
| `PAUSED` | Global pause or agent pause is active. |
| `UNKNOWN_PROFILE` | Requested profile does not exist or is deleted. |
| `AMBIGUOUS_PROFILE` | Profile name matches multiple non-deleted profiles. |
| `PROFILE_DISABLED` | Profile exists but is disabled. |
| `INVALID_REQUEST` | Request schema, flags, purpose, base64, or body mode is invalid. |
| `INVALID_URL` | Path or resolved URL is invalid. |
| `UNSAFE_HEADER` | Agent attempted to set a forbidden header. |
| `REQUEST_TOO_LARGE` | Request body exceeds 1 MB. |
| `APPROVAL_RATE_LIMITED` | Agent exceeded approval-prompt rate limits. |
| `APPROVAL_TIMEOUT` | User did not answer approval prompt within 120 seconds. |
| `APPROVAL_DENIED` | User denied the approval prompt. |
| `NETWORK_ERROR` | HTTPS request failed before a valid response was returned. |
| `RESPONSE_TOO_LARGE` | Response body exceeded 2 MB. |
| `UNSUPPORTED_RESPONSE_TYPE` | Response body is not valid UTF-8 text or supported JSON/text content. |
| `REDACTION_FAILED` | Redaction failed; response body was not returned. |
| `BLOCKED_IN_FLIGHT` | Request was approved and sent, but response was dropped because lock, pause, revoke, delete, disable, or rotation occurred before return. |
| `INTERNAL_ERROR` | Unexpected local error. |

### 13.2 Required precedence

The first matching failure wins. Implement checks in this order:

1. IPC peer authentication. If this fails, close connection. If possible, write a `system_block` receipt with `IPC_PEER_UNTRUSTED`.
2. Protocol version compatibility.
3. Vault lock state.
4. Global pause and agent pause.
5. Profile resolution: unknown or ambiguous.
6. Profile status: disabled or deleted.
7. Request schema and purpose normalization.
8. URL resolution and HTTPS/path validation.
9. Unsafe header validation.
10. Request body size validation.
11. Saved exact rule match.
12. Approval rate limit and queue availability.
13. User approval timeout or denial.
14. HTTP network execution.
15. Response size and response type validation.
16. In-flight lifecycle re-check.
17. Redaction.
18. Receipt write.

If receipt writing fails before returning to the CLI, the brokered call must fail closed with `INTERNAL_ERROR` and must not return the API response body.

## 14. Architecture

### 14.1 Components

| Component | Type | Responsibility |
| --- | --- | --- |
| SwiftUI App | macOS app | Vault UI, approvals, receipts, settings, menu bar, lock state. |
| AppLock | Swift module | Passphrase verification, Touch ID unlock, idle lock, lock-state enforcement. |
| KeychainStore | Swift module | Create, read, replace, and delete secret values in Keychain. |
| MetadataStore | Swift module | SQLite access for profiles, agents, rules, receipts, retention, and settings. |
| LocalBroker | Swift module | Validate requests, check rules, request approval, call HTTP client, write receipts. |
| IPCServer | Swift module | Local IPC server with mandatory peer authentication. |
| AgentIdentityResolver | Swift module | Server-side peer, CLI, and parent process identity derivation. |
| AgentCLI | Swift executable | Parse flags/JSON, connect to app, send request, print JSON result. |
| HTTPBrokerClient | Swift module | Build URLRequest, attach auth, enforce limits, perform HTTPS call. |
| Redactor | Swift module | Redact secrets and sensitive headers from outputs and diagnostics. |
| ReceiptWriter | Swift module | Write receipt records for every attempt. |
| DiagnosticsExporter | Swift module | Export redacted local diagnostics to a user-selected file. |

### 14.2 Runtime flow

```text
Agent process
  -> signed agent-secrets CLI
    -> local IPC
      -> AgentSecrets.app IPCServer
        -> server-side peer authentication
        -> server-side invoking process identity resolution
        -> LocalBroker
          -> AppLock check
          -> pause/profile/request validation
          -> MetadataStore rule check
          -> SwiftUI approval if needed
          -> KeychainStore reads secret inside app process
          -> HTTPBrokerClient sends HTTPS request
          -> in-flight lifecycle re-check
          -> Redactor cleans result
          -> ReceiptWriter records attempt
    <- redacted JSON response
<- agent receives response without secret
```

### 14.3 Local paths

| Item | Path |
| --- | --- |
| App support directory | `~/Library/Application Support/AgentSecrets/` |
| SQLite database | `~/Library/Application Support/AgentSecrets/metadata.sqlite` |
| CLI managed binary | `~/Library/Application Support/AgentSecrets/bin/agent-secrets` |
| Default CLI user shim | `~/.local/bin/agent-secrets` |
| Optional admin CLI target | `/usr/local/bin/agent-secrets` |

File permissions:

- App support directory: `0700`.
- SQLite database: `0600`.
- Managed CLI binary: executable by user, not world-writable.
- No world-readable logs.
- No socket-path permission check may be treated as sufficient identity proof.

## 15. IPC and Peer Authentication

### 15.1 Transport requirement

The IPC transport must be local-only and must support server-side peer authentication. A raw Unix domain socket at a known path with mode `0600` is not sufficient by itself.

The implementation may use a Unix domain socket only if the accepted connection exposes enough peer credentials through public macOS APIs to satisfy the identity checks below. If it cannot, the implementation must use signed local XPC with equivalent peer audit-token and code-signing validation before the product is considered shippable.

### 15.2 Direct peer authentication

For every IPC connection, the app must derive the direct peer identity server-side before parsing trusted request content.

Required direct peer checks:

1. Get peer UID/GID using `getpeereid()` and require the UID to match the UID of the running `AgentSecrets.app` process (i.e., the user who launched the app). Connections from any other UID are rejected, including SSH sessions running as a different user and connections from other login sessions on the same Mac.
2. Obtain the peer PID and audit token for the accepted connection using public macOS peer credential APIs available for the selected transport.
3. Use `SecCodeCopyGuestWithAttributes` with audit-token or PID-backed attributes to resolve the peer code object.
4. Verify the direct peer is the signed `agent-secrets` CLI shipped by `AgentSecrets.app`.
5. Verify bundle identifier, Team ID, hardened runtime status, and designated requirement match the expected release values.
6. Reject ad-hoc signatures, unsigned binaries, wrong Team ID, wrong bundle id, stale copied binaries, and any binary not matching the expected designated requirement.

The app must never trust a client-supplied peer fingerprint, CLI path, signing status, bundle id, Team ID, cdhash, or PID.

### 15.3 Invoking process identity

After the direct peer is authenticated as the official CLI, the app must derive the invoking process identity server-side.

Required steps:

1. Use the authenticated CLI peer PID to identify the CLI process.
2. Read the CLI parent process PID at connection time.
3. Require the parent process UID to match the current console user.
4. Resolve the parent executable path server-side.
5. Resolve parent code-signing status, bundle identifier, Team ID, and cdhash when available.
6. Compute the agent fingerprint hash server-side.
7. Treat any CLI-sent identity payload as diagnostic only.
8. If CLI diagnostic identity and server-derived identity differ, ignore the CLI payload and write a receipt field `identity_mismatch_detected=1`.

For signed invoking processes, compute fingerprint hash from:

```text
signed | team_identifier | bundle_identifier | cdhash | normalized_executable_path
```

For unsigned invoking processes, compute fingerprint hash from:

```text
unsigned | normalized_executable_path | file_device | file_inode | executable_sha256
```

If the parent process cannot be resolved, set signing status to `unknown`, show a visible approval warning, and do not allow persistent rules for that request.

If the parent process is `launchd` (PID 1) or has been reparented after the CLI was launched, treat the invoking identity as `unknown`, show the reparented-process warning in the approval prompt, and do not allow persistent rules. Implementations may detect reparenting via `proc_pidinfo` `PROC_PIDT_SHORTBSDINFO` or the responsible-PID chain. The app must never treat the post-reparent parent (often `launchd`) as the agent identity.

The agent display name defaults to the basename of the parent executable path, or `unknown agent` if the parent is unresolved. The user may rename an agent from the Agents screen. Renaming changes only the display label; it does not change the fingerprint hash and does not affect rule matching, pause state, or rate-limit counters.

### 15.4 IPC protocol

- Message format: one JSON object per request.
- Encoding: UTF-8.
- Request timeout: 120 seconds, including approval wait.
- IPC never supports a method that returns raw secrets.
- Unknown JSON fields are ignored only after protocol version check succeeds.
- Unknown commands return `INVALID_REQUEST`.

## 16. Approval Model

### 16.1 Decisions

| Decision | Behavior |
| --- | --- |
| Deny | Block the request and write a denied receipt. |
| Allow once | Execute only the current request. No rule is saved. |
| Allow 15 min | Save a temporary exact request rule expiring 15 minutes after approval. |
| Always allow exact request | Save a persistent exact request rule until user revokes it, token rotates, or profile is deleted. |
| Deny and pause this agent for 15 minutes | Block the request, pause the agent until timestamp, and write a denied receipt. |

### 16.2 Exact rule definition

A saved rule matches only when all fields match:

- server-derived agent fingerprint hash
- secret profile id
- HTTP method
- base host
- exact path including query string
- request body SHA-256, or `NULL` when no body exists
- profile auth type
- profile token version

Rules do not match if:

- app is locked
- global pause is active
- agent is paused
- profile is disabled
- profile is deleted
- rule is expired
- rule is revoked
- profile token version changed after rule creation
- response would violate in-flight lifecycle checks

### 16.3 Prompt conditions

Show approval prompt when:

- no matching rule exists
- saved rule expired
- saved rule was revoked
- token rotation revoked prior rules
- agent identity cannot be resolved well enough for a saved rule
- method is destructive and no exact saved rule matches

Do not include vague suspicious-field heuristics. Validation failures must map to explicit error codes.

### 16.4 Approval flood controls

The app must prevent prompt flooding.

Required controls:

- Maximum one active approval prompt at a time globally.
- Global approval queue size: 5 pending prompts.
- Maximum one pending or active prompt per agent fingerprint.
- Per-agent prompt rate: maximum 5 prompts per 5 minutes.
- If rate exceeded or queue full, return `APPROVAL_RATE_LIMITED` and write a blocked receipt.
- Approval prompt includes **Deny and pause this agent for 15 minutes**.
- Temporary agent pause applies to new and queued requests immediately.

Agent pause, rate-limit counters, and saved rules all bind to the server-derived agent fingerprint hash. A recompiled, resigned, moved, or otherwise modified parent binary produces a new fingerprint and a new `agent_profiles` row, which is not subject to the prior pause or rate-limit state. This is an accepted limitation of fingerprint-based identity. Persistent rules and pauses are intentionally narrow.

### 16.5 Concurrent approvals

Approval prompts are processed FIFO.

Rules:

- Only one prompt is visible at a time.
- Additional requests from the same agent while a prompt is pending return `APPROVAL_RATE_LIMITED`.
- Requests from other agents may queue up to the global queue size.
- Each prompt expires after 120 seconds.
- Prompt timeout returns `APPROVAL_TIMEOUT` and writes a denied receipt.
- Closing the approval window counts as `APPROVAL_DENIED`.

## 17. In-Flight Lifecycle

The broker must re-check safety state after the HTTPS response is received and before any data is returned to the CLI.

If any of the following happen after approval but before response return, the app must cancel the URLSession task if possible, drop the response body, return `BLOCKED_IN_FLIGHT`, and write a blocked receipt with `in_flight_block_reason`:

- app locks
- global pause is enabled
- agent is paused
- matching rule is revoked
- profile is disabled
- profile is deleted
- token is rotated
- token version no longer matches the approved request

The request may already have reached the remote API. The safety guarantee is that no response body or authentication material is returned to the agent after the local state changes.

## 18. HTTP Broker Requirements

### 18.1 URL resolution

- Profile stores HTTPS base URL.
- CLI supplies path only.
- Path must start with `/`.
- Resolved URL must remain under profile base host.
- Non-HTTPS requests are rejected.
- Fragments are rejected.
- Userinfo in URLs is rejected.
- Query parameters are allowed, but query-parameter secrets are not supported as an auth mode.

### 18.2 Methods

Allowed methods:

- `GET`
- `POST`
- `PUT`
- `PATCH`
- `DELETE`

`PUT`, `PATCH`, and `DELETE` require a destructive-change warning in the approval prompt.

### 18.3 Headers

Agent may supply safe request headers. Header names are case-insensitive for validation.

The broker blocks these headers from agent input:

```text
Authorization
Cookie
Proxy-Authorization
X-API-Key
X-Auth-Token
Host
Content-Length
Transfer-Encoding
Connection
Upgrade
TE
Trailer
```

The broker also blocks the configured custom auth header name for the selected profile.

The broker owns authentication headers. For bearer auth, it sets:

```text
Authorization: Bearer <secret>
```

For custom header auth, it sets the configured header name to the secret value.

### 18.4 Body and response limits

| Item | Limit |
| --- | --- |
| Request body | 1,048,576 raw bytes |
| Response body returned to agent | 2,097,152 raw bytes |
| HTTP timeout | 30 seconds |
| Approval wait timeout | 120 seconds |

If the response exceeds the limit, return `RESPONSE_TOO_LARGE`, write a failed receipt, and do not return a response body.

### 18.5 Response type

The broker returns `body_text` only when response content is valid UTF-8 and content type is compatible with text or JSON.

Allowed response content types:

- `application/json`
- `application/*+json`
- `text/*`

Other response types return `UNSUPPORTED_RESPONSE_TYPE` and do not return a body.

### 18.6 Redirects

- Follow at most 3 redirects.
- Reject any redirect that changes host (leaves the profile's base host) or downgrades scheme from HTTPS to HTTP.
- Broker-owned authentication headers (`Authorization` for bearer profiles, or the configured custom auth header for custom-header profiles) are preserved only on accepted same-host HTTPS redirects.
- If a redirect would be rejected, return `NETWORK_ERROR` with a clear diagnostic message and write a failed receipt.
- Write final URL host and redirect count in the receipt.

### 18.7 TLS posture

- Broker uses macOS system trust evaluation via `URLSession` defaults.
- TLS minimum is the macOS default for the deployment target. The broker does not lower it.
- Per-profile certificate pinning, custom CA trust, and HSTS overrides are out of scope for v1.
- Self-signed or untrusted certificates cause `NETWORK_ERROR` and a failed receipt. The app does not prompt to override TLS failures.

## 19. Redaction Requirements

Redaction runs before any response, error, receipt summary, or diagnostic output can leave the app process.

### 19.1 Redaction inputs

For every brokered request, the redactor must receive in memory:

- stored secret value
- bearer token value if applicable
- custom auth header value if applicable
- configured custom auth header name
- all broker-owned authentication header values
- all forbidden sensitive header names

Do not persist these redaction inputs outside Keychain or memory.

### 19.2 Redaction candidates

For each secret value with length at least 8 characters, generate and scan for these literal candidates:

- raw secret
- `Bearer <secret>`
- RFC 3986 percent-encoded secret
- JSON-escaped secret
- standard Base64 of raw secret bytes, with padding
- standard Base64 of raw secret bytes, without padding
- URL-safe Base64 of raw secret bytes, with padding
- URL-safe Base64 of raw secret bytes, without padding

Stored secret values shorter than 16 characters are rejected at save time. Candidate substring matching uses a minimum candidate length of 8 characters.

### 19.3 Header redaction

- Response header names are normalized to lower case before returning to CLI.
- Any response header whose name is sensitive is removed entirely.
- Sensitive response headers include `authorization`, `cookie`, `set-cookie`, `proxy-authorization`, `x-api-key`, `x-auth-token`, and the configured custom auth header name.
- Any header value containing a redaction candidate is replaced with `[REDACTED_SECRET]`.

### 19.4 Body redaction

- Body redaction is literal and case-sensitive for token candidates.
- Replace each candidate occurrence with `[REDACTED_SECRET]`.
- If redaction changes legitimate response content, keep the redaction. Secrecy wins over response fidelity.
- Include `redaction_applied` and `redaction_replacements` in the CLI response.
- If redaction cannot complete, return `REDACTION_FAILED` and do not return the body.

### 19.5 Error and diagnostics redaction

All error messages and diagnostics exports must pass through the same redactor. Errors from URLSession, Keychain, SQLite, or OS APIs must not include request bodies, response bodies, auth headers, or secret values.

## 20. Storage Model

### 20.1 Keychain secret items

Secret values are stored as generic password items.

| Attribute | Value |
| --- | --- |
| Class | `kSecClassGenericPassword` |
| Service | `com.agentsecrets.secret` |
| Account | secret profile id |
| Accessible | `kSecAttrAccessibleWhenUnlockedThisDeviceOnly` |
| Synchronizable | false |
| Data protection keychain | true where available |
| Access control | Required, app-bound |

Keychain requirements:

- Store only secret values, not profile metadata.
- Use `kSecAttrAccessControl` when creating items.
- Use a macOS Keychain ACL or equivalent access-group restriction that binds read/update/delete access to the signed `AgentSecrets.app` designated requirement.
- The CLI target must not have entitlement or ACL access to read secret items.
- Release builds must be signed, hardened, and notarized.
- Development builds may use development signing only with test secrets. This is a build-time policy with no runtime enforcement: the app does not detect or refuse production secrets created by a different signing identity. Development builds should be treated as ephemeral. Profiles created under development signing may become unreadable when the signing identity changes, because the Keychain ACL is bound to the designated requirement.
- Replace token by overwriting the Keychain item for the profile id.
- Delete token when profile is deleted.
- Do not expose Keychain item references through CLI, receipts, or diagnostics.
- If the Keychain item cannot be created with the required access control, saving the profile fails.

### 20.2 Keychain lock items

App lock verifier and Touch ID unlock material may use separate Keychain items.

Requirements:

- Touch ID unlock token must require user presence through LocalAuthentication-backed Keychain access control.
- Biometric enrollment change invalidates Touch ID unlock and requires passphrase.
- App passphrase verifier must not be stored raw.

### 20.3 SQLite schema

```sql
CREATE TABLE secret_profiles (
  id TEXT PRIMARY KEY,
  display_name TEXT NOT NULL,
  service_type TEXT NOT NULL CHECK (service_type IN ('generic_api', 'github_api')),
  base_url TEXT NOT NULL,
  base_host TEXT NOT NULL,
  auth_type TEXT NOT NULL CHECK (auth_type IN ('bearer', 'custom_header')),
  auth_header_name TEXT,
  token_version INTEGER NOT NULL DEFAULT 1,
  status TEXT NOT NULL CHECK (status IN ('active', 'disabled', 'deleted')),
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  last_used_at TEXT
);

CREATE TABLE agent_profiles (
  id TEXT PRIMARY KEY,
  display_name TEXT NOT NULL,
  executable_path TEXT NOT NULL,
  signing_status TEXT NOT NULL CHECK (signing_status IN ('signed', 'unsigned', 'changed', 'unknown')),
  bundle_identifier TEXT,
  team_identifier TEXT,
  cdhash TEXT,
  executable_sha256 TEXT,
  fingerprint_hash TEXT NOT NULL UNIQUE,
  paused INTEGER NOT NULL DEFAULT 0,
  pause_until TEXT,
  prompt_count_window_start TEXT,
  prompt_count INTEGER NOT NULL DEFAULT 0,
  first_seen_at TEXT NOT NULL,
  last_seen_at TEXT NOT NULL
);

CREATE TABLE access_rules (
  id TEXT PRIMARY KEY,
  agent_id TEXT NOT NULL REFERENCES agent_profiles(id),
  secret_id TEXT NOT NULL REFERENCES secret_profiles(id),
  method TEXT NOT NULL,
  base_host TEXT NOT NULL,
  exact_path TEXT NOT NULL,
  request_body_sha256 TEXT,
  auth_type TEXT NOT NULL,
  token_version INTEGER NOT NULL,
  scope TEXT NOT NULL CHECK (scope IN ('temporary_15m', 'persistent_exact')),
  created_at TEXT NOT NULL,
  expires_at TEXT,
  revoked_at TEXT,
  revoked_reason TEXT CHECK (revoked_reason IN ('user_revoked', 'token_rotated', 'profile_deleted', 'agent_revoked'))
);

CREATE TABLE receipts (
  id TEXT PRIMARY KEY,
  occurred_at TEXT NOT NULL,
  source TEXT NOT NULL CHECK (source IN ('agent_call', 'user_test', 'user_rotate', 'profile_delete', 'rule_revoke', 'system_block')),
  agent_id TEXT,
  secret_id TEXT,
  secret_display_name_snapshot TEXT,
  method TEXT,
  base_host TEXT,
  exact_path TEXT,
  request_body_sha256 TEXT,
  purpose TEXT,
  decision TEXT NOT NULL CHECK (decision IN ('allowed', 'denied', 'blocked', 'failed')),
  approval_type TEXT,
  result_status INTEGER,
  error_code TEXT,
  request_body_bytes INTEGER NOT NULL DEFAULT 0,
  response_body_bytes INTEGER NOT NULL DEFAULT 0,
  redaction_status TEXT NOT NULL,
  redaction_applied INTEGER NOT NULL DEFAULT 0,
  redaction_replacements INTEGER NOT NULL DEFAULT 0,
  secret_exposed INTEGER NOT NULL DEFAULT 0,
  linked_rule_id TEXT,
  identity_mismatch_detected INTEGER NOT NULL DEFAULT 0,
  in_flight_block_reason TEXT,
  redirect_count INTEGER NOT NULL DEFAULT 0,
  final_host TEXT
);

CREATE TABLE settings (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
```

### 20.4 Token rotation cleanup

When a token is replaced:

1. Start SQLite transaction.
2. Increment `secret_profiles.token_version`.
3. Replace the Keychain item.
4. Mark all active rules for that profile with `revoked_at=now` and `revoked_reason='token_rotated'`.
5. Write a `user_rotate` receipt.
6. Commit transaction.

Stale rules must not be left to silently no-match.

### 20.5 Profile deletion cleanup

When a profile is deleted:

1. Delete the Keychain item.
2. Set profile status to `deleted`.
3. Mark all active rules for that profile with `revoked_at=now` and `revoked_reason='profile_deleted'`.
4. Write a `profile_delete` receipt.

## 21. App Lock Requirements

### 21.1 Passphrase

- User creates app passphrase on first launch.
- Passphrase is never stored raw.
- Store a salted verifier using PBKDF2-HMAC-SHA256 via Apple frameworks.
- No cloud recovery and no reset without deleting local app data.

### 21.2 Failed attempt delay schedule

Use progressive local delay, not permanent lockout:

| Failed attempts within 10 minutes | Delay before next attempt |
| --- | --- |
| 1 to 4 | 0 seconds |
| 5 | 30 seconds |
| 6 | 60 seconds |
| 7 | 5 minutes |
| 8 or more | 15 minutes |

A successful passphrase unlock resets the counter. Touch ID failures follow system behavior. After 3 failed Touch ID attempts, require passphrase.

### 21.3 Touch ID

- Touch ID is optional.
- Touch ID can unlock only after passphrase setup.
- Touch ID uses LocalAuthentication and a Keychain-protected unlock token.
- If biometric enrollment changes or Touch ID fails, passphrase is required.

### 21.4 Lock behavior

- App locks on launch.
- App locks after default 10 minutes idle.
- App locks when user selects Lock Now.
- App locks when macOS session is locked or system sleeps.
- Brokered calls cannot execute while app is locked.
- In-flight responses are dropped if the app locks before response return.

## 22. CLI Install Mechanics

### 22.1 Default install

Default install target is:

```text
~/.local/bin/agent-secrets
```

The app creates `~/.local/bin` if missing and shows the user how to add it to PATH if needed. This path does not require admin privileges.

### 22.2 Managed binary

The actual signed CLI binary is copied to:

```text
~/Library/Application Support/AgentSecrets/bin/agent-secrets
```

The default user shim may be a symlink to the managed binary. The managed binary must preserve its code signature.

### 22.3 Optional admin install

The app may offer optional install to:

```text
/usr/local/bin/agent-secrets
```

This requires a macOS authorization prompt. If authorization is denied, the app falls back to the default user install path.

### 22.4 Existing target behavior

If the target path already exists:

- If it is the same binary hash, do nothing.
- If it is a signed AgentSecrets CLI with same Team ID and older version, replace after user confirmation.
- If it is not an AgentSecrets CLI, do not overwrite it. Show `CLI_TARGET_OCCUPIED` in the UI and recommend the default user path.

## 23. Receipt Requirements

A receipt is required for every attempt.

Required receipt cases:

- allowed brokered call
- denied approval
- approval timeout
- approval rate limit
- blocked due to lock
- blocked due to pause
- blocked due to invalid request
- blocked due to unsafe header
- blocked due to untrusted IPC peer when recordable
- blocked in flight
- network failure
- response too large
- unsupported response type
- redaction failure
- user test request
- token replacement
- profile deletion
- rule revocation

Receipt detail must show:

- time
- source
- agent
- profile
- purpose
- method
- host
- path
- decision
- approval type
- status code or error code
- request body byte count
- response body byte count
- redaction status
- redaction replacements
- linked rule when present
- in-flight block reason when present
- `Secret exposed: No`

`secret_exposed` must be false for every agent-facing operation.

### 23.1 Receipt retention

Default retention:

- 90 days.
- 10,000 newest rows maximum.

Retention settings:

- Days: 30, 90, 180, or 365.
- Max rows: 1,000, 10,000, or 50,000.

Purge behavior:

- Run purge once on app launch and once per day while app is running.
- Delete receipts older than retention days.
- If row count still exceeds max rows, delete oldest rows until within cap.
- Never purge active rules when purging receipts.

## 24. Diagnostics Export

Diagnostics export is local, explicit, and redacted.

User flow:

1. User opens Settings.
2. User clicks **Export Diagnostics**.
3. App shows `NSSavePanel`.
4. App writes a local `.zip` file to the user-selected path.
5. App does not upload or transmit the file.

Export contents:

```text
diagnostics.json
profiles_redacted.json
agents_redacted.json
receipts_redacted.ndjson
```

Allowed fields:

- app version
- CLI version
- protocol version
- macOS version
- database schema version
- settings values except passphrase, lock token, Keychain references, or secrets
- profile ids, display names, service types, hosts, status, token version, created/updated timestamps
- agent ids, display names, executable paths, signing status, bundle id, Team ID, first seen, last seen
- last 200 redacted receipt summaries
- aggregate error-code counts

Forbidden fields:

- raw secrets
- auth header values
- Keychain item references
- full request bodies
- full response bodies
- raw passphrase verifier material
- LocalAuthentication tokens

Every export field must pass through the Redactor before being written.

## 25. Functional Requirements

| ID | Requirement | Acceptance criteria |
| --- | --- | --- |
| FR-001 | Create local vault | First launch creates app data directory, SQLite database, settings, and app lock records. |
| FR-002 | Unlock app | User can unlock with passphrase and optionally Touch ID. |
| FR-003 | Add GitHub profile | User can store a GitHub API token for `https://api.github.com`. |
| FR-004 | Add Generic API profile | User can store bearer or custom-header token for HTTPS base URL. |
| FR-005 | Replace token | User can replace token without revealing old value; active rules are revoked with reason `token_rotated`. |
| FR-006 | Delete profile | Deleting profile removes Keychain item and revokes rules. |
| FR-007 | Install CLI | User can install or locate the signed `agent-secrets` CLI without admin privileges by default. |
| FR-008 | List profiles | CLI can return non-secret profile list. |
| FR-009 | Broker call | CLI can request API call and receive redacted response. |
| FR-010 | Approval prompt | First unruled call shows complete approval prompt. |
| FR-011 | Saved temporary rule | Allow 15 min suppresses repeated exact prompts until expiry. |
| FR-012 | Saved persistent rule | Always allow exact request suppresses repeated exact prompts until revocation, token rotation, or profile deletion. |
| FR-013 | Revoke rule | User can revoke a rule from receipts or secret detail. |
| FR-014 | Pause all | Global pause blocks new brokered calls and drops in-flight responses. |
| FR-015 | Pause agent | Agent pause blocks calls from that agent and drops in-flight responses. |
| FR-016 | Receipts | Every attempt writes a receipt. |
| FR-017 | Redaction | No response, receipt, error, or diagnostic output exposes secrets or auth headers. |
| FR-018 | Validation | Invalid URLs, unsafe headers, oversized bodies, unsupported response types, and incompatible versions are rejected. |
| FR-019 | Retention | Receipt retention purges old rows according to settings. |
| FR-020 | Diagnostics | User can export redacted local diagnostics to a chosen file. |

## 26. Security and Privacy Requirements

| ID | Requirement | Acceptance criteria |
| --- | --- | --- |
| SEC-001 | No raw secret API | No CLI, IPC, UI automation path, receipt, diagnostic output, or response returns raw secret values. |
| SEC-002 | Keychain only | Secret values are absent from SQLite, logs, receipts, diagnostics, and app support files. |
| SEC-003 | App-bound Keychain access | Keychain items require device-only accessibility, access control, and app-bound read access. |
| SEC-004 | Signed release | Release app and CLI are signed, hardened, and notarized. |
| SEC-005 | Local only | App makes no network calls except user-approved brokered calls and user-triggered test calls. |
| SEC-006 | HTTPS only | Broker rejects non-HTTPS profiles and requests. |
| SEC-007 | Auth header ownership | Agent cannot set authentication headers. Broker owns and overwrites authentication. |
| SEC-008 | Server-side IPC identity | IPC peer and invoking process identity are derived server-side, not trusted from JSON. |
| SEC-009 | Locked blocks calls | No brokered request executes while app is locked. |
| SEC-010 | Pause blocks rules | Global and agent pause override saved rules and drop in-flight responses. |
| SEC-011 | Rule narrowness | Saved rules are exact and bound to agent fingerprint, profile, method, host, path, body hash, auth type, and token version. |
| SEC-012 | Token rotation revokes rules | Replacing a token increments token version and marks active rules revoked with reason `token_rotated`. |
| SEC-013 | Redaction fail closed | If redaction fails, response body is not returned. |
| SEC-014 | Receipt completeness | Allowed, denied, failed, and blocked attempts all write receipts when recordable. |
| SEC-015 | Prompt flood protection | Approval prompts are rate-limited and queued. |
| SEC-016 | Retention bound | Receipts are automatically bounded by age and row count. |
| SEC-017 | No telemetry | Product does not collect or transmit analytics, usage metrics, crash payloads, or diagnostics. |

## 27. Non-Functional Requirements

| Area | Requirement |
| --- | --- |
| Performance | Profile listing completes under 300 ms after app is running. |
| Approval latency | Approval prompt appears within 1 second of valid unruled request when queue is empty. |
| HTTP overhead | Broker adds less than 500 ms local overhead excluding user approval and network time. |
| Reliability | SQLite writes are transactional. Receipt write failures fail closed for brokered calls. A persistent receipt write failure (e.g., disk full, database locked, schema mismatch) will block brokered calls until resolved. This is intentional and must not be "fixed" by skipping receipts, batching them asynchronously after the response, or downgrading the failure to a warning. |
| Accessibility | All screens support keyboard navigation and VoiceOver labels. |
| Privacy | Diagnostics export is local, explicit, redacted, and user-selected. |
| Offline | App works offline except for the approved API request itself. |
| Packaging | App and CLI are built from the same Swift project and signed as a pair. |
| Maintainability | No generated network clients or cross-platform abstractions are required. |

## 28. Implementation Checklist

Coding agents should implement in this order and keep each checkpoint shippable.

1. Create Swift package / Xcode project with app target and CLI target.
2. Add release signing configuration for app and CLI.
3. Implement `MetadataStore` with SQLite schema and migrations.
4. Implement `KeychainStore` with required access control and test-secret save/read/delete.
5. Implement first-launch app lock setup and unlock screen.
6. Implement failed-attempt delay schedule.
7. Implement vault list, new profile, profile detail, profile deletion, and token replacement.
8. Implement CLI install flow with default user path and existing-target handling.
9. Implement local IPC transport.
10. Implement server-side IPC peer authentication.
11. Implement server-side invoking process identity resolution.
12. Implement `agent-secrets profiles --json` over authenticated IPC.
13. Implement protocol version checks.
14. Implement request parsing, purpose normalization, body decoding, and profile resolution.
15. Implement safe URL resolution and header validation.
16. Implement approval prompt queue, timeout, and rate limits.
17. Implement access rules and exact rule matching including body hash and token version.
18. Implement HTTP broker with auth injection and redirect policy.
19. Implement in-flight lifecycle re-check.
20. Implement redactor and fail-closed redaction behavior.
21. Implement receipt writing and receipts UI.
22. Implement receipt retention purge.
23. Implement pause, resume, revoke, disable profile, and delete behavior.
24. Implement diagnostics export.
25. Implement tests listed in this PRD.
26. Run the full manual acceptance path on a clean macOS user account.

## 29. Test Plan

### 29.1 Unit tests

- Keychain item create/read/replace/delete uses required attributes.
- Keychain save fails when access control cannot be applied.
- SQLite migrations and constraints.
- Token value shorter than 16 characters is rejected.
- Purpose normalization removes controls, strips bidi controls, caps length, and rejects empty result.
- Profile resolution by id, unique name, unknown name, and ambiguous name.
- Body base64 decode and raw byte limit.
- URL resolution rejects non-HTTPS, malformed paths, fragments, userinfo, and cross-host paths.
- Unsafe headers are rejected case-insensitively.
- Exact rule matching succeeds only on exact fingerprint/profile/method/host/path/body hash/auth type/token version match.
- Expired and revoked rules do not match.
- Token rotation marks active rules revoked with reason `token_rotated`.
- Redactor removes raw, bearer, percent-encoded, JSON-escaped, and Base64 variants.
- Redactor removes sensitive response headers.
- Redaction fails closed on unsupported input.
- Receipt writer writes required fields for every decision type.
- Retention purge removes old rows and enforces max row count.

### 29.2 Integration tests

- Direct fake IPC client cannot send a forged identity payload.
- Direct fake IPC client is rejected before request processing.
- Official CLI peer passes server-side authentication.
- App derives invoking parent identity server-side.
- CLI lists profiles without returning secrets.
- CLI protocol mismatch returns `INCOMPATIBLE_VERSION`.
- CLI call to unknown profile returns `UNKNOWN_PROFILE`.
- CLI call to duplicate display name returns `AMBIGUOUS_PROFILE`.
- CLI call while locked returns `VAULT_LOCKED`.
- CLI call while paused returns `PAUSED`.
- CLI call with unsafe header returns `UNSAFE_HEADER`.
- CLI call with oversized body returns `REQUEST_TOO_LARGE`.
- CLI call with binary response returns `UNSUPPORTED_RESPONSE_TYPE`.
- First valid call triggers approval.
- Denied approval returns `APPROVAL_DENIED` and writes receipt.
- Prompt timeout returns `APPROVAL_TIMEOUT` and writes receipt.
- Prompt flood returns `APPROVAL_RATE_LIMITED` and writes receipt.
- Allow once executes once and prompts again on repeat.
- Allow 15 min executes repeat exact call without prompt until expiry.
- Persistent exact rule executes repeat exact call without prompt until revoked.
- Same path with different body hash prompts again.
- Replacing token revokes prior rules and prompts again.
- Response containing encoded token variants is redacted.
- App lock during in-flight request returns `BLOCKED_IN_FLIGHT` and does not return body.
- Global pause during in-flight request returns `BLOCKED_IN_FLIGHT` and does not return body.
- Rule revocation during in-flight request returns `BLOCKED_IN_FLIGHT` and does not return body.
- Diagnostics export contains no secrets, auth headers, bodies, or Keychain references.

### 29.3 Manual acceptance path

The product is ready only when this path passes on a clean Mac account:

1. Install and launch app.
2. Create app passphrase.
3. Enable Touch ID if available.
4. Add GitHub API profile using a user-provided fine-grained token.
5. Install CLI to `~/.local/bin/agent-secrets`.
6. Run `agent-secrets version --json`.
7. Run `agent-secrets profiles --json` and verify no secret appears.
8. Run a GitHub API request through `agent-secrets call`.
9. See approval prompt with server-derived executable path and signing status.
10. Choose Allow once.
11. Verify API call succeeds and CLI response contains `secret_exposed:false`.
12. Open receipts and verify the receipt exists.
13. Repeat the call and verify prompt appears again.
14. Choose Always allow exact request.
15. Repeat the exact call and verify no prompt appears.
16. Change request body and verify prompt appears again.
17. Pause all access from menu bar.
18. Repeat the call and verify `PAUSED`.
19. Resume access.
20. Revoke the exact rule from receipt detail.
21. Repeat call and verify prompt appears again.
22. Replace token and verify active rules are marked revoked with reason `token_rotated`.
23. Export diagnostics and inspect that no secret or body content appears.
24. Delete profile and verify Keychain item is removed and subsequent calls fail.

## 30. Definition of Done

The product is done when:

- A local agent can make an approved HTTPS API call using a stored Keychain secret.
- The direct IPC peer is authenticated server-side before request content is trusted.
- The invoking process identity is derived server-side and used for rules.
- The agent never receives the secret, auth header, Keychain reference, or environment variable.
- Keychain items use device-only accessibility, access control, and app-bound release signing.
- The user can approve, deny, pause, resume, revoke, replace token, delete profile, export diagnostics, and install the CLI.
- Every recordable attempt creates a receipt.
- Receipts are bounded by retention settings.
- Redaction detects raw, escaped, percent-encoded, and Base64 token variants.
- Redaction fails closed.
- In-flight lock, pause, revoke, delete, disable, or token rotation drops the response.
- The app works without cloud services, accounts, sync, Rust, browser extensions, OAuth, or external servers.
- All functional, security, integration, and manual acceptance tests pass.

## 31. Agent Implementation Guardrails

When implementing this PRD:

- Do not add new platforms.
- Do not add secret export.
- Do not add OAuth.
- Do not add browser automation.
- Do not add cloud services.
- Do not store secrets outside Keychain.
- Do not trust client-supplied identity.
- Do not treat socket file permissions as identity proof.
- Do not add a `getSecret`, `readSecret`, `exportSecret`, or equivalent method under any name.
- Do not log request or response bodies by default.
- Do not skip receipts for errors when a receipt can be written safely.
- Do not let saved rules bypass lock, pause, token version, or in-flight checks.
- Do not return a response body if redaction fails.
- Do not overwrite an existing non-AgentSecrets CLI binary.

## 32. Final Product Line

```text
Your local agents can use your API keys without seeing them.
```

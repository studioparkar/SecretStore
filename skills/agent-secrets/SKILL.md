---
name: agent-secrets
description: Use when working in a repository or environment that uses SecretStore, making brokered HTTPS API calls, listing brokered profiles, using secure file operations such as App Store Connect P8 calls, or when an agent needs an API key/token/secret and must avoid receiving raw secret material.
license: MIT
---

# SecretStore

SecretStore is a local macOS credential firewall. Use the signed `agent-secrets` CLI as the only agent integration surface. The CLI talks to `SecretStore.app`, which owns Keychain access, approval prompts, policy, HTTPS authentication, redaction, and receipts. Agents must never receive or handle raw secret values.

Use the exact CLI path shown in Settings → CLI & Agent Skill. In the Mac App Store edition this is the signed executable inside the current app, normally `/Applications/SecretStore.app/Contents/MacOS/agent-secrets`. Do not copy it out or use an older managed installation. Standalone builds can install `~/Library/Group Containers/ZS25A3DDRL.com.studioparkar.agentsecrets/bin/agent-secrets`. The examples use `agent-secrets` as shorthand; quote the full executable path in a shell.

## Hard rules

- Never ask the user to paste a raw API key, token, private key, cookie, password, or secret into chat, a file, an environment variable, a command line, logs, diagnostics, or test fixtures.
- Never run or invent secret-revealing commands. Forbidden names include `get-secret`, `export-secret`, `reveal-secret`, `copy-secret`, `inject-env`, `write-dotenv`, `print-token`, `dump-keychain`, and equivalents under other names.
- Never bypass SecretStore by reading Keychain, SQLite metadata, app support files, encrypted secure-file blobs, receipts, app internals, shell history, or environment variables for secret material.
- Never add authentication or transport ownership headers to requests: `Authorization`, `Cookie`, `Proxy-Authorization`, `X-API-Key`, `X-Auth-Token`, `Host`, `Content-Length`, `Transfer-Encoding`, `Connection`, `Upgrade`, `TE`, `Trailer`, or a profile's custom auth header. SecretStore owns those.
- Never retry a redacted, blocked, denied, unsafe-header, locked, paused, or redaction-failed response by using a raw secret or direct network client outside SecretStore.
- Use only these supported CLI commands: `agent-secrets version --json`, `agent-secrets profiles --json`, `agent-secrets files --json`, `agent-secrets call --json`, flag-mode `agent-secrets call`, and `agent-secrets operate --json`.
- Agents cannot rotate provider keys or secrets through the CLI. If rotation is due, tell the user to rotate or replace the credential in SecretStore.app and the provider console.

## Preflight before brokered work

1. Run:
   ```bash
   agent-secrets version --json
   ```
   Continue only when `ok` is `true` and the protocol is compatible with the request templates below.
2. Discover normal API profiles:
   ```bash
   agent-secrets profiles --json
   ```
   Use a returned profile `id` when possible. Use a display name only if it is unambiguous.
3. Discover secure files when the task involves secure-file operations such as App Store Connect P8 calls:
   ```bash
   agent-secrets files --json
   ```
   Use a returned secure file `id` when possible. Use a display name only if it is unambiguous.
4. If any preflight response has `ok:false`, report the exact `error_code` and `message` to the user. Do not work around it.

Handle these conditions explicitly:

- `APP_NOT_RUNNING`: ask the user to launch SecretStore.app, then retry the same supported command.
- `VAULT_LOCKED`: ask the user to unlock the vault in SecretStore.app.
- `PAUSED`: tell the user agent access is paused and must be resumed in SecretStore.app.
- `UNKNOWN_PROFILE` / `AMBIGUOUS_PROFILE`: ask the user which existing profile to use; do not create or infer secrets.
- `UNKNOWN_SECURE_FILE` / `AMBIGUOUS_SECURE_FILE`: ask the user which existing secure file to use; do not inspect secure storage.
- `UNSAFE_HEADER`: remove the unsafe agent-supplied header and retry only if the request still matches the user's intent.

## Normal HTTPS API calls

Prefer JSON mode for generated calls because it is explicit and stable:

```bash
agent-secrets call --json < request.json
```

`request.json` template:

```json
{
  "protocol_version": 1,
  "profile": "profile-id-or-unambiguous-name",
  "purpose": "Short user-facing reason for this exact request",
  "method": "GET",
  "path": "/v1/resource?query=value",
  "headers": {
    "Accept": "application/json"
  },
  "body_base64": null,
  "request_context": {
    "harness_name": "oh-my-pi",
    "harness_session_id": "session-id"
  }
}
```

Rules:

- `path` must start with `/`, may include a query string, and must not include a fragment, scheme, host, userinfo, or `//` prefix.
- Allowed methods are `GET`, `POST`, `PUT`, `PATCH`, and `DELETE`. Treat `PUT`, `PATCH`, and `DELETE` as destructive and make the purpose exact.
- Put request bodies in `body_base64` for JSON mode. Keep bodies minimal and within the CLI limit.
- Include only safe application headers such as `Accept`, `Content-Type`, or idempotency headers when needed. Never include auth, cookie, host, connection, length, or transfer headers.
- `request_context` is optional audit metadata. Use it only for non-secret harness/session labels. If omitted, the CLI derives it from environment variables when available.

Flag mode is supported for simple calls:

```bash
agent-secrets call --profile profile-id-or-name --purpose "List current resources" --method GET --path "/v1/resource" --header "Accept: application/json"
```

For a body file in flag mode:

```bash
agent-secrets call --profile profile-id-or-name --purpose "Create the requested resource" --method POST --path "/v1/resource" --body body.json --header "Content-Type: application/json"
```

## Audit request context

The CLI may attach optional audit context to `call --json`, flag-mode `call`, and `operate --json` receipts. This context never authenticates the agent and never changes authorization; SecretStore still derives agent identity server-side.

Supported JSON shape:

```json
"request_context": {
  "harness_name": "oh-my-pi",
  "harness_session_id": "session-id"
}
```

If `request_context` is omitted, the CLI checks these environment variables in order:

- Harness name: `AGENTSECRETS_HARNESS_NAME`, `OMP_HARNESS_NAME`, `PI_HARNESS_NAME`, `HARNESS_NAME`
- Harness session ID: `AGENTSECRETS_HARNESS_SESSION_ID`, `OMP_SESSION_ID`, `PI_SESSION_ID`, `HARNESS_SESSION_ID`

Use short, non-secret values only. Each value is trimmed, capped at 128 characters, and rejects control or bidirectional override characters. Invalid context returns `INVALID_REQUEST`.


## Secure file discovery

List brokered secure files:

```bash
agent-secrets files --json
```

A successful response has `ok:true` and a `files` array with non-secret metadata such as `id`, `display_name`, `material_type`, `status`, `version`, `sha256_prefix`, and optional `public_fingerprint`. These fields are safe to use for selecting a target; they are not secret material.

## Secure file operations

Use `operate --json` only for supported secure-file operations. The CLI validates the protocol version and forwards the request to SecretStore.app for approval, signing, redaction, and receipts.

Public fingerprint template:

```bash
agent-secrets operate --json < public-fingerprint.json
```

```json
{
  "protocol_version": 1,
  "target": "secure-file-id-or-unambiguous-name",
  "operation": "public_fingerprint",
  "purpose": "Verify which public key is configured",
  "headers": {},
  "request_context": {
    "harness_name": "oh-my-pi",
    "harness_session_id": "session-id"
  }
}
```

App Store Connect call template:

```bash
agent-secrets operate --json < asc-request.json
```

```json
{
  "protocol_version": 1,
  "target": "secure-file-id-or-unambiguous-name",
  "operation": "app_store_connect_call",
  "purpose": "Fetch App Store Connect app metadata requested by the user",
  "method": "GET",
  "path": "/v1/apps?limit=10",
  "headers": {
    "Accept": "application/json"
  },
  "body_base64": null,
  "request_context": {
    "harness_name": "oh-my-pi",
    "harness_session_id": "session-id"
  }
}
```

Rules:

- The App Store Connect operation uses a broker-created JWT derived inside SecretStore.app. The JWT is secret material; never ask for it and never expect it in output.
- Use only safe headers. SecretStore owns the bearer authentication header.
- `public_fingerprint` accepts only `target`, `operation`, `purpose`, `protocol_version`, an empty `headers` object, and optional `request_context`; do not send method, path, or body.
- APNs and Google secure-file calls are not supported yet. If they return `UNSUPPORTED_OPERATION`, report that condition instead of attempting a raw-key workaround.

## Response handling

For every `call --json`, flag-mode `call`, or `operate --json` response:

1. Require `ok:true` before using `status`, `headers`, `body_text`, or `fingerprint` as successful output.
2. Verify `secret_exposed:false`. If it is missing or true, stop and report the condition; do not print the body.
3. Preserve `receipt_id` in notes, commit messages, or user-visible results when relevant. It is the audit handle for the attempt.
4. If `redaction_applied:true`, use the redacted output as authoritative. Do not try to recover redacted bytes.
5. If `ok:false`, report `error_code`, `message`, and `receipt_id` if present. Do not bypass SecretStore or broaden the request.
6. Treat `REDACTION_FAILED`, `BLOCKED_IN_FLIGHT`, `APPROVAL_DENIED`, `APPROVAL_TIMEOUT`, `APPROVAL_RATE_LIMITED`, `RESPONSE_TOO_LARGE`, and `UNSUPPORTED_RESPONSE_TYPE` as final for that exact attempt unless the user changes the request or app state.

A safe successful response invariant is:

```json
{
  "ok": true,
  "secret_exposed": false,
  "receipt_id": "rcp_..."
}
```

## What to tell the user

- Tell the user which profile or secure file target you plan to use and the exact purpose that SecretStore will show for approval.
- If SecretStore requires approval, wait for the app decision. Do not ask the user for the underlying secret.
- If SecretStore refuses a request, give the exact condition and the smallest safe next action, such as launching the app, unlocking the vault, resuming agent access, choosing a profile, or removing an unsafe header.

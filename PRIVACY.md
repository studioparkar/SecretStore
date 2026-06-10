# Privacy

SecretStore is local-first software for macOS.

## No telemetry

SecretStore does not include analytics, telemetry, crash upload, remote diagnostics, cloud sync, account login, or a browser extension.

## Data stored locally

SecretStore stores local app data on the user's Mac:

- profile metadata in SQLite
- secret profile values in Apple Keychain
- secure-file encrypted blobs on disk
- secure-file encryption keys in Apple Keychain
- exact rules in SQLite
- receipts in SQLite
- local settings such as lock timeout, rotation reminder interval, and receipt retention

## Data intentionally not stored

Receipts, diagnostics, and app metadata must not store:

- raw API tokens
- Authorization/Cookie/API-key headers
- decrypted secure-file bytes
- `.p8` or PEM private key contents
- derived JWTs or OAuth access tokens
- passphrases
- LocalAuthentication tokens
- full request or response bodies

## Agent-facing output

Agents receive only structured CLI output. SecretStore redacts sensitive values before output is returned. If redaction cannot be completed safely, SecretStore withholds the body and fails closed.

## Network use

SecretStore performs network requests only as part of user-approved brokered attempts or user-initiated validation flows. The app attaches credentials inside the app process; agents do not provide or receive the authentication header.

## Diagnostics

Diagnostics exports are local files created only when the user requests them. They are intended to be redacted support bundles and should not contain raw secret material.

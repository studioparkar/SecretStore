# Secure File Vault implementation plan

## Objective

Implement a production-grade Secure File Vault inside AgentSecrets.

Users can import sensitive credential files into app custody. Agents can reference those files only through approved, narrow operations. Agents never receive raw file contents, decrypted bytes, private keys, derived JWTs, or long-lived credentials.

This is not a shared folder. It is not an export mechanism. It is a brokered secret-material operation system.

## Decisions

### 1. Secure File Vault is in scope now

Implement Secure File Vault as a first-class app feature.

Supported material types:

```swift
enum SecretMaterialType: String, Codable, Sendable {
    case appStoreConnectP8
    case apnsP8
    case googleServiceAccountJSON
    case genericPEMPrivateKey
}
```

Supported operations:

```swift
enum SecretFileOperationType: String, Codable, Sendable {
    case appStoreConnectCall
    case apnsRequest
    case googleServiceAccountCall
    case publicFingerprint
}
```

No generic “read file” operation exists.

No generic “sign arbitrary payload” operation exists.

### 2. Agents never read Secure File Vault bytes

Agent-facing commands may list safe metadata and request brokered operations only.

Allowed:

```bash
agent-secrets files --json
agent-secrets operate --json < request.json
```

Forbidden:

```bash
agent-secrets read-file
agent-secrets export-file
agent-secrets dump-file
agent-secrets decrypt-file
agent-secrets print-key
agent-secrets sign-arbitrary
```

The CLI never receives:
- plaintext file bytes
- encrypted file bytes
- private key PEM
- `.p8` content
- Google service-account private key
- APNs provider JWT
- App Store Connect JWT
- Google OAuth access token

### 3. File storage is encrypted on disk

Imported files are stored as encrypted blobs:

```text
~/Library/Application Support/AgentSecrets/SecureFiles/<secret_file_id>.sealed
```

Encryption:
- `CryptoKit.AES.GCM`
- random 256-bit symmetric key per file
- nonce generated per encryption
- sealed box written atomically

Per-file symmetric key:
- stored only in Keychain
- account: `secret-file-key:<secret_file_id>`
- accessibility: device-local / app-bound Keychain storage, matching existing Keychain posture

SQLite stores only:
- metadata
- encrypted blob relative path
- plaintext SHA-256 fingerprint
- public fingerprint
- status
- version
- timestamps

SQLite never stores:
- plaintext file bytes
- encryption key
- `.p8` text
- PEM private key text
- `private_key` from Google JSON
- generated bearer/JWT tokens

### 4. Source files are import-only

The app reads the selected source file once during import.

After import:
- the original path is not stored by default
- the app does not watch the source path
- the app does not depend on the source path
- deleting/moving the original file does not affect the vault

The UI tells users:

> After import, delete the original file if it is no longer needed.

### 5. Material-specific validation is required

All imports are validated before storage.

#### App Store Connect `.p8`
Required metadata:
- key ID
- issuer ID

Validation:
- file is PEM private key
- key is EC private key usable for ES256
- key ID is non-empty
- issuer ID is UUID-shaped
- file size <= 64 KB

#### APNs `.p8`
Required metadata:
- key ID
- team ID
- bundle topic

Validation:
- file is PEM private key
- key is EC private key usable for ES256
- team ID is 10-character Apple team ID
- topic is bundle-ID-shaped
- file size <= 64 KB

#### Google service-account JSON
Required fields parsed from JSON:
- `client_email`
- `private_key`
- `private_key_id`
- `token_uri`
- `project_id`

Validation:
- JSON parses
- `private_key` is PEM private key
- `token_uri` is HTTPS
- file size <= 128 KB

#### Generic PEM private key
Required metadata:
- display name

Validation:
- file is PEM private key
- file size <= 64 KB

Allowed operation:
- public fingerprint only

### 6. Secure files have versions

Every imported file has:

```swift
version: Int
```

Initial import sets `version = 1`.

Replacing/reimporting file material:
- increments version
- writes new encrypted blob
- writes new Keychain encryption key
- revokes existing operation rules
- writes a receipt

Exact rules include the file version.

This prevents saved rules from silently applying to rotated key material.

### 7. Operation rules are separate from HTTP token rules

Do not overload current `access_rules`.

Add a new table:

```sql
CREATE TABLE operation_rules (
    id TEXT PRIMARY KEY,
    agent_id TEXT NOT NULL,
    secret_file_id TEXT NOT NULL,
    material_type TEXT NOT NULL,
    operation_type TEXT NOT NULL,
    operation_descriptor_sha256 TEXT NOT NULL,
    input_sha256 TEXT,
    file_version INTEGER NOT NULL,
    scope TEXT NOT NULL,
    created_at TEXT NOT NULL,
    expires_at TEXT,
    revoked_at TEXT,
    revoked_reason TEXT,
    FOREIGN KEY(agent_id) REFERENCES agent_profiles(id),
    FOREIGN KEY(secret_file_id) REFERENCES secret_files(id)
);
```

Exact operation rule match requires:
- server-derived agent ID
- secret file ID
- material type
- operation type
- operation descriptor SHA-256
- input SHA-256
- file version
- unrevoked
- unexpired

### 8. Receipts support secure file operations

Extend receipts with:

```sql
target_kind TEXT NOT NULL DEFAULT 'profile'
secret_file_id TEXT
secret_file_display_name_snapshot TEXT
operation_type TEXT
operation_descriptor_sha256 TEXT
operation_input_sha256 TEXT
file_version INTEGER
derived_credential_returned INTEGER NOT NULL DEFAULT 0
```

Receipt rule:
- every attempt writes a receipt
- receipt failure fails closed before returning operation results

Receipts never include:
- file bytes
- private key material
- generated JWTs
- OAuth access tokens
- full source path

### 9. Broker owns all derived credentials

For `.p8` and service-account files, the broker may generate derived credentials internally.

Generated credentials are never returned to the agent.

Generated credentials include:
- App Store Connect JWT
- APNs provider JWT
- Google OAuth access token

These are added to the redaction context for the current operation.

If a downstream API echoes a derived credential, the response is redacted before returning.

### 10. Supported operation request shape

Add a new CLI JSON contract:

```json
{
  "protocol_version": 1,
  "target": "app-store-connect-main",
  "operation": "app_store_connect_call",
  "purpose": "List apps for release audit",
  "method": "GET",
  "path": "/v1/apps",
  "headers": {
    "Accept": "application/json"
  },
  "body_base64": null
}
```

Common validation:
- protocol version must match
- purpose required and normalized
- path must start with `/`
- HTTPS only
- method allowed: `GET`, `POST`, `PUT`, `PATCH`, `DELETE`
- no userinfo
- no fragments
- no cross-host redirects
- safe headers only
- body size limit applies
- operation-specific host is fixed by material type

## Operation behavior

### App Store Connect call

Material:
- `appStoreConnectP8`

Operation:
- `appStoreConnectCall`

Fixed host:
```text
https://api.appstoreconnect.apple.com
```

Broker:
1. decrypts `.p8`
2. creates ES256 JWT:
   - `iss = issuerID`
   - `iat = now`
   - `exp = now + 20 minutes`
   - `aud = appstoreconnect-v1`
   - header `kid = keyID`
3. attaches:
   - `Authorization: Bearer <jwt>`
4. executes HTTPS request
5. redacts JWT from response/errors/receipt diagnostics
6. writes receipt
7. returns redacted HTTP response

Agent never receives the JWT.

### APNs request

Material:
- `apnsP8`

Operation:
- `apnsRequest`

Fixed hosts:
```text
https://api.push.apple.com
https://api.sandbox.push.apple.com
```

Request descriptor includes:
- environment: production or sandbox
- device token
- topic
- push type
- priority
- collapse ID optional
- expiration optional

Broker:
1. decrypts `.p8`
2. creates ES256 provider token:
   - `iss = teamID`
   - `iat = now`
   - header `kid = keyID`
3. attaches:
   - `authorization: bearer <provider-token>`
   - `apns-topic`
   - `apns-push-type`
4. validates payload size
5. sends APNs request
6. redacts provider token
7. writes receipt
8. returns APNs status/response

Agent never receives provider token.

### Google service-account call

Material:
- `googleServiceAccountJSON`

Operation:
- `googleServiceAccountCall`

Request descriptor includes:
- scopes
- method
- URL or approved Google API host/path
- body

Broker:
1. decrypts service-account JSON
2. signs JWT assertion with service account private key
3. exchanges assertion with `token_uri`
4. receives OAuth access token
5. attaches:
   - `Authorization: Bearer <access-token>`
6. executes approved HTTPS request
7. redacts assertion/access token
8. writes receipt
9. returns redacted HTTP response

Agent never receives assertion or access token.

### Public fingerprint

Material:
- any supported secure file

Operation:
- `publicFingerprint`

Broker returns:
- material type
- byte count
- SHA-256 fingerprint
- public key fingerprint if derivable
- created/updated timestamps

No approval required if vault is unlocked and profile discovery policy allows it.

## UI implementation

### Navigation

Add first-class Secure Files section:

```swift
enum Route {
    case vault
    case secureFiles
    case receipts
    case agents
    case settings
}
```

Sidebar:
- Vault
- Secure Files
- Receipts
- Agents
- Settings

### Secure Files list

Each row shows:
- display name
- material type
- status
- fingerprint prefix
- version
- active operation rule count
- last used

No raw file path.

### Secure File detail

Show:
- safe metadata
- material type
- byte count
- SHA-256 fingerprint
- public fingerprint if available
- version
- created/updated/last used
- active operation rules
- receipts for this file

Actions:
- Import secure file
- Replace file material
- Disable file
- Delete file
- Revoke operation rules
- Test supported operation

Destructive actions require confirmation.

### Import sheet

Fields:
- display name
- material type
- file picker
- metadata fields based on material type

Validation runs before enabling Import.

After successful import:
- original source file path is not retained
- UI shows a reminder to delete the original if appropriate

## CLI implementation

### New command: list secure files

```bash
agent-secrets files --json
```

Returns safe metadata only:

```json
{
  "files": [
    {
      "id": "sf_...",
      "display_name": "App Store Connect",
      "material_type": "app_store_connect_p8",
      "status": "active",
      "version": 1,
      "sha256_prefix": "abc123...",
      "public_fingerprint": "..."
    }
  ]
}
```

No file bytes.

### New command: operate

```bash
agent-secrets operate --json < request.json
```

Only JSON mode is supported.

No convenience command may expose raw credentials.

## IPC protocol

Add message types:
- `list_secure_files`
- `operate_secure_file`

Requests still include:
- protocol version
- purpose
- operation descriptor

Server still derives:
- CLI peer identity
- invoking process identity

Client-supplied identity is ignored except diagnostics.

## Redaction

Extend redaction context per operation with:
- derived JWT
- OAuth access token
- auth header value
- private key raw text if small enough and only in memory during operation
- JSON-escaped variants
- percent-encoded variants
- Base64 variants

Fail closed:
- if response cannot be redacted, return no body

## Diagnostics

Diagnostics export includes:
- secure file counts
- material types
- statuses
- versions
- fingerprint prefixes
- operation receipt counts

Diagnostics export excludes:
- encrypted blob contents
- plaintext file bytes
- source file paths
- Keychain key material
- private key text
- generated JWTs
- OAuth access tokens

## Security invariants

Add explicit checks/tests for:

1. SQLite never contains plaintext imported file material.
2. Agent-facing CLI never returns file bytes.
3. Agent-facing CLI never returns generated JWT/access tokens.
4. Operation rules are exact and include file version.
5. Replacing file material revokes operation rules.
6. Receipt write failure fails closed.
7. In-flight lock/pause/revoke/file-disable blocks response return.
8. Diagnostics contain no private key material.
9. Redaction catches derived credentials if echoed.
10. Deleting secure file deletes encrypted blob and Keychain key.

## Acceptance criteria

Implementation is complete only when all of the following pass.

### Build
```bash
swift build
DEVELOPER_DIR=/Applications/Xcode.app/Contents/Developer \
xcodebuild -project AgentSecrets.xcodeproj \
  -scheme AgentSecretsApp \
  -configuration Debug \
  build
```

### Core checks
```bash
swift run AgentSecretsCoreChecks
```

### Packaging
```bash
Scripts/package_app.sh
Scripts/smoke_packaged_cli.sh
Scripts/smoke_cli_parser.sh
```

### Secure File Vault checks
Add executable checks covering:
- import ASC `.p8`
- import APNs `.p8`
- import Google service-account JSON
- encrypted blob written
- Keychain-held per-file encryption key
- SQLite contains no private key material
- `files --json` returns metadata only
- `operate --json` ASC call builds JWT internally
- operation approval creates exact operation rule
- changed operation input re-prompts
- file replacement revokes operation rules
- receipts contain no key/JWT/token material
- diagnostics contain no key/JWT/token material

### Manual acceptance
On a clean macOS user account:
1. Launch app.
2. Create vault passphrase.
3. Complete onboarding.
4. Import App Store Connect `.p8`.
5. Install CLI.
6. Run:
   ```bash
   agent-secrets files --json
   ```
   Confirm no secret bytes are returned.
7. Run:
   ```bash
   agent-secrets operate --json < asc-apps-request.json
   ```
8. Approve in UI.
9. Confirm ASC response returns and `secret_exposed:false`.
10. Confirm receipt exists.
11. Confirm diagnostics export contains no `.p8`, JWT, or private key material.

## Implementation order

1. Add secure file models and SQLite migrations.
2. Add encrypted blob storage and Keychain per-file encryption keys.
3. Add material validators.
4. Add secure file CRUD in `MetadataStore`.
5. Add Secure Files UI list/detail/import/replace/delete.
6. Add operation request/response models.
7. Add broker path for secure file operations.
8. Add App Store Connect operation.
9. Add APNs operation.
10. Add Google service-account operation.
11. Add CLI `files --json`.
12. Add CLI `operate --json`.
13. Add operation approvals and exact operation rules.
14. Add receipts/diagnostics/redaction support.
15. Add checks and smoke scripts.
16. Run acceptance.

## Explicit non-goals

Do not implement:
- a readable secure folder
- file export
- direct file download
- raw file printing
- generic arbitrary signing API
- dotenv generation
- environment-variable injection
- agent-readable decrypted temp files
- background sync
- cloud storage
- third-party crypto libraries

Final system shape:

```text
Agent
  -> agent-secrets operate/files
    -> app IPC with peer auth
      -> vault checks
      -> exact operation rule check
      -> approval if needed
      -> decrypt file inside app only
      -> perform narrow operation
      -> redact result
      -> write receipt
  <- safe metadata or redacted operation result
```

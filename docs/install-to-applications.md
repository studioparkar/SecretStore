# Installing SecretStore to /Applications

## Why this is non-trivial

The app entitlements include `keychain-access-groups`. On macOS 26 beta, any binary with
that entitlement that was **not** signed via an Xcode archive (i.e. a plain `xcodebuild build`
or a manually re-signed binary) is SIGKILL'd by the kernel at launch — no crash report, no
console output, just instant death. The provisioning profile that Xcode embeds during
`xcodebuild archive` is what satisfies the kernel check.

**Do not**:
- `xcodebuild build` + copy from `DerivedData/` → SIGKILL
- SPM `swift build` + codesign → SIGKILL
- Copy the archive `.app` and re-sign it externally → SIGKILL

**Do**: `xcodebuild archive` → copy from the archive's `Products/Applications/` directory.

---

## Identity quick-reference

| Field | Value |
|---|---|
| Xcode path | `/Applications/Xcode.app` (Xcode 26.5, build 17F42) |
| Project file | `AgentSecrets.xcodeproj` |
| App scheme | `AgentSecretsApp` |
| App bundle ID | `com.example.agentsecrets` |
| Development team | `YOURTEAMID` |
| App Group ID | `YOURTEAMID.com.example.agentsecrets` |
| Code sign style | Automatic (Xcode manages the profile) |
| Code sign identity | `Apple Development` |
| Entitlements (Release) | `Resources/Entitlements/AgentSecretsApp.entitlements` |
| Entitlements (Debug) | `Resources/Entitlements/AgentSecretsApp.Debug.entitlements` |

### Entitlements that matter

```xml
<key>com.apple.security.app-sandbox</key><true/>
<key>com.apple.security.application-groups</key>
<array><string>YOURTEAMID.com.example.agentsecrets</string></array>
<key>com.apple.security.network.client</key><true/>
<key>keychain-access-groups</key>
<array><string>$(AppIdentifierPrefix)com.example.agentsecrets</string></array>
```

`keychain-access-groups` is the entitlement that requires an Xcode-managed provisioning
profile at build time. Without it the kernel SIGKILLs the process on first launch.

### App naming

The **Xcode product name** (what lands in the archive) is `SecretStore.app`.
The **installed name** in `/Applications` is `AgentSecretsApp.app`.
These differ — always install as `AgentSecretsApp.app`.

---

## Install runbook

```bash
# 1. Set build number (UTC timestamp, used for CFBundleVersion)
BUILD_NUMBER=$(date -u +"%Y%m%d%H%M")
echo "Build: $BUILD_NUMBER"

# 2. Archive — this is the only signing path that works
DEVELOPER_DIR=/Applications/Xcode.app/Contents/Developer \
xcodebuild archive \
  -project AgentSecrets.xcodeproj \
  -scheme AgentSecretsApp \
  -configuration Release \
  -archivePath /tmp/AgentSecrets-${BUILD_NUMBER}.xcarchive \
  CURRENT_PROJECT_VERSION=$BUILD_NUMBER

# 3. Copy from the archive — NOT from DerivedData
rm -rf /Applications/AgentSecretsApp.app
cp -R \
  /tmp/AgentSecrets-${BUILD_NUMBER}.xcarchive/Products/Applications/SecretStore.app \
  /Applications/AgentSecretsApp.app

# 4. Verify signing
pkgutil --check-signature /Applications/AgentSecretsApp.app
# Expected: "signed by a certificate trusted by macOS"
```

Expected output of step 2: `** ARCHIVE SUCCEEDED **`
Expected output of step 4:
```
Package "AgentSecretsApp":
   Status: signed by a certificate trusted by macOS
   Certificate Chain:
    1. Apple Development: Zubair Parkar (P2FFCJZF36)
```

---

## Runtime paths (post-install)

| Resource | Path |
|---|---|
| Group container | `~/Library/Group Containers/YOURTEAMID.com.example.agentsecrets/` |
| Managed CLI binary | `~/Library/Group Containers/YOURTEAMID.com.example.agentsecrets/bin/agent-secrets` |
| IPC socket | `~/Library/Group Containers/YOURTEAMID.com.example.agentsecrets/daemon.sock` |
| Sandbox app support | `~/Library/Containers/com.example.agentsecrets/Data/Library/Application Support/AgentSecrets/` |
| User CLI shim | `~/.local/bin/agent-secrets` → symlink to managed CLI |

The group container is accessible to both the sandboxed app and the non-sandboxed CLI
(same Unix user, no entitlement required for CLI). The sandbox container is wiped on
reinstall; the group container is not.

After installing a new build, click **Settings → Install CLI** once to refresh the managed
binary in the group container. The CLI shim at `~/.local/bin/agent-secrets` persists across
reinstalls since it lives in your real home, not the sandbox container.

---

## `DEVELOPER_DIR` note

`xcode-select` on this machine points at CommandLineTools, not Xcode.app:
```
xcode-select: tool requires Xcode, but active developer directory is CommandLineTools
```
Always prefix `xcodebuild` calls with `DEVELOPER_DIR=/Applications/Xcode.app/Contents/Developer`.
Do **not** use `sudo xcode-select -s` — it requires a password in non-interactive sessions.

---

## Reference

Full signing investigation and all failed approaches documented in
`docs/macos26-signing-investigation.md`.

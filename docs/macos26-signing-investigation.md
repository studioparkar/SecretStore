# macOS 26 Beta — Signing & Distribution Investigation

## Context

SecretStore is a macOS Swift app built with SPM and Xcode. It stores secrets in the macOS
Keychain and in AES-256-GCM encrypted blobs on disk. The goal was to produce a properly
signed, notarized, distribution-ready `.app` bundle using a custom packaging script
(`Scripts/package_app.sh`) rather than Xcode's GUI.

---

## What We Tried

### 1. SPM build + Apple Development cert (`package_app.sh`)
`swift build -c release` → codesign with Apple Development identity → install to `/Applications`.

**Result: FAILED** — app launched with `open` but Gatekeeper rejected it. Binary run directly was
SIGKILL'd within ~1 second. No crash report generated.

### 2. SPM build + Developer ID cert + notarization
Same as above but signed with `Developer ID Application` cert, zipped, submitted to Apple
notarization service. Notarization: **Accepted**. Gatekeeper: **accepted (Notarized Developer ID)**.

**Result: FAILED at launch** — notarized, Gatekeeper-accepted, yet still SIGKILL'd immediately.

### 3. Removing `com.apple.security.app-sandbox` from entitlements
The release entitlements had `app-sandbox: true`. Removed it because the app creates a Unix
domain socket at `/tmp` (outside sandbox) and was never actually running sandboxed in
development.

**Result: no change** — SIGKILL persisted regardless of sandbox entitlement.

### 4. Adding `NSPrincipalClass`, `NSHighResolutionCapable` to Info.plist
Xcode normally injects these automatically. Added them to the packaging template.

**Result: no change** — still SIGKILL'd.

### 5. Xcode Release build run directly (no re-signing)
Built with `xcodebuild -configuration Release`. Installed to `/Applications` without any
re-signing. Xcode automatically embedded a development provisioning profile.

**Result: WORKED** — app launched, icon appeared, data was accessible.

### 6. Xcode Release build re-signed with Developer ID
Took the Xcode-built bundle and re-signed it with `codesign --force` and Developer ID identity.

**Result: FAILED** — SIGKILL'd again, even though the original Xcode-signed binary was fine.

### 7. Re-signing Xcode build with `--preserve-metadata=entitlements,flags,runtime`
Instead of providing explicit entitlements, used `--preserve-metadata` to carry forward the
entitlements that Xcode had embedded via the provisioning profile.

**Result: WORKED** — app launched. But this preserved `com.apple.security.get-task-allow: true`
(a debug-only entitlement) which Apple's notarization service rejects for distribution.

### 8. Binary search on entitlements (isolating the culprit)
Tested every entitlement combination in isolation on the Xcode binary:

| Entitlements | Result |
|---|---|
| None | RUNNING |
| `com.apple.security.network.client` only | RUNNING |
| `keychain-access-groups` only | **SIGKILL** |
| `com.apple.application-identifier` + `com.apple.developer.team-identifier` | **SIGKILL** |
| Full set without `get-task-allow` | **SIGKILL** |
| Full set with `get-task-allow` (identical to Xcode) | **SIGKILL** |
| Full set via `--preserve-metadata` (provisioning profile backed) | RUNNING |

**Finding:** `keychain-access-groups` (and the companion `application-identifier` /
`team-identifier` entitlements) cause an immediate SIGKILL on macOS 26 beta when the
binary is signed without a provisioning profile — even for Developer ID, even when notarized.
This did not happen on prior macOS versions.

### 9. SPM build with only `network.client` entitlement
Stripped `keychain-access-groups` and the companion identifiers entirely. Re-ran
`package_app.sh` with Developer ID, notarized.

**Result: LAUNCHED** — but app had no access to existing keychain items, so it presented
the first-time setup flow and all user data appeared missing.

### 10. Xcode Release build with `keychain-access-groups` restored
Restored `keychain-access-groups` to `AgentSecretsApp.entitlements`. Built with
`xcodebuild -configuration Release`. Xcode resolved a provisioning profile automatically.
Installed directly without re-signing.

**Result: WORKED** — app launched, icon correct, all existing data accessible.

---

## Root Cause

On **macOS 26 beta**, the entitlements `keychain-access-groups`,
`com.apple.application-identifier`, and `com.apple.developer.team-identifier` require the
binary's code signature to be backed by a provisioning profile at launch time. The OS
SIGKILL's the process immediately if these entitlements are present but the signature has
no associated profile.

This affects:
- Ad-hoc signing
- Apple Development signing (without Xcode's auto-provisioning)
- Developer ID signing (even notarized)

The restriction does **not** apply when:
- Xcode signs the binary automatically (it embeds the appropriate profile)
- The signature was established via a profile and then preserved with `--preserve-metadata`

This appears to be a **macOS 26 beta regression** — Developer ID macOS apps have never
historically needed provisioning profiles to use `keychain-access-groups`. The behavior
may be relaxed in a future beta or the final release.

---

## Where We Landed

**Working install workflow (macOS 26 beta):**

```bash
DEVELOPER_DIR=/Applications/Xcode.app/Contents/Developer \
  xcodebuild -project AgentSecrets.xcodeproj \
             -scheme AgentSecretsApp \
             -configuration Release \
             -derivedDataPath /tmp/xcode_release \
             build

rm -rf /Applications/AgentSecretsApp.app
ditto /tmp/xcode_release/Build/Products/Release/SecretStore.app \
      /Applications/AgentSecretsApp.app
open /Applications/AgentSecretsApp.app
```

**What this gives us:**
- Release-optimized binary
- Correct icon (asset catalog compiled by Xcode)
- `keychain-access-groups` entitlement active via auto-provisioned profile
- Full access to existing keychain items and encrypted blobs
- Development-signed (Apple Development cert), not Developer ID

**What it doesn't give us:**
- Notarization / Gatekeeper approval for distribution to other users
- Automatic build number stamping (the timestamp logic in `package_app.sh` is bypassed)

**`Scripts/package_app.sh` status:**
The script works correctly for building and signing — it produces a valid, notarized
Developer ID bundle — but the resulting app cannot launch on macOS 26 beta due to the
provisioning profile requirement described above. The script is ready to use once Apple
resolves the constraint (likely in a later beta or the final release).

---

## Fixes Committed Alongside This Investigation

- `SettingsView.swift`: added Version and Build rows to the Runtime section
- `package_app.sh`: stamps `CFBundleVersion` with a UTC timestamp at package time
- `AgentSecrets-Info.plist`: added `NSPrincipalClass: NSApplication` and `NSHighResolutionCapable: true`
- `AgentSecretsApp.entitlements`: removed `app-sandbox` (app requires `/tmp` for IPC socket); `keychain-access-groups` retained

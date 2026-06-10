#!/usr/bin/env bash
set -euo pipefail

CONFIGURATION="${CONFIGURATION:-debug}"
BUNDLE_ID="${AGENTSECRETS_BUNDLE_ID:-com.example.agentsecrets}"
CLI_IDENTIFIER="${AGENTSECRETS_CLI_IDENTIFIER:-com.example.agentsecrets.cli}"
CLI_TEAM_ID="${AGENTSECRETS_CLI_TEAM_ID:-}"
CLI_REQUIREMENT="${AGENTSECRETS_CLI_REQUIREMENT:-}"
SIGN_IDENTITY="${AGENTSECRETS_SIGN_IDENTITY:--}"
APP_IDENTIFIER_PREFIX="${AGENTSECRETS_APP_IDENTIFIER_PREFIX:-}"
TIMESTAMP_ARG=""
if [[ "$SIGN_IDENTITY" != "-" ]]; then
  TIMESTAMP_ARG="--timestamp"
fi
OUTPUT_DIR="${OUTPUT_DIR:-.build/package}"
APP_NAME="SecretStore.app"
APP_BUNDLE="$OUTPUT_DIR/$APP_NAME"
APP_CONTENTS="$APP_BUNDLE/Contents"
APP_MACOS="$APP_CONTENTS/MacOS"
APP_RESOURCES="$APP_CONTENTS/Resources"
MANAGED_BIN="$APP_RESOURCES/bin"

case "$CONFIGURATION" in
  debug|release) ;;
  *) echo "CONFIGURATION must be debug or release" >&2; exit 64 ;;
esac

if [[ "$CONFIGURATION" == "release" ]]; then
  if [[ "$SIGN_IDENTITY" == "-" ]]; then
    echo "Release packaging requires a non-ad-hoc signing identity." >&2
    exit 64
  fi
fi

swift build -c "$CONFIGURATION" --product AgentSecretsApp
swift build -c "$CONFIGURATION" --product agent-secrets
BUILD_DIR="$(swift build -c "$CONFIGURATION" --show-bin-path)"

rm -rf "$APP_BUNDLE"
mkdir -p "$APP_MACOS" "$APP_RESOURCES" "$MANAGED_BIN"
cp "$BUILD_DIR/AgentSecretsApp" "$APP_MACOS/AgentSecretsApp"
cp "$BUILD_DIR/agent-secrets" "$MANAGED_BIN/agent-secrets"
cp -R Sources/AppIcon-agent.icon "$APP_RESOURCES/AppIcon-agent.icon"
mkdir -p "$APP_RESOURCES/skills/agent-secrets"
cp skills/agent-secrets/SKILL.md "$APP_RESOURCES/skills/agent-secrets/SKILL.md"
APP_ENTITLEMENTS="$OUTPUT_DIR/AgentSecretsApp.entitlements"
CLI_ENTITLEMENTS="$OUTPUT_DIR/AgentSecretsCLI.entitlements"
python3 - "$APP_IDENTIFIER_PREFIX" "$SIGN_IDENTITY" "$OUTPUT_DIR" <<'PY'
import pathlib
import sys

prefix = sys.argv[1]
sign_identity = sys.argv[2]
package_dir = pathlib.Path(sys.argv[3])
package_dir.mkdir(parents=True, exist_ok=True)
app_source = pathlib.Path("Resources/Entitlements/AgentSecretsApp.entitlements")
cli_source = pathlib.Path("Resources/Entitlements/AgentSecretsCLI.entitlements")
app_target = package_dir / "AgentSecretsApp.entitlements"
cli_target = package_dir / "AgentSecretsCLI.entitlements"
empty_entitlements = (
    '<?xml version="1.0" encoding="UTF-8"?>\n'
    '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" '
    '"http://www.apple.com/DTDs/PropertyList-1.0.dtd">\n'
    '<plist version="1.0">\n'
    '<dict/>\n'
    '</plist>\n'
)
if sign_identity == "-":
    # Ad-hoc signed sandboxed command-line tools can abort before main on
    # developer machines. Strip entitlements for local smoke-test packages.
    app_target.write_text(empty_entitlements, encoding="utf-8")
    cli_target.write_text(empty_entitlements, encoding="utf-8")
else:
    app_target.write_text(app_source.read_text().replace("$(AppIdentifierPrefix)", prefix), encoding="utf-8")
    cli_target.write_text(cli_source.read_text(), encoding="utf-8")
PY

set_plist_string() {
  local plist="$1"
  local key="$2"
  local value="$3"
  /usr/libexec/PlistBuddy -c "Set :$key $value" "$plist" >/dev/null 2>&1 || {
    /usr/libexec/PlistBuddy -c "Add :$key string $value" "$plist"
  }
}

BUILD_NUMBER="$(date -u +%Y%m%d%H%M)"
cp Resources/Packaging/AgentSecrets-Info.plist "$APP_CONTENTS/Info.plist"
set_plist_string "$APP_CONTENTS/Info.plist" "CFBundleVersion" "$BUILD_NUMBER"
set_plist_string "$APP_CONTENTS/Info.plist" "CFBundleIdentifier" "$BUNDLE_ID"
set_plist_string "$APP_CONTENTS/Info.plist" "CFBundleExecutable" "AgentSecretsApp"
set_plist_string "$APP_CONTENTS/Info.plist" "CFBundleName" "SecretStore"
set_plist_string "$APP_CONTENTS/Info.plist" "CFBundleDisplayName" "SecretStore"
set_plist_string "$APP_CONTENTS/Info.plist" "AgentSecretsCLIBundleIdentifier" "$CLI_IDENTIFIER"
if [[ -n "$CLI_TEAM_ID" ]]; then
  set_plist_string "$APP_CONTENTS/Info.plist" "AgentSecretsCLITeamIdentifier" "$CLI_TEAM_ID"
fi
if [[ -n "$CLI_REQUIREMENT" ]]; then
  set_plist_string "$APP_CONTENTS/Info.plist" "AgentSecretsCLIDesignatedRequirement" "$CLI_REQUIREMENT"
fi
chmod 755 "$APP_MACOS/AgentSecretsApp" "$MANAGED_BIN/agent-secrets"

codesign --force ${TIMESTAMP_ARG} --options runtime --identifier "$CLI_IDENTIFIER" --entitlements "$CLI_ENTITLEMENTS" --sign "$SIGN_IDENTITY" "$MANAGED_BIN/agent-secrets"
codesign --force ${TIMESTAMP_ARG} --options runtime --identifier "$BUNDLE_ID" --entitlements "$APP_ENTITLEMENTS" --sign "$SIGN_IDENTITY" "$APP_MACOS/AgentSecretsApp"
codesign --force ${TIMESTAMP_ARG} --options runtime --identifier "$BUNDLE_ID" --entitlements "$APP_ENTITLEMENTS" --sign "$SIGN_IDENTITY" "$APP_BUNDLE"
codesign --verify --deep --strict --verbose=2 "$APP_BUNDLE"

printf '%s\n' "$APP_BUNDLE"

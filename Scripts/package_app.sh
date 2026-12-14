#!/usr/bin/env bash
set -euo pipefail

CONFIGURATION="${CONFIGURATION:-debug}"
BUNDLE_ID="${AGENTSECRETS_BUNDLE_ID:-com.studioparkar.agentsecrets}"
CLI_IDENTIFIER="${AGENTSECRETS_CLI_IDENTIFIER:-com.agentsecrets.cli}"
CLI_TEAM_ID="${AGENTSECRETS_CLI_TEAM_ID:-}"
CLI_REQUIREMENT="${AGENTSECRETS_CLI_REQUIREMENT:-}"
SIGN_IDENTITY="${AGENTSECRETS_SIGN_IDENTITY:--}"
APP_IDENTIFIER_PREFIX="${AGENTSECRETS_APP_IDENTIFIER_PREFIX:-ZS25A3DDRL.}"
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
APP_ICON_DIR="Sources/AppIcon-agent.icon"
APP_ICON_METADATA="$APP_ICON_DIR/icon.json"
APP_ICON_ASSETS="$APP_ICON_DIR/Assets"
APP_ICON_SOURCE="$(python3 - "$APP_ICON_METADATA" "$APP_ICON_ASSETS" <<'PY'
import json
import pathlib
import sys

metadata = pathlib.Path(sys.argv[1])
assets = pathlib.Path(sys.argv[2])
with metadata.open("r", encoding="utf-8") as handle:
    icon = json.load(handle)

for group in icon.get("groups", []):
    for layer in group.get("layers", []):
        image_name = layer.get("image-name")
        if image_name:
            print(assets / image_name)
            raise SystemExit(0)

raise SystemExit("No image-name found in app icon metadata")
PY
)"
APP_ICON_ICNS="$APP_RESOURCES/AppIcon.icns"

generate_app_icon() {
  local source="$1"
  local destination="$2"
  local temp_dir
  local iconset_dir

  if [[ ! -f "$source" ]]; then
    echo "Missing app icon source: $source" >&2
    exit 66
  fi

  temp_dir="$(mktemp -d "${TMPDIR:-/tmp}/agentsecrets-iconset.XXXXXX")"
  iconset_dir="$temp_dir/AppIcon.iconset"
  mkdir -p "$iconset_dir"

  sips -z 16 16 "$source" --out "$iconset_dir/icon_16x16.png" >/dev/null
  sips -z 32 32 "$source" --out "$iconset_dir/icon_16x16@2x.png" >/dev/null
  sips -z 32 32 "$source" --out "$iconset_dir/icon_32x32.png" >/dev/null
  sips -z 64 64 "$source" --out "$iconset_dir/icon_32x32@2x.png" >/dev/null
  sips -z 128 128 "$source" --out "$iconset_dir/icon_128x128.png" >/dev/null
  sips -z 256 256 "$source" --out "$iconset_dir/icon_128x128@2x.png" >/dev/null
  sips -z 256 256 "$source" --out "$iconset_dir/icon_256x256.png" >/dev/null
  sips -z 512 512 "$source" --out "$iconset_dir/icon_256x256@2x.png" >/dev/null
  sips -z 512 512 "$source" --out "$iconset_dir/icon_512x512.png" >/dev/null
  sips -z 1024 1024 "$source" --out "$iconset_dir/icon_512x512@2x.png" >/dev/null
  iconutil -c icns "$iconset_dir" -o "$destination"
  rm -rf "$temp_dir"
}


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
generate_app_icon "$APP_ICON_SOURCE" "$APP_ICON_ICNS"
mkdir -p "$APP_RESOURCES/skills/agent-secrets"
cp skills/agent-secrets/SKILL.md "$APP_RESOURCES/skills/agent-secrets/SKILL.md"
cp Resources/PrivacyInfo.xcprivacy "$APP_RESOURCES/PrivacyInfo.xcprivacy"
APP_ENTITLEMENTS="$OUTPUT_DIR/AgentSecretsApp.entitlements"
python3 - "$APP_IDENTIFIER_PREFIX" "$SIGN_IDENTITY" "$APP_ENTITLEMENTS" <<'PY'
import pathlib
import sys

prefix = sys.argv[1]
sign_identity = sys.argv[2]
source = pathlib.Path("Resources/Entitlements/AgentSecretsApp.entitlements")
target = pathlib.Path(sys.argv[3])
target.parent.mkdir(parents=True, exist_ok=True)
if sign_identity == "-":
    target.write_text(
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" '
        '"http://www.apple.com/DTDs/PropertyList-1.0.dtd">\n'
        '<plist version="1.0">\n'
        '<dict/>\n'
        '</plist>\n',
        encoding="utf-8",
    )
else:
    target.write_text(source.read_text().replace("$(AppIdentifierPrefix)", prefix), encoding="utf-8")
PY
if [[ "$SIGN_IDENTITY" == "-" ]]; then
  CLI_ENTITLEMENTS="$APP_ENTITLEMENTS"
else
  CLI_ENTITLEMENTS="Resources/Entitlements/AgentSecretsCLI.entitlements"
fi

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
set_plist_string "$APP_CONTENTS/Info.plist" "CFBundleDevelopmentRegion" "en"
set_plist_string "$APP_CONTENTS/Info.plist" "CFBundleShortVersionString" "${MARKETING_VERSION:-1.0}"
set_plist_string "$APP_CONTENTS/Info.plist" "CFBundleVersion" "$BUILD_NUMBER"
set_plist_string "$APP_CONTENTS/Info.plist" "CFBundleIdentifier" "$BUNDLE_ID"
set_plist_string "$APP_CONTENTS/Info.plist" "CFBundleExecutable" "AgentSecretsApp"
set_plist_string "$APP_CONTENTS/Info.plist" "CFBundleName" "SecretStore"
set_plist_string "$APP_CONTENTS/Info.plist" "CFBundleDisplayName" "SecretStore"
set_plist_string "$APP_CONTENTS/Info.plist" "CFBundleIconFile" "AppIcon"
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

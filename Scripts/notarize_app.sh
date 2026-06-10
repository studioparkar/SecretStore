#!/usr/bin/env bash
set -euo pipefail

: "${AGENTSECRETS_SIGN_IDENTITY:?Set AGENTSECRETS_SIGN_IDENTITY to a Developer ID Application identity.}"
: "${AGENTSECRETS_NOTARY_PROFILE:?Set AGENTSECRETS_NOTARY_PROFILE to a notarytool keychain profile name.}"

OUTPUT_DIR="${OUTPUT_DIR:-.build/package}"
APP_BUNDLE="$OUTPUT_DIR/SecretStore.app"
ZIP_PATH="$OUTPUT_DIR/SecretStore-notarization.zip"

CONFIGURATION=release Scripts/package_app.sh >/dev/null

if [[ ! -d "$APP_BUNDLE" ]]; then
  echo "Packaged app bundle missing: $APP_BUNDLE" >&2
  exit 64
fi

rm -f "$ZIP_PATH"
ditto -c -k --keepParent "$APP_BUNDLE" "$ZIP_PATH"

xcrun notarytool submit "$ZIP_PATH" --keychain-profile "$AGENTSECRETS_NOTARY_PROFILE" --wait
xcrun stapler staple "$APP_BUNDLE"
spctl --assess --type execute --verbose=4 "$APP_BUNDLE"

printf '%s\n' "$APP_BUNDLE"

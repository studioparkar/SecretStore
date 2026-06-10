#!/usr/bin/env bash
set -euo pipefail

: "${AGENTSECRETS_SIGN_IDENTITY:?Set AGENTSECRETS_SIGN_IDENTITY to a non-ad-hoc signing identity.}"

OUTPUT_DIR="${OUTPUT_DIR:-.build/package}"
APP_BUNDLE="$OUTPUT_DIR/SecretStore.app"
APP="$APP_BUNDLE/Contents/MacOS/AgentSecretsApp"
CLI="$APP_BUNDLE/Contents/Resources/bin/agent-secrets"
PROFILE="${AGENTSECRETS_PROFILE:-GitHub}"
REQUEST_JSON="${AGENTSECRETS_REQUEST_JSON:-$OUTPUT_DIR/request.user.json}"

CONFIGURATION=release Scripts/package_app.sh >/dev/null
Scripts/smoke_packaged_cli.sh "$APP_BUNDLE"
Scripts/smoke_cli_parser.sh "$APP_BUNDLE"

mkdir -p "$(dirname "$REQUEST_JSON")"
cat > "$REQUEST_JSON" <<JSON
{
  "protocol_version": 1,
  "profile": "$PROFILE",
  "purpose": "Manual acceptance check for profile discovery and brokered user request",
  "method": "GET",
  "path": "/user",
  "headers": {
    "Accept": "application/json"
  }
}
JSON

cat <<EOF
Release package ready:
  $APP_BUNDLE

Next manual steps:
  1. Launch: $APP
  2. Unlock the vault or create the passphrase if first launch.
  3. Add/update the profile named '$PROFILE' in the app.
  4. In another shell, run:
       $CLI version --json
       $CLI profiles --json
       cat "$REQUEST_JSON" | $CLI call --json

This helper cannot complete the manual approval/UI path or provision a user token for you.
EOF

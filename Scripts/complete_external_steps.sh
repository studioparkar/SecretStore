#!/usr/bin/env bash
set -euo pipefail

OUTPUT_DIR="${OUTPUT_DIR:-.build/package}"
APP_BUNDLE="$OUTPUT_DIR/SecretStore.app"
APP="$APP_BUNDLE/Contents/MacOS/AgentSecretsApp"
CLI="$APP_BUNDLE/Contents/Resources/bin/agent-secrets"
PROFILE_NAME="${AGENTSECRETS_PROFILE:-GitHub}"
REQUEST_JSON="${AGENTSECRETS_REQUEST_JSON:-$OUTPUT_DIR/request.user.json}"

python3 - <<'PY' "$REQUEST_JSON" "$PROFILE_NAME"
import json, pathlib, sys
path = pathlib.Path(sys.argv[1])
path.parent.mkdir(parents=True, exist_ok=True)
profile = sys.argv[2]
payload = {
    "protocol_version": 1,
    "profile": profile,
    "purpose": "Manual acceptance check for GitHub profile discovery and brokered /user request",
    "method": "GET",
    "path": "/user",
    "headers": {
        "Accept": "application/vnd.github+json"
    }
}
path.write_text(json.dumps(payload, indent=2))
print(path)
PY

printf 'External completion preflight\n'
printf '===========================\n\n'

printf '1. Signing identities visible to security(1):\n'
security find-identity -v -p codesigning || true
printf '\n'

printf '2. Helper scripts available:\n'
for script in \
  Scripts/package_app.sh \
  Scripts/notarize_app.sh \
  Scripts/run_release_acceptance.sh \
  Scripts/smoke_packaged_cli.sh \
  Scripts/smoke_cli_parser.sh \
  Scripts/audit_prd_readiness.sh; do
  [[ -x "$script" ]] && printf '  OK  %s\n' "$script" || printf '  MISS %s\n' "$script"
done
printf '\n'

printf '3. Release/notary environment status:\n'
for var in AGENTSECRETS_SIGN_IDENTITY AGENTSECRETS_NOTARY_PROFILE; do
  if [[ -n "${!var:-}" ]]; then
    printf '  SET  %s\n' "$var"
  else
    printf '  UNSET %s\n' "$var"
  fi
done
printf '\n'

printf '4. User-token/manual acceptance inputs:\n'
if [[ -n "${AGENTSECRETS_GITHUB_TOKEN:-}" ]]; then
  printf '  SET  AGENTSECRETS_GITHUB_TOKEN\n'
else
  printf '  UNSET AGENTSECRETS_GITHUB_TOKEN\n'
fi
printf '  Request JSON: %s\n\n' "$REQUEST_JSON"

printf '5. Recommended next commands:\n'
printf '  Repository-local readiness: Scripts/audit_prd_readiness.sh\n'
printf '  Signed release package:     CONFIGURATION=release Scripts/package_app.sh\n'
printf '  Notarize and staple:        Scripts/notarize_app.sh\n'
printf '  Manual acceptance guide:    Scripts/run_release_acceptance.sh\n'
printf '\n'

printf '6. Manual acceptance commands once the app is launched and the %s profile exists:\n' "$PROFILE_NAME"
printf '  %s version --json\n' "$CLI"
printf '  %s profiles --json\n' "$CLI"
printf '  cat %q | %s call --json\n' "$REQUEST_JSON" "$CLI"
printf '\n'

printf 'This helper does not complete notarization, UI approval, or the real GitHub /user request by itself.\n'

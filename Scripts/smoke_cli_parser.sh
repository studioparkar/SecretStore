#!/usr/bin/env bash
set -euo pipefail

APP_BUNDLE="${1:-.build/package/SecretStore.app}"
CLI="$APP_BUNDLE/Contents/MacOS/agent-secrets"
if [[ ! -x "$CLI" ]]; then
  CLI="$APP_BUNDLE/Contents/Resources/bin/agent-secrets"
fi

if [[ ! -x "$CLI" ]]; then
  echo "Packaged CLI missing. Build with Scripts/package_app.sh first." >&2
  exit 64
fi

oversize_path=$(mktemp "${TMPDIR:-/tmp}/agentsecrets-body.XXXXXX")
trap 'rm -f "$oversize_path"' EXIT
python3 - "$oversize_path" <<'PY'
from pathlib import Path
import sys
p = Path(sys.argv[1])
p.write_bytes(b'a' * (1048576 + 1))
PY

profiles_invalid=$("$CLI" profiles || true)
unknown_invalid=$("$CLI" unknown || true)
mixed_invalid=$("$CLI" call --json --profile GitHub || true)
request_too_large=$("$CLI" call --profile GitHub --purpose test --method POST --path /user --body "$oversize_path" || true)

python3 - "$profiles_invalid" "$unknown_invalid" "$mixed_invalid" "$request_too_large" <<'PY'
import json, sys
profiles_invalid, unknown_invalid, mixed_invalid, request_too_large = [json.loads(arg) for arg in sys.argv[1:5]]

assert profiles_invalid["ok"] is False, profiles_invalid
assert profiles_invalid["error_code"] == "INVALID_REQUEST", profiles_invalid
assert profiles_invalid["protocol_version"] == 1, profiles_invalid

assert unknown_invalid["ok"] is False, unknown_invalid
assert unknown_invalid["error_code"] == "INVALID_REQUEST", unknown_invalid
assert unknown_invalid["secret_exposed"] is False, unknown_invalid

assert mixed_invalid["ok"] is False, mixed_invalid
assert mixed_invalid["error_code"] == "INVALID_REQUEST", mixed_invalid
assert mixed_invalid["secret_exposed"] is False, mixed_invalid

assert request_too_large["ok"] is False, request_too_large
assert request_too_large["error_code"] == "REQUEST_TOO_LARGE", request_too_large
assert request_too_large["secret_exposed"] is False, request_too_large

for value in (profiles_invalid, unknown_invalid, mixed_invalid, request_too_large):
    print(json.dumps(value, sort_keys=True))
PY

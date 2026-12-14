#!/usr/bin/env bash
set -euo pipefail

APP_BUNDLE="${1:-.build/package/SecretStore.app}"
APP="$APP_BUNDLE/Contents/MacOS/AgentSecretsApp"
CLI="$APP_BUNDLE/Contents/MacOS/agent-secrets"
if [[ ! -x "$CLI" ]]; then
  CLI="$APP_BUNDLE/Contents/Resources/bin/agent-secrets"
fi
SOCK="${CFFIXED_USER_HOME:-$HOME}/Library/Group Containers/ZS25A3DDRL.com.studioparkar.agentsecrets/daemon.sock"

if [[ ! -x "$APP" || ! -x "$CLI" ]]; then
  echo "Packaged app or CLI missing. Build with Scripts/package_app.sh first." >&2
  exit 64
fi

if [[ -S "$SOCK" ]] && lsof -t "$SOCK" >/dev/null 2>&1; then
  echo "A broker is already running. Run this check in a clean macOS account." >&2
  exit 1
fi

export CFFIXED_USER_HOME="${CFFIXED_USER_HOME:-$HOME}"
"$APP" &
apppid=$!
trap 'kill "$apppid" 2>/dev/null || true' EXIT

ready=false
for _ in $(seq 1 100); do
  if ! kill -0 "$apppid" 2>/dev/null; then
    echo "Packaged app exited before IPC was ready." >&2
    exit 1
  fi
  if [[ -S "$SOCK" ]] && lsof -a -p "$apppid" -U -Fn | grep -Fx "n$SOCK" >/dev/null; then
    ready=true
    break
  fi
  sleep 0.1
done

if [[ "$ready" != true ]]; then
  echo "IPC socket did not appear: $SOCK" >&2
  exit 1
fi

run_cli_json() {
  local mode="$1"
  shift
  local payload=""
  if [[ "$mode" == "stdin" ]]; then
    payload="$1"
    shift
  fi

  local output=""
  for _ in $(seq 1 50); do
    if [[ "$mode" == "stdin" ]]; then
      output=$(printf '%s\n' "$payload" | "$CLI" "$@" 2>/dev/null || true)
    else
      output=$("$CLI" "$@" 2>/dev/null || true)
    fi
    if [[ -n "$output" ]] && [[ "$output" != *'"error_code":"APP_NOT_RUNNING"'* ]]; then
      printf '%s' "$output"
      return 0
    fi
    sleep 0.1
  done
  printf '%s' "$output"
}

version_json=$(run_cli_json args version --json)
profiles_json=$(run_cli_json args profiles --json || true)
bad_version_json=$(run_cli_json stdin '{"protocol_version":2,"profile":"GitHub","purpose":"Bad version","method":"GET","path":"/user","headers":{}}' call --json || true)
locked_call_json=$(run_cli_json stdin '{"protocol_version":1,"profile":"GitHub","purpose":"Locked call","method":"GET","path":"/user","headers":{}}' call --json || true)
raw_socket_json=$(python3 - "$SOCK" <<'PY'
import json, socket, sys, time, os
sock = sys.argv[1]
for _ in range(100):
    if os.path.exists(sock):
        try:
            s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            s.connect(sock)
            s.sendall(json.dumps({"protocol_version":1,"command":"profiles"}).encode() + b"\n")
            print(s.recv(65536).decode().strip())
            s.close()
            sys.exit(0)
        except OSError:
            time.sleep(0.1)
    else:
        time.sleep(0.1)
print('socket_not_ready', file=sys.stderr)
sys.exit(1)
PY
)

team_id=$(python3 - <<'PY' "$APP_BUNDLE/Contents/Info.plist"
import plistlib, sys
with open(sys.argv[1], 'rb') as f:
    data = plistlib.load(f)
print(data.get('AgentSecretsCLITeamIdentifier', ''))
PY
)
requirement=$(python3 - <<'PY' "$APP_BUNDLE/Contents/Info.plist"
import plistlib, sys
with open(sys.argv[1], 'rb') as f:
    data = plistlib.load(f)
print(data.get('AgentSecretsCLIDesignatedRequirement', ''))
PY
)

python3 - "$team_id" "$requirement" "$version_json" "$profiles_json" "$bad_version_json" "$locked_call_json" "$raw_socket_json" <<'PY'
import json, sys

team_id, requirement = sys.argv[1], sys.argv[2]
version, profiles, bad_version, locked_call, raw_socket = [json.loads(arg) for arg in sys.argv[3:8]]

assert version["ok"] is True, version
assert version["protocol_version"] == 1, version
assert version["cli_version"] == "0.1.0", version

assert profiles["ok"] is False, profiles
assert profiles["error_code"] == "VAULT_LOCKED", profiles
assert profiles["profiles"] == [], profiles

assert bad_version["ok"] is False, bad_version
assert bad_version["error_code"] == "INCOMPATIBLE_VERSION", bad_version
assert bad_version["secret_exposed"] is False, bad_version

assert locked_call["ok"] is False, locked_call
assert locked_call["error_code"] == "VAULT_LOCKED", locked_call
assert locked_call["secret_exposed"] is False, locked_call
assert "receipt_id" in locked_call and locked_call["receipt_id"], locked_call

assert raw_socket["ok"] is False, raw_socket
assert raw_socket["error_code"] == "IPC_PEER_UNTRUSTED", raw_socket
assert raw_socket["secret_exposed"] is False, raw_socket

for value in (version, profiles, bad_version, locked_call, raw_socket):
    print(json.dumps(value, sort_keys=True))
PY

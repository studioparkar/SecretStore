#!/usr/bin/env bash
set -euo pipefail

repo_checks=()
external_blockers=()

run_check() {
  local name="$1"
  shift
  if "$@" >/tmp/agentsecrets-check.out 2>/tmp/agentsecrets-check.err; then
    repo_checks+=("PASS: $name")
  else
    repo_checks+=("FAIL: $name")
    echo "--- $name stdout ---"
    cat /tmp/agentsecrets-check.out || true
    echo "--- $name stderr ---"
    cat /tmp/agentsecrets-check.err || true
    exit 1
  fi
}

run_check "swift build" swift build
run_check "core checks" swift run AgentSecretsCoreChecks
run_check "package app" bash -lc 'Scripts/package_app.sh >/dev/null'
run_check "packaged smoke" bash -lc 'Scripts/smoke_packaged_cli.sh >/dev/null'
run_check "cli parser smoke" bash -lc 'Scripts/smoke_cli_parser.sh >/dev/null'

external_blockers+=("Developer ID signing/notarization has not been exercised with real credentials.")
external_blockers+=("Clean macOS account manual acceptance path has not been executed.")
external_blockers+=("Real approved GitHub API call with a user-provided token has not been executed through the packaged app/CLI.")

printf 'Repository-local evidence:\n'
printf '  %s\n' "${repo_checks[@]}"
printf '\nExternal-only blockers:\n'
printf '  %s\n' "${external_blockers[@]}"

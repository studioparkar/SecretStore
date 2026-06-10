#!/usr/bin/env bash
set -euo pipefail

swift build
swift run AgentSecretsCoreChecks
Scripts/package_app.sh >/dev/null
Scripts/smoke_packaged_cli.sh
Scripts/smoke_cli_parser.sh

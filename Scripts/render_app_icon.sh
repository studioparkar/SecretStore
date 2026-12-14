#!/usr/bin/env bash
# Renders the flat PNG fallbacks from the layered Icon Composer source
# (Sources/AppIcon-agent.icon), which is the single source of truth for the app icon.
#
# Outputs:
#   Sources/AppIcon.xcassets/AppIcon.appiconset/*.png  (asset-catalog fallback + .icns source)
#   site/favicon-32.png, site/apple-touch-icon.png, site/icon-128.png
#
# Run after editing the .icon in Icon Composer. Requires Xcode 26+ (ships Icon Composer).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ICON="$ROOT/Sources/AppIcon-agent.icon"
APPICONSET="$ROOT/Sources/AppIcon.xcassets/AppIcon.appiconset"
SITE="$ROOT/site"
DEVELOPER_DIR="${DEVELOPER_DIR:-$(xcode-select -p)}"
ICTOOL="${ICTOOL:-$DEVELOPER_DIR/../Applications/Icon Composer.app/Contents/Executables/ictool}"

if [[ ! -x "$ICTOOL" ]]; then
  echo "Icon Composer's ictool not found at: $ICTOOL" >&2
  echo "Install Xcode 26+ or set ICTOOL to its path." >&2
  exit 69
fi

work="$(mktemp -d "${TMPDIR:-/tmp}/secretstore-icon.XXXXXX")"
trap 'rm -rf "$work"' EXIT

"$ICTOOL" "$ICON" --export-image --output-file "$work/icon-1024.png" \
  --platform macOS --rendition Default --width 1024 --height 1024 --scale 1 >/dev/null

resize() { sips -z "$1" "$1" "$work/icon-1024.png" --out "$2" >/dev/null; }

resize 16 "$APPICONSET/icon_16x16.png"
resize 32 "$APPICONSET/icon_16x16@2x.png"
resize 32 "$APPICONSET/icon_32x32.png"
resize 64 "$APPICONSET/icon_32x32@2x.png"
resize 128 "$APPICONSET/icon_128x128.png"
resize 256 "$APPICONSET/icon_128x128@2x.png"
resize 256 "$APPICONSET/icon_256x256.png"
resize 512 "$APPICONSET/icon_256x256@2x.png"
resize 512 "$APPICONSET/icon_512x512.png"
cp "$work/icon-1024.png" "$APPICONSET/icon_512x512@2x.png"

resize 32 "$SITE/favicon-32.png"
resize 180 "$SITE/apple-touch-icon.png"
resize 128 "$SITE/icon-128.png"

echo "Rendered app icon fallbacks from $ICON"

#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
APP_NAME="TIMP Private Chat.app"
SRC_APP="$SCRIPT_DIR/dist/$APP_NAME"
DEST_APP="/Applications/$APP_NAME"

if [[ ! -d "$SRC_APP" ]]; then
  "$SCRIPT_DIR/build-app.sh" release
fi

echo "==> Installing to $DEST_APP..."
rm -rf "$DEST_APP"
cp -R "$SRC_APP" "$DEST_APP"

echo "✓ Installed: $DEST_APP"
echo "Launch with: open \"$DEST_APP\""

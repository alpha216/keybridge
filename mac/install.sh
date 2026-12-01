#!/bin/bash
# Builds KeyBridge and installs it to /Applications. --no-open leaves the running app alone.
set -euo pipefail
cd "$(dirname "$0")"
DEST=/Applications/KeyBridge.app
ID=local.keybridge.server
bash build.sh
if [ -e "$DEST" ]; then
    FOUND=$(/usr/libexec/PlistBuddy -c "Print :CFBundleIdentifier" "$DEST/Contents/Info.plist" 2>/dev/null || true)
    [ "$FOUND" = "$ID" ] || { echo "$DEST is a different app, not replacing it" >&2; exit 1; }
fi
rm -rf "$DEST.new"
ditto build/KeyBridge.app "$DEST.new"
codesign --verify --strict "$DEST.new"
if [ "${1:-}" != "--no-open" ] && pkill -x KeyBridge; then
    for _ in 1 2 3 4 5 6 7 8 9 10; do pgrep -x KeyBridge >/dev/null || break; sleep 0.5; done
fi
rm -rf "$DEST"
mv "$DEST.new" "$DEST"
echo "Installed: $DEST"
[ "${1:-}" = "--no-open" ] || open "$DEST"

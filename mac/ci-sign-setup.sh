#!/bin/bash
# Only for GitHub's throwaway Macs: puts the signing certificate into its own keychain.
set -euo pipefail
[ "${GITHUB_ACTIONS:-}" = true ] || { echo "only for GitHub Actions" >&2; exit 1; }
K="$RUNNER_TEMP/kb.keychain-db"
security create-keychain -p ci "$K"
security set-keychain-settings "$K"
security unlock-keychain -p ci "$K"
security import "$1" -k "$K" -P "$2" -T /usr/bin/codesign
security set-key-partition-list -S apple-tool:,apple: -s -k ci "$K" >/dev/null
security list-keychains -d user -s "$K" $(security list-keychains -d user | tr -d '"')
security find-certificate -a -Z "$K" | awk '/SHA-1/ {print $3; exit}' > "$RUNNER_TEMP/identity"
[ -s "$RUNNER_TEMP/identity" ]

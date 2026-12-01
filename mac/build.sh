#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
APP=build/KeyBridge.app
VERSION=$(tr -d "[:space:]" < VERSION)
[[ $VERSION =~ ^[0-9]+(\.[0-9]+)*$ ]] || { echo "Bad mac/VERSION: $VERSION" >&2; exit 1; }
mkdir -p "$APP/Contents/MacOS"
swiftc -swift-version 5 -O -o "$APP/Contents/MacOS/KeyBridge" src/*.swift
cat > "$APP/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>CFBundleIdentifier</key><string>local.keybridge.server</string>
<key>CFBundleName</key><string>KeyBridge</string>
<key>CFBundleExecutable</key><string>KeyBridge</string>
<key>CFBundlePackageType</key><string>APPL</string>
<key>CFBundleShortVersionString</key><string>$VERSION</string>
<key>NSDesktopFolderUsageDescription</key><string>복사한 파일을 Windows PC로 보냅니다.</string>
<key>NSDocumentsFolderUsageDescription</key><string>복사한 파일을 Windows PC로 보냅니다.</string>
<key>NSDownloadsFolderUsageDescription</key><string>복사한 파일을 Windows PC로 보냅니다.</string>
<key>NSRemovableVolumesUsageDescription</key><string>복사한 파일을 Windows PC로 보냅니다.</string>
<key>NSNetworkVolumesUsageDescription</key><string>복사한 파일을 Windows PC로 보냅니다.</string>
<key>LSUIElement</key><true/>
<key>NSLocalNetworkUsageDescription</key><string>같은 네트워크의 Windows PC와 키보드, 마우스, 클립보드를 공유합니다.</string>
</dict></plist>
PLIST
# A fixed identity keeps the permissions the user granted. Releases have one, local builds do not.
codesign --force ${KB_KEYCHAIN:+--keychain "$KB_KEYCHAIN"} --sign "${KB_SIGN_IDENTITY:--}" "$APP"
"$APP/Contents/MacOS/KeyBridge" --selftest
echo "Build OK: mac/$APP"

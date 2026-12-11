#!/bin/bash
# Build the app + extension for a device and install it (UDID in $1 or $MASKI_DEVICE).
# Needs ../target/aarch64-apple-ios/apple/libmaski.a (../tools/build-apple.sh). Config/server.json is optional.
set -euo pipefail
cd "$(dirname "$0")"
xcodegen -q
xcodebuild -project Maski.xcodeproj -scheme MaskiApp -configuration Release -destination 'generic/platform=iOS' \
  -derivedDataPath build -allowProvisioningUpdates build -quiet
DEV=${1:-${MASKI_DEVICE:-}}
if [ -n "$DEV" ]; then
  xcrun devicectl device install app --device "$DEV" build/Build/Products/Release-iphoneos/MaskiApp.app | tail -1
fi

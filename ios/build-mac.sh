#!/bin/bash
# Build the macOS app (maski.app with the tunnel and bypass app extensions) and, with --install,
# put it into /Applications (the copy macOS registers the extensions from; a second registered copy
# in the build folder is removed so the system does not pick a stale one), with its file dates
# settled so LaunchServices does not re-register it, and kill the tunnel, on later opens.
# Needs ../target/aarch64-apple-darwin/apple/libmaski.a (../tools/build-apple.sh).
#   ./build-mac.sh [--install] [--debug]
set -euo pipefail
cd "$(dirname "$0")"
CONF=Release
INSTALL=0
for a in "$@"; do
  case $a in
    --install) INSTALL=1 ;;
    --debug) CONF=Debug ;;
  esac
done
xcodegen -q
xcodebuild -project Maski.xcodeproj -scheme MaskiMac -configuration $CONF -destination 'platform=macOS,arch=arm64' \
  -derivedDataPath build-mac -allowProvisioningUpdates build -quiet
APP=build-mac/Build/Products/$CONF/maski.app
echo "built $APP"
# Only one copy of the extensions may be registered: with two (a build folder copy and
# /Applications, same bundle ids and version) pkd keeps re-electing between them and has launchd
# SIGTERM the running tunnel extension ("remove all extension instances: caller = pkd"), seen on
# 2026-11-12 seconds after every connect. Unregister every copy outside /Applications.
LSR=/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister
unregister_others() {
  local x p
  for x in org.example.maski.tunnel org.example.maski.proxy; do
    pluginkit -m -A -D -v -i $x 2>/dev/null | awk -F'\t' '{print $NF}' | grep '\.appex$' | grep -v '^/Applications/maski.app/' |
      while IFS= read -r p; do
        pluginkit -r "$p" 2>/dev/null
        "$LSR" -u "${p%%/Contents/PlugIns/*}" 2>/dev/null   # pluginkit -r alone does not drop it
        echo "unregistered ${p%%/Contents/PlugIns/*}"
      done
  done
  "$LSR" -u "$PWD/$APP" 2>/dev/null || true
}
if [ $INSTALL = 1 ]; then
  # Quit a running copy by its own PID (never pkill -f).
  for pid in $(pgrep -x maski || true); do kill "$pid" 2>/dev/null || true; done
  rm -rf /Applications/maski.app
  ditto "$APP" /Applications/maski.app
  rm -rf "$APP"
  # LaunchServices treats a bundle registered less than ~5 min after its modification time as
  # possibly still being copied and registers it again on every launch / open through
  # LaunchServices (`open`, a maski:// link, Finder, Dock, Spotlight) until one registration lands
  # later than that. Each re-registration unregisters and re-registers the embedded extensions, and
  # pkd then has launchd SIGTERM the running tunnel extension (seen 2026-11-12: "needs-reg ... reg
  # time X, mod time Y" -> pluginsunregistered -> "requesting termination" -> NE "Plugin failed").
  # ditto keeps the build's fresh mtimes, so a tunnel started soon after an install dropped at the
  # next link / Dock click. Settle the bundle: date its files 10 min back (not part of the code
  # signature) and register it now, so the record is final from the start.
  find /Applications/maski.app -exec touch -h -m -t "$(date -v-10M +%Y%m%d%H%M.%S)" {} +
  /System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister -f /Applications/maski.app
  pluginkit -a /Applications/maski.app/Contents/PlugIns/MaskiMacTunnel.appex /Applications/maski.app/Contents/PlugIns/MaskiMacProxy.appex 2>/dev/null || true
  echo "installed /Applications/maski.app"
fi
# A build-folder copy (--debug for --selftest / --snap) must not be the registered one either.
unregister_others

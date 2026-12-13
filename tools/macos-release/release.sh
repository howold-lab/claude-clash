#!/bin/zsh
# Package, install and verify a local build. Usage: tools/macos-release/release.sh <revision>   e.g. r28-rev9ad
#
# The installed app is the template: its bundle already carries the service tools, cores and
# resources. The app and service binaries are replaced together. Signing is local ad-hoc.
set -e
REV=${1:?usage: release.sh <revision, e.g. r28-rev9ad>}
ROOT=${0:A:h:h:h}
INST="$HOME/Applications/Claude Clash.app"
OUT="$ROOT/releases"
BIN="$ROOT/target/release/clash-verge"
SERVICE="$ROOT/vendor/clash-verge-service-ipc/target/release/clash-verge-service"
INSTALLER="$ROOT/vendor/clash-verge-service-ipc/target/release/clash-verge-service-install"
ID=local.ai-residential.clash-verge
[ -x "$BIN" ] || { echo "missing $BIN; run build.sh first"; exit 1; }
[ -x "$SERVICE" ] || { echo "missing $SERVICE; run build.sh first"; exit 1; }
[ -x "$INSTALLER" ] || { echo "missing $INSTALLER; run build.sh first"; exit 1; }
[ -d "$INST" ] || { echo "missing installed template $INST"; exit 1; }
mkdir -p "$OUT/rollback"

osascript -e 'tell application "Claude Clash" to quit' 2>/dev/null || true
for i in $(seq 1 15); do pgrep -f "Applications/Claude Clash.app/Contents/MacOS/clash-verge" >/dev/null || break; sleep 2; done
pgrep -f "Applications/Claude Clash.app/Contents/MacOS/clash-verge" >/dev/null && { echo "Claude Clash is still running"; exit 1; }

# Keep exactly one rollback: the version being replaced.
OLD=$(cat "$INST/Contents/Resources/guard-build-revision.txt" 2>/dev/null || echo unknown)
rm -f "$OUT"/rollback/*.zip(N)
ditto -c -k --keepParent "$INST" "$OUT/rollback/Claude-Clash-$OLD.zip"
echo "rollback: releases/rollback/Claude-Clash-$OLD.zip"

STAGE=$(mktemp -d)
trap 'rm -rf "$STAGE"' EXIT
APP="$STAGE/Claude Clash.app"
ditto "$INST" "$APP"
cp "$BIN" "$APP/Contents/MacOS/clash-verge"
cp "$SERVICE" "$APP/Contents/Resources/clash-verge-service"
cp "$INSTALLER" "$APP/Contents/Resources/clash-verge-service-install"
echo "$REV" > "$APP/Contents/Resources/guard-build-revision.txt"
/usr/libexec/PlistBuddy -c "Set :GuardBuildRevision $REV" "$APP/Contents/Info.plist" 2>/dev/null \
  || /usr/libexec/PlistBuddy -c "Add :GuardBuildRevision string $REV" "$APP/Contents/Info.plist"
for f in "$APP/Contents/MacOS/"* "$APP/Contents/Resources/clash-verge-service" \
         "$APP/Contents/Resources/clash-verge-service-install" "$APP/Contents/Resources/clash-verge-service-uninstall"; do
  codesign --force --options runtime,library --sign - --timestamp=none --identifier "$ID.${f:t}" "$f" 2>/dev/null
done
codesign --force --options runtime,library --sign - --timestamp=none --identifier "$ID" "$APP" 2>/dev/null
codesign --verify --deep --strict "$APP"

if ! "$APP/Contents/Resources/clash-verge-service-install" --prepare-install --ensure \
  --gid "$(id -g)" --prompt "Install the Claude Clash background service" \
  --core verge-mihomo "$APP/Contents/MacOS/verge-mihomo" \
  --core verge-mihomo-alpha "$APP/Contents/MacOS/verge-mihomo-alpha"; then
  open "$INST"
  echo "service update failed; previous app reopened"
  exit 1
fi
rm -rf "$INST"
ditto "$APP" "$INST"
codesign --verify --deep --strict "$INST"
open "$INST"
echo "installed $REV; waiting for automatic takeover"
zsh "${0:A:h}/verify.sh"

VER=$(/usr/libexec/PlistBuddy -c "Print CFBundleShortVersionString" "$INST/Contents/Info.plist")
NAME="Claude-Clash-v$VER-$REV-$(lipo -archs "$INST/Contents/MacOS/clash-verge")"
DMG_SRC="$STAGE/dmg"
mkdir -p "$DMG_SRC"
ditto "$INST" "$DMG_SRC/Claude Clash.app"
ln -s /Applications "$DMG_SRC/Applications"
find "$OUT" -maxdepth 1 -name 'Claude-Clash-*' -delete
hdiutil create -volname "Claude Clash" -srcfolder "$DMG_SRC" -ov -format UDZO -fs HFS+ "$OUT/$NAME.dmg" >/dev/null 2>&1
ditto -c -k --keepParent "$INST" "$OUT/$NAME.zip"
(cd "$OUT" && shasum -a 256 "$NAME.dmg" > "$NAME.dmg.sha256" && shasum -a 256 "$NAME.zip" > "$NAME.zip.sha256")
echo "release: releases/$NAME.dmg"

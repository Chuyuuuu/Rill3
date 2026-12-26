#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/../.." && pwd)"
PKG_DIR="$ROOT_DIR/build/macos"
DIST_DIR="$ROOT_DIR/bin/dist"
APP_DIR="$DIST_DIR/Rill.app"
DMG_PATH="$DIST_DIR/Rill-macOS-universal.dmg"

GO_BIN="${GO_BIN:-$(command -v go)}"

mkdir -p "$DIST_DIR"
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

echo "[1/5] Building pure-Go native GPU Gio binaries (darwin/arm64 + darwin/amd64)..."
(
  cd "$ROOT_DIR"
  CGO_ENABLED=1 GOOS=darwin GOARCH=arm64 CGO_CFLAGS="-mmacosx-version-min=13.0" CGO_LDFLAGS="-mmacosx-version-min=13.0" \
    "$GO_BIN" build -trimpath -ldflags="-s -w" -o "$DIST_DIR/rill-gui-darwin-arm64" ./cmd/rill-gui
  CGO_ENABLED=1 GOOS=darwin GOARCH=amd64 CGO_CFLAGS="-mmacosx-version-min=13.0" CGO_LDFLAGS="-mmacosx-version-min=13.0" \
    "$GO_BIN" build -trimpath -ldflags="-s -w" -o "$DIST_DIR/rill-gui-darwin-amd64" ./cmd/rill-gui
  cp "$DIST_DIR/rill-gui-darwin-arm64" "$ROOT_DIR/bin/rill-gui"
)

echo "[2/5] Creating Universal Mach-O app binary (arm64 + x86_64)..."
rm -rf "$APP_DIR"
mkdir -p "$APP_DIR/Contents/MacOS" "$APP_DIR/Contents/Resources"
lipo -create \
  "$DIST_DIR/rill-gui-darwin-arm64" \
  "$DIST_DIR/rill-gui-darwin-amd64" \
  -output "$APP_DIR/Contents/MacOS/Rill"
chmod 755 "$APP_DIR/Contents/MacOS/Rill"

echo "[3/5] Generating multi-resolution AppIcon.icns..."
clang -fobjc-arc -O2 -framework Cocoa "$ROOT_DIR/build/tools/gen_icon.m" -o "$TMP_DIR/gen_icon"
"$TMP_DIR/gen_icon" "$TMP_DIR/AppIcon.iconset"
iconutil -c icns "$TMP_DIR/AppIcon.iconset" -o "$APP_DIR/Contents/Resources/AppIcon.icns"

echo "[4/5] Installing Info.plist and ad-hoc signing Rill.app..."
cp "$PKG_DIR/Info.plist" "$APP_DIR/Contents/Info.plist"
plutil -lint "$APP_DIR/Contents/Info.plist"
xattr -cr "$APP_DIR" 2>/dev/null || true
codesign --force --sign - "$APP_DIR"
codesign --verify --deep --strict --verbose=2 "$APP_DIR"
touch "$APP_DIR"
/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister -f "$APP_DIR" 2>/dev/null || true

echo "[5/5] Packaging drag-to-Applications Universal DMG..."
DMG_STAGE="$TMP_DIR/dmg"
mkdir -p "$DMG_STAGE"
cp -R "$APP_DIR" "$DMG_STAGE/Rill.app"
ln -s /Applications "$DMG_STAGE/Applications"
rm -f "$DMG_PATH"
hdiutil create -volname "Rill" -srcfolder "$DMG_STAGE" -ov -format UDZO "$DMG_PATH" >/dev/null

echo "Done!"
echo "  App: $APP_DIR"
echo "  DMG: $DMG_PATH"

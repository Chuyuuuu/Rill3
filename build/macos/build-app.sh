#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/../.." && pwd)"
PKG_DIR="$ROOT_DIR/build/macos"
DIST_DIR="$ROOT_DIR/bin/dist"
APP_DIR="$DIST_DIR/Rill.app"

# Target architecture: universal (default: arm64 + amd64), arm64, amd64, or native
TARGET_ARCH="${RILL_MACOS_ARCH:-universal}"
if [ "$TARGET_ARCH" = "native" ]; then
  case "$(uname -m)" in
    arm64) TARGET_ARCH="arm64" ;;
    x86_64) TARGET_ARCH="amd64" ;;
    *) echo "Unsupported host architecture: $(uname -m)" >&2; exit 1 ;;
  esac
fi

case "$TARGET_ARCH" in
  universal|arm64|amd64) ;;
  *) echo "Unsupported RILL_MACOS_ARCH=$TARGET_ARCH (expected: universal|arm64|amd64|native)" >&2; exit 1 ;;
esac

DMG_PATH="$DIST_DIR/Rill-macOS-${TARGET_ARCH}.dmg"
GO_BIN="${GO_BIN:-$(command -v go)}"
RILL_VERSION="${RILL_VERSION:-v1.1.2-beta}"

mkdir -p "$DIST_DIR"
# Clean stale intermediate slice binaries from older builds
rm -f "$DIST_DIR/rill-gui-darwin-arm64" "$DIST_DIR/rill-gui-darwin-amd64"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

build_slice() {
  local arch="$1"
  local out="$2"
  CGO_ENABLED=1 GOOS=darwin GOARCH="$arch" \
    CGO_CFLAGS="-mmacosx-version-min=13.0" \
    CGO_LDFLAGS="-mmacosx-version-min=13.0" \
    "$GO_BIN" build -tags macosbundle -trimpath \
    -ldflags="-s -w -X github.com/Chuyuuuu/Rill3/internal/update.CurrentVersion=${RILL_VERSION} -extldflags=-Wl,-dead_strip" \
    -o "$out" ./cmd/rill-gui
}

echo "[1/5] Building native GPU Gio binary (${TARGET_ARCH}, -tags macosbundle + dead_strip)..."
(
  cd "$ROOT_DIR"
  if [ "$TARGET_ARCH" = "universal" ]; then
    build_slice arm64 "$TMP_DIR/rill-gui-darwin-arm64"
    build_slice amd64 "$TMP_DIR/rill-gui-darwin-amd64"
  else
    build_slice "$TARGET_ARCH" "$TMP_DIR/rill-gui-darwin-$TARGET_ARCH"
  fi
)

echo "[2/5] Assembling Rill.app bundle & shared Contents/Resources/..."
rm -rf "$APP_DIR"
mkdir -p "$APP_DIR/Contents/MacOS" "$APP_DIR/Contents/Resources/fonts"
if [ "$TARGET_ARCH" = "universal" ]; then
  lipo -create \
    "$TMP_DIR/rill-gui-darwin-arm64" \
    "$TMP_DIR/rill-gui-darwin-amd64" \
    -output "$APP_DIR/Contents/MacOS/Rill"
else
  cp "$TMP_DIR/rill-gui-darwin-$TARGET_ARCH" "$APP_DIR/Contents/MacOS/Rill"
fi
chmod 755 "$APP_DIR/Contents/MacOS/Rill"

# Store fonts and UI icon ONCE in Contents/Resources/ so Universal Mach-O
# does not duplicate ~1.35 MiB of embedded assets across both slices.
cp "$ROOT_DIR/internal/gui/assets/rill-256.png" "$APP_DIR/Contents/Resources/rill-256.png"
cp "$ROOT_DIR/internal/gui/assets/fonts/"*.ttf.gz "$APP_DIR/Contents/Resources/fonts/"
cp "$ROOT_DIR/internal/gui/assets/fonts/OFL.txt" "$APP_DIR/Contents/Resources/fonts/"
mkdir -p "$APP_DIR/Contents/Resources/licenses"
cp "$ROOT_DIR/LICENSE" "$ROOT_DIR/THIRD_PARTY_NOTICES.md" "$APP_DIR/Contents/Resources/licenses/"
cp -R "$ROOT_DIR/third_party" "$APP_DIR/Contents/Resources/licenses/"

echo "[3/5] Generating compact lossless AppIcon.icns..."
clang -fobjc-arc -O2 -framework Cocoa "$ROOT_DIR/build/tools/gen_icon.m" -o "$TMP_DIR/gen_icon"
"$TMP_DIR/gen_icon" "$TMP_DIR/AppIcon.iconset"
# Omit the oversized 1024px (808 KiB) & duplicate 512px@2x PNG slots while
# keeping crisp lossless RGBA icons up to 512x512px.
rm -f "$TMP_DIR/AppIcon.iconset/icon_512x512@2x.png" "$TMP_DIR/AppIcon.iconset/icon_256x256@2x.png"
if command -v python3 >/dev/null 2>&1; then
  python3 - "$TMP_DIR/AppIcon.iconset" <<'PY' 2>/dev/null || true
import glob, os, sys
from PIL import Image
for p in glob.glob(os.path.join(sys.argv[1], "*.png")):
    Image.open(p).save(p, format="PNG", optimize=True, compress_level=9)
PY
fi
iconutil -c icns "$TMP_DIR/AppIcon.iconset" -o "$APP_DIR/Contents/Resources/AppIcon.icns"

echo "[4/5] Installing Info.plist and ad-hoc signing Rill.app..."
cp "$PKG_DIR/Info.plist" "$APP_DIR/Contents/Info.plist"
plutil -lint "$APP_DIR/Contents/Info.plist"
xattr -cr "$APP_DIR" 2>/dev/null || true
codesign --force --sign - "$APP_DIR"
codesign --verify --deep --strict --verbose=2 "$APP_DIR"
touch "$APP_DIR"
/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister -f "$APP_DIR" 2>/dev/null || true

echo "[5/5] Packaging LZMA-compressed DMG (${TARGET_ARCH}, macOS 13.0+)..."
DMG_STAGE="$TMP_DIR/dmg"
mkdir -p "$DMG_STAGE"
cp -R "$APP_DIR" "$DMG_STAGE/Rill.app"
ln -s /Applications "$DMG_STAGE/Applications"
rm -f "$DMG_PATH"
hdiutil create -volname "Rill" -srcfolder "$DMG_STAGE" -ov -format ULMO "$DMG_PATH" >/dev/null

echo "Done!"
du -sh "$APP_DIR" "$DMG_PATH" "$APP_DIR/Contents/MacOS/Rill" "$APP_DIR/Contents/Resources"

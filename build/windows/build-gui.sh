#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/../.." && pwd)"
DIST_DIR="$ROOT_DIR/bin/dist"
OUT_PATH="${RILL_WIN_OUT:-$DIST_DIR/rill-gui-windows-amd64.exe}"
GO_BIN="${GO_BIN:-$(command -v go)}"
RILL_VERSION="${RILL_VERSION:-v1.1.2-beta}"

mkdir -p "$(dirname "$OUT_PATH")"

# Guard against Go 1.26.0 / 1.26.1 Windows runtime crash bug (Go #77975 / #78041:
# Windows async preemption + internal/poll UDP rsan stack corruption under load).
# Automatically select a safe toolchain when the host defaults to 1.26.0 / 1.26.1.
GO_VER="$("$GO_BIN" env GOVERSION 2>/dev/null || true)"
if [ "$GO_VER" = "go1.26.0" ] || [ "$GO_VER" = "go1.26.1" ]; then
  if [ -z "${GOTOOLCHAIN:-}" ] || [ "${GOTOOLCHAIN}" = "auto" ] || [ "${GOTOOLCHAIN}" = "local" ]; then
    export GOTOOLCHAIN="go1.27.5"
    echo "Detected $GO_VER (affected by Go #77975/#78041 on Windows); switching GOTOOLCHAIN=$GOTOOLCHAIN..."
  fi
fi

EFFECTIVE_VER="$("$GO_BIN" env GOVERSION 2>/dev/null || true)"
if [ "$EFFECTIVE_VER" = "go1.26.0" ] || [ "$EFFECTIVE_VER" = "go1.26.1" ]; then
  echo "ERROR: refusing to build Windows GUI with $EFFECTIVE_VER (Go #77975/#78041 runtime crash under high-throughput UDP)." >&2
  echo "Please build with Go >= 1.26.2 / 1.27+ (e.g. GOTOOLCHAIN=go1.27.5)." >&2
  exit 1
fi

echo "Building Windows GUI ($EFFECTIVE_VER, windows/amd64, CGO_ENABLED=0)..."
(
  cd "$ROOT_DIR"
  CGO_ENABLED=0 GOOS=windows GOARCH=amd64 \
    "$GO_BIN" build -trimpath \
    -ldflags="-s -w -H windowsgui -X github.com/Chuyuuuu/Rill3/internal/update.CurrentVersion=${RILL_VERSION}" \
    -o "$OUT_PATH" ./cmd/rill-gui
)

ls -lh "$OUT_PATH"
"$GO_BIN" version -m "$OUT_PATH" | head -n 5

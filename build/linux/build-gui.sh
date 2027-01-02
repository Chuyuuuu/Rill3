#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/../.." && pwd)"
DIST_DIR="$ROOT_DIR/bin/dist"
mkdir -p "$DIST_DIR"

GO_BIN="${GO_BIN:-$(command -v go)}"
MOD_CACHE="$("$GO_BIN" env GOMODCACHE)"
RILL_VERSION="${RILL_VERSION:-v1.1.2-beta}"

build_arch() {
  local ARCH="$1"
  local PLATFORM="linux/$ARCH"
  local OUT="/src/bin/dist/rill-gui-linux-$ARCH"
  echo "=== Building native Gio GPU Linux binary for $PLATFORM ==="
  docker run --rm --platform "$PLATFORM" \
    -v "$ROOT_DIR:/src" \
    -v "$MOD_CACHE:/go/pkg/mod" \
    -w /src \
    -e DEBIAN_FRONTEND=noninteractive \
    -e RILL_VERSION="$RILL_VERSION" \
    golang:1.25-bookworm \
    bash -c "
      set -euo pipefail
      apt-get update -qq && apt-get install -y -qq --no-install-recommends \
        pkg-config libwayland-dev libx11-dev libx11-xcb-dev libxkbcommon-dev \
        libxkbcommon-x11-dev libgles2-mesa-dev libegl1-mesa-dev libxcursor-dev \
        libxfixes-dev libvulkan-dev >/dev/null
      CGO_ENABLED=1 GOOS=linux GOARCH=$ARCH go build -trimpath -ldflags=\"-s -w -X github.com/Chuyuuuu/Rill3/internal/update.CurrentVersion=\${RILL_VERSION} -extldflags=-Wl,--gc-sections\" -o '$OUT' ./cmd/rill-gui
    "
}

build_arch amd64
build_arch arm64
ls -lh "$DIST_DIR"/rill-gui-linux-*
file "$DIST_DIR"/rill-gui-linux-*

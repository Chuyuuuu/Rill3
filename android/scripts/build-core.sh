#!/usr/bin/env bash
set -euo pipefail

# Build pure-Go Rill/4 Android VPN core (cmd/rill-android) into Android jniLibs.
# Requires ONLY Go (zero Android NDK required!).
#
# Usage:
#   ./android/scripts/build-core.sh              # build arm64-v8a + armeabi-v7a + x86_64
#   ./android/scripts/build-core.sh arm64-v8a    # build a single ABI (fastest for local dev)

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
ANDROID_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
REPO_ROOT="$(cd "$ANDROID_DIR/.." && pwd)"
JNILIBS_DIR="$ANDROID_DIR/app/src/main/jniLibs"
RILL_VERSION="${RILL_VERSION:-v1.1.2-beta}"

if [ -n "${GO_BIN:-}" ]; then
  GO="$GO_BIN"
elif [ -x "$REPO_ROOT/../.toolchain/go/bin/go" ]; then
  GO="$REPO_ROOT/../.toolchain/go/bin/go"
else
  GO="$(command -v go)"
fi

if [ ! -d "$REPO_ROOT/cmd/rill-android" ] || [ ! -d "$REPO_ROOT/internal/rill" ]; then
  echo "Error: cmd/rill-android or internal/rill not found in $REPO_ROOT." >&2
  echo "If using git sparse-checkout, run: ./scripts/sparse-checkout.sh android" >&2
  exit 1
fi

ABIS=("$@")
if [ ${#ABIS[@]} -eq 0 ]; then
  ABIS=("arm64-v8a" "armeabi-v7a" "x86_64")
fi

build_abi() {
  local abi="$1"
  local goarch=""
  local goarm=""
  case "$abi" in
    arm64-v8a)   goarch="arm64" ;;
    armeabi-v7a) goarch="arm"; goarm="7" ;;
    x86_64)      goarch="amd64" ;;
    x86)         goarch="386" ;;
    *)
      echo "Unsupported ABI: $abi" >&2
      exit 1
      ;;
  esac

  local out_dir="$JNILIBS_DIR/$abi"
  local out_file="$out_dir/librillcore.so"
  mkdir -p "$out_dir"
  echo "[rill-android] Building $abi (linux/$goarch) -> $out_file"
  (
    cd "$REPO_ROOT"
    local ldflags="-s -w -X github.com/Chuyuuuu/Rill3/internal/update.CurrentVersion=${RILL_VERSION}"
    if [ -n "$goarm" ]; then
      CGO_ENABLED=0 GOOS=linux GOARCH="$goarch" GOARM="$goarm" \
        "$GO" build -trimpath -ldflags="$ldflags" -o "$out_file" ./cmd/rill-android
    else
      CGO_ENABLED=0 GOOS=linux GOARCH="$goarch" \
        "$GO" build -trimpath -ldflags="$ldflags" -o "$out_file" ./cmd/rill-android
    fi
  )
  chmod 755 "$out_file"
}

for abi in "${ABIS[@]}"; do
  build_abi "$abi"
done

ls -lh "$JNILIBS_DIR"/*/librillcore.so

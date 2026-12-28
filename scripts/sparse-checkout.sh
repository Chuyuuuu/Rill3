#!/usr/bin/env bash
set -euo pipefail

# Rill/4 Monorepo Git Sparse-Checkout Helper
#
# Lets developers check out only the components they work on inside this single
# monorepo, while keeping Go module root files (go.mod, go.sum, README, LICENSE)
# automatically present via Git cone-mode sparse-checkout.
#
# Usage:
#   ./scripts/sparse-checkout.sh <profile>
#   ./scripts/sparse-checkout.sh clone-cmd <profile> [repo_url]
#   ./scripts/sparse-checkout.sh status
#
# Profiles:
#   core        Server, CLI client, subscription tool & protocol core
#   desktop     Desktop Gio GUI + protocol core + packaging scripts
#   android     Android Studio Kotlin app + pure-Go cmd/rill-android + protocol core
#   android-ui  Android Studio Kotlin UI only (smallest checkout; reuse prebuilt librillcore.so)
#   full        Disable sparse-checkout and materialize the entire monorepo

REPO_URL_DEFAULT="https://github.com/Chuyuuuu/Rill3.git"

profile_dirs() {
  case "$1" in
    core)
      echo "cmd/rill cmd/rill-client cmd/rill-sub cmd/internal internal/rill internal/update deploy docs scripts third_party"
      ;;
    desktop)
      echo "cmd/rill-gui internal/gui internal/rill internal/update build docs scripts third_party"
      ;;
    android)
      echo "android cmd/rill-android internal/rill internal/update docs scripts third_party"
      ;;
    android-ui)
      echo "android docs scripts third_party"
      ;;
    *)
      return 1
      ;;
  esac
}

usage() {
  cat <<'EOF'
Rill/4 Monorepo Sparse-Checkout Helper

Usage:
  ./scripts/sparse-checkout.sh <profile>
  ./scripts/sparse-checkout.sh status
  ./scripts/sparse-checkout.sh clone-cmd <profile> [repo_url]

Profiles:
  core        Go protocol core, server (rill), CLI client (rill-client), rill-sub, deploy
  desktop     Desktop native Gio GUI (rill-gui), internal/gui, internal/rill, build
  android     Android Kotlin app (android/) + pure-Go VPN core (cmd/rill-android, internal/rill)
  android-ui  Android Kotlin app only (android/) — ideal for UI-only contributors
  full        Disable sparse-checkout and restore the complete repository
EOF
}

cmd="${1:-}"
if [ -z "$cmd" ] || [ "$cmd" = "-h" ] || [ "$cmd" = "--help" ]; then
  usage
  exit 0
fi

if [ "$cmd" = "clone-cmd" ]; then
  profile="${2:-android}"
  url="${3:-$REPO_URL_DEFAULT}"
  if [ "$profile" = "full" ]; then
    echo "git clone $url"
    exit 0
  fi
  if ! dirs="$(profile_dirs "$profile")"; then
    echo "Unknown profile: $profile" >&2
    usage >&2
    exit 1
  fi
  cat <<EOF
git clone --filter=blob:none --no-checkout $url Rill3 && cd Rill3
git sparse-checkout init --cone
git sparse-checkout set $dirs
git checkout
EOF
  exit 0
fi

REPO_ROOT="$(git rev-parse --show-toplevel 2>/dev/null || true)"
if [ -z "$REPO_ROOT" ]; then
  echo "Error: must be run inside a Git repository checkout." >&2
  exit 1
fi
cd "$REPO_ROOT"

if [ "$cmd" = "status" ]; then
  if git sparse-checkout list >/dev/null 2>&1; then
    echo "Sparse-checkout active (cone mode):"
    git sparse-checkout list
  else
    echo "Sparse-checkout is currently disabled (full monorepo checkout)."
  fi
  exit 0
fi

if [ "$cmd" = "full" ]; then
  echo "[rill] Disabling sparse-checkout -> restoring full monorepo..."
  git sparse-checkout disable
  echo "[rill] Done. Full monorepo checked out."
  exit 0
fi

if ! dirs="$(profile_dirs "$cmd")"; then
  echo "Unknown profile: $cmd" >&2
  usage >&2
  exit 1
fi

echo "[rill] Applying sparse-checkout profile '$cmd' (cone mode)..."
git sparse-checkout init --cone
# shellcheck disable=SC2086
git sparse-checkout set $dirs
echo "[rill] Active directories:"
git sparse-checkout list

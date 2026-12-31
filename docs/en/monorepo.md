# Monorepo Layout & Android Client Guide

[简体中文](../zh-CN/monorepo.md) · **English**

The server, CLI, desktop and Android clients share [`internal/rill`](../../internal/rill). The repository name and Go module path remain `github.com/Chuyuuuu/Rill3`.

Use `main` for Rill/4 (`v1.0.0`) and `legacy` for the older Rill/3 (`v1.1.1-alpha`). Choose the branch by protocol generation. When switching to Rill/4, [upgrade both endpoints together](getting-started.md).

---

## Repository Structure

```text
Rill3/
├── internal/rill/        # Shared protocol engine (QUIC v1, ML-KEM TLS 1.3, selective retransmission, Coupled CC, RILLSUB1)
├── internal/update/      # Shared release lookup and asset selection
├── cmd/internal/         # Shared CLI compatibility helpers
├── cmd/rill/             # Server, multi-entry relay & SOCKS5 client
├── cmd/rill-client/      # CLI mixed proxy client
├── cmd/rill-sub/         # Encrypted RILLSUB1 subscription generator/server
├── cmd/rill-gui/         # Native GPU desktop GUI (Windows / macOS / Linux)
├── internal/gui/         # Desktop GUI views, tray & Mihomo companion
├── cmd/rill-android/     # Pure-Go Android VPN core (gVisor L3 TUN + router + local API)
├── android/              # Android Studio project (Kotlin + Jetpack Compose MD3)
├── scripts/              # Monorepo sparse-checkout and helper scripts
└── docs/                 # Bilingual documentation
```

---

## Partial Clone & Git Sparse-Checkout

Combine Git blobless clone (`--filter=blob:none`) with `--cone` sparse-checkout to download only the directories you need plus top-level module files (`go.mod`, `go.sum`, `README.md`):

### 1. Android App + Go VPN Core (Recommended for Android development)

```bash
git clone --filter=blob:none --no-checkout https://github.com/Chuyuuuu/Rill3.git Rill3
cd Rill3
git sparse-checkout init --cone
git sparse-checkout set android cmd/rill-android internal/rill internal/update docs scripts third_party
git checkout
```

### 2. Android Kotlin UI Only (Smallest checkout)

This profile omits the Go sources. To run the VPN, use the full Android profile or supply a matching prebuilt `librillcore.so` for the device ABI.

```bash
git clone --filter=blob:none --no-checkout https://github.com/Chuyuuuu/Rill3.git Rill3
cd Rill3
git sparse-checkout init --cone
git sparse-checkout set android docs scripts third_party
git checkout
```

### 3. Protocol Core, Server & CLI Only

```bash
git clone --filter=blob:none --no-checkout https://github.com/Chuyuuuu/Rill3.git Rill3
cd Rill3
git sparse-checkout init --cone
git sparse-checkout set cmd/rill cmd/rill-client cmd/rill-sub cmd/internal internal/rill internal/update deploy docs scripts third_party
git checkout
```

### 4. Desktop GUI Only

```bash
git clone --filter=blob:none --no-checkout https://github.com/Chuyuuuu/Rill3.git Rill3
cd Rill3
git sparse-checkout init --cone
git sparse-checkout set cmd/rill-gui internal/gui internal/rill internal/update build docs scripts third_party
git checkout
```

### 5. Switching Profiles Inside an Existing Clone

Use [`scripts/sparse-checkout.sh`](../../scripts/sparse-checkout.sh):

```bash
./scripts/sparse-checkout.sh android      # Android app + Go VPN core
./scripts/sparse-checkout.sh android-ui   # Android Kotlin project only
./scripts/sparse-checkout.sh core         # Server, CLI & protocol core
./scripts/sparse-checkout.sh desktop      # Desktop GUI
./scripts/sparse-checkout.sh full         # Restore full monorepo
./scripts/sparse-checkout.sh status       # Show active sparse directories
```

---

## Android Client Architecture & Features

For the [UDP-only configuration](getting-started.md), set the UDP endpoint, leave REALITY empty, set `tcp_rail` to `off` and enable `no_racing` in the node editor. Start the server with `-no-racing` too. Each setting controls only the local sender.

### Zero-NDK Pure-Go Architecture

- **Pure-Go VPN Core (`cmd/rill-android`)**: Reuses `internal/rill` directly alongside a pure-Go `sagernet/gvisor` L3 IPv4/IPv6 TUN stack (TCP, UDP, smart DNS, routing, encrypted `RILLSUB1` subscriptions, and latency/egress probing).
- **Packaging**: Cross-compiled with `CGO_ENABLED=0` into `arm64-v8a`, `armeabi-v7a`, and `x86_64` `librillcore.so` binaries under `android/app/src/main/jniLibs/` (`useLegacyPackaging = true`, `android:extractNativeLibs="true"`). **No Android NDK is required.**
- **Loop-Free VPN & Rootless Multihoming**: `RillVpnService` excludes its own package via `addDisallowedApplication(packageName)`, so the Go core subprocess (inheriting the app UID) naturally bypasses the TUN device. The TUN file descriptor is handed off via Android `LocalSocket` + Unix `SCM_RIGHTS`, runtime control uses a token-authenticated loopback HTTP API (including `/api/multihome`), and when multihoming is enabled, `RillVpnService` keeps Wi-Fi and cellular networks active concurrently via `ConnectivityManager.requestNetwork` and binds Go core sockets rootlessly via `LocalSocket + SCM_RIGHTS` (`Network.bindSocket(fd)`).

### Feature Highlights

- **System-Wide Android VPN & Wi-Fi + 5G Multihoming**: Live speed & RTT foreground notification with one-tap disconnect, Quick Settings Tile, optional auto-connect on boot, optional concurrent Wi-Fi + cellular multihoming toggle in Settings, and handover recovery via `ConnectivityManager.NetworkCallback`.
- **Node & Subscription Management**: Hitless node switching (keeps TUN alive), full node editor (REALITY / HTTP/3 MASQUE / UPGen / QUIC covers, structured multi-entry relays, handshake splitting, MASQUE path, per-node interface override, `tlsInsecure`, TLS 1.3 TCP rail, SNI, port ranges, lanes, bandwidth, traffic shaping), single/batch latency + egress IP probing, QR/URI/JSON sharing, camera QR scanner, `rill://` deep links, JSON backup import/export, and saved HTTP(S) / `RILLSUB1` encrypted subscriptions (with Salt & `#fp=` TLS pin support).
- **Smart Routing & Split Tunneling**: Rule Mode, Direct LAN, or Global modes; per-app split tunneling (All / Exclude selected / Proxy only selected) with search & system-app toggle.
- **Local Mixed Proxy & Material You**: Optional local SOCKS5 + HTTP proxy listener with LAN sharing toggle; Jetpack Compose Material Design 3 UI with Android 12+ Dynamic Color and Light/Dark/System themes.

---

## Building in Android Studio

### Prerequisites

- Go 1.25+ to compile `librillcore.so` without the Android NDK
- Android Studio with JDK 17+ and the Android SDK Platform 36.1 specified in [the app build file](../../android/app/build.gradle.kts)

### Steps

1. **Build the pure-Go core binaries** from the repository root:

   ```bash
   # Build all 3 ABIs (arm64-v8a, armeabi-v7a, x86_64)
   ./android/scripts/build-core.sh

   # Or build only arm64-v8a for fast local device iteration
   ./android/scripts/build-core.sh arm64-v8a
   ```

2. **Open in Android Studio**:
   - Click **Open** and select the `android/` directory.
   - You can also run the `:app:buildGoCore` Gradle task to rebuild the Go binaries.

3. **Command-line test & debug APK**:

   ```bash
   cd android
   ./gradlew testDebugUnitTest assembleDebug
   ```

   Output APK: `android/app/build/outputs/apk/debug/app-debug.apk`.

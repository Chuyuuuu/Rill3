# Monorepo Layout & Android Client Guide

Rill/3 uses a single **Monorepo** to maintain the protocol core, server, CLI, desktop GUI, and Android client together so every target shares [`internal/rill`](../../internal/rill) without version drift. Developers can use Git Cone-Mode **Sparse Checkout** to fetch only the components they work on.

---

## Repository Structure

```text
Rill3/
├── internal/rill/        # Shared protocol engine (QUIC v1, ML-KEM TLS 1.3, RLNC, CCv3, RILLSUB1)
├── cmd/rill/             # Server & SOCKS5 client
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
git sparse-checkout set android cmd/rill-android internal/rill docs scripts
git checkout
```

### 2. Android Kotlin UI Only (Smallest checkout)

```bash
git clone --filter=blob:none --no-checkout https://github.com/Chuyuuuu/Rill3.git Rill3
cd Rill3
git sparse-checkout init --cone
git sparse-checkout set android docs scripts
git checkout
```

### 3. Protocol Core, Server & CLI Only

```bash
git clone --filter=blob:none --no-checkout https://github.com/Chuyuuuu/Rill3.git Rill3
cd Rill3
git sparse-checkout init --cone
git sparse-checkout set cmd/rill cmd/rill-client cmd/rill-sub internal/rill deploy docs scripts
git checkout
```

### 4. Desktop GUI Only

```bash
git clone --filter=blob:none --no-checkout https://github.com/Chuyuuuu/Rill3.git Rill3
cd Rill3
git sparse-checkout init --cone
git sparse-checkout set cmd/rill-gui internal/gui internal/rill build docs scripts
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

### Zero-NDK Pure-Go Architecture

- **Pure-Go VPN Core (`cmd/rill-android`)**: Reuses `internal/rill` directly alongside a pure-Go `sagernet/gvisor` L3 IPv4/IPv6 TUN stack (TCP, UDP, smart DNS, routing, encrypted `RILLSUB1` subscriptions, and latency/egress probing).
- **Packaging**: Cross-compiled with `CGO_ENABLED=0` into `arm64-v8a`, `armeabi-v7a`, and `x86_64` `librillcore.so` binaries under `android/app/src/main/jniLibs/` (`useLegacyPackaging = true`, `android:extractNativeLibs="true"`). **No Android NDK is required.**
- **Loop-Free VPN Integration**: `RillVpnService` excludes its own package via `addDisallowedApplication(packageName)`, so the Go core subprocess (inheriting the app UID) naturally bypasses the TUN device. The TUN file descriptor is handed off via Android `LocalSocket` + Unix `SCM_RIGHTS`, and runtime control uses a token-authenticated loopback HTTP API.

### Feature Highlights

- **System-Wide Android VPN**: Live speed & RTT foreground notification with one-tap disconnect, Quick Settings Tile, optional auto-connect on boot, and Wi-Fi ↔ cellular handover recovery via `ConnectivityManager.NetworkCallback`.
- **Node & Subscription Management**: Hitless node switching (keeps TUN alive), full node editor (QUIC/Mimic, TLS 1.3 TCP rail, SNI, port ranges, lanes, bandwidth, FEC, traffic shaping), single/batch latency + egress IP probing, QR/URI/JSON sharing, camera QR scanner, `rill://` deep links, JSON backup import/export, and saved HTTP(S) / `RILLSUB1` encrypted subscriptions (with Salt & `#fp=` TLS pin support).
- **Smart Routing & Split Tunneling**: Rule Mode, Direct LAN, or Global modes; per-app split tunneling (All / Exclude selected / Proxy only selected) with search & system-app toggle.
- **Local Mixed Proxy & Material You**: Optional local SOCKS5 + HTTP proxy listener with LAN sharing toggle; Jetpack Compose Material Design 3 UI with Android 12+ Dynamic Color and Light/Dark/System themes.

---

## Building in Android Studio

### Prerequisites

- Go 1.24+ (to compile `librillcore.so`; no Android NDK needed)
- Android Studio (with bundled JBR / JDK 17+ and Android SDK 36)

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

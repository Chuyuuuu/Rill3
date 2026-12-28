# Release Asset Naming & Publishing Standard

[简体中文](../zh-CN/release-standard.md) · **English**

This document defines the unified GitHub Release asset naming standard, compatibility rules, and publishing checklist for Rill/3 **starting from the next release after `v1.1.0-alpha`**. It resolves ambiguity in the asset list where server binaries (`rill-linux-*`) had no `server` qualifier alongside multiple `rill-client-*`, `rill-gui-*`, and `rill-tty-*` client binaries.

---

## 1. Release Asset Naming Table

Every published binary and installer follows a role-first naming scheme so users can identify server vs. client artifacts at a glance:

| Role | Entrypoint | Standard Asset Name (Next Release+) | Legacy Name (`<= v1.1.0-alpha`) | Notes |
| :--- | :--- | :--- | :--- | :--- |
| **Server / Core** | `cmd/rill` | `rill-server-linux-amd64`<br>`rill-server-linux-arm64` | `rill-linux-amd64`<br>`rill-linux-arm64` | Main server & core binary (`server` / `keygen` / `client` / `update`) |
| **Subscription Server (optional)** | `cmd/rill-sub` | `rill-sub-linux-amd64`<br>`rill-sub-linux-arm64` | *(not packaged)* | Standalone encrypted `RILLSUB1` subscription generator & HTTPS server |
| **Lightweight CLI Client** | `cmd/rill-client` | `rill-cli-darwin-amd64`<br>`rill-cli-darwin-arm64`<br>`rill-cli-linux-amd64`<br>`rill-cli-linux-arm64`<br>`rill-cli-windows-amd64.exe` | `rill-client-<os>-<arch>[.exe]` | Single-file mixed SOCKS5+HTTP CLI client with multi-node JSON & `rill://` URIs |
| **Headless Linux TTY Client** | `cmd/rill-gui` (`-tags ttyonly`) | `rill-tty-linux-amd64`<br>`rill-tty-linux-arm64` | Unchanged | Static `CGO_ENABLED=0` interactive terminal menu + daemon + autostart |
| **Desktop Native GPU GUI** | `cmd/rill-gui` | `Rill-macOS-universal.dmg`<br>`rill-gui-windows-amd64.exe`<br>`rill-gui-linux-amd64`<br>`rill-gui-linux-arm64` | Unchanged | Native GPU Gio desktop client (zero browser/WebView dependency) |
| **Android Native VPN App** | `android/` + `cmd/rill-android` | `Rill-Android-universal.apk` | Unchanged | Signed Release APK bundling `arm64-v8a` / `armeabi-v7a` / `x86_64` pure-Go cores |
| **Checksums** | — | `SHA256SUMS.txt` | Unchanged | Alphabetically sorted SHA-256 digests covering every binary/installer asset |

### Naming Rules

1. **Explicit Role Prefixes**: Use `rill-server-` for the server/core binary, `rill-sub-` for the standalone subscription service, `rill-cli-` for the lightweight CLI client, `rill-tty-` for the Linux interactive TTY client, and `rill-gui-` for desktop GUI binaries (end-user installers keep `Rill-macOS-universal.dmg` and `Rill-Android-universal.apk`).
2. **OS & Arch Suffixes**: Always use lowercase Go `GOOS` / `GOARCH` identifiers (`linux`, `darwin`, `windows`; `amd64`, `arm64`), appending `.exe` on Windows executables.
3. **No Embedded Version in Filenames**: Release tags already version download URLs; omitting version strings from filenames keeps download scripts and built-in update matching stable across releases.

---

## 2. Migration Checklist for Adopting the New Names

When cutting the next release under this naming standard, apply the following changes together:

1. **Update Built-in Release Updater ([`internal/update/update.go`](../../internal/update/update.go))**:
   - Update `matchAssetName` (and [`internal/update/update_test.go`](../../internal/update/update_test.go)) so:
     - `KindCore` (`cmd/rill`) matches `rill-server-<os>-<arch>` first, falling back to `rill-<os>-<arch>`;
     - `KindClient` (`cmd/rill-client`) matches `rill-cli-<os>-<arch>[.exe]` first, falling back to `rill-client-<os>-<arch>[.exe]`.
   - Existing `v1.1.0-alpha` binaries still detect the newer tag and fall back to opening the GitHub Release page (`ReleaseURL`) if legacy asset names are absent.
2. **Version Injection**:
   - Inject the exact release tag into all Go binaries:
     ```sh
     -ldflags "-s -w -X github.com/Chuyuuuu/Rill3/internal/update.CurrentVersion=<tag>"
     ```
   - Bump `versionCode` and `versionName` in [`android/app/build.gradle.kts`](../../android/app/build.gradle.kts) to match the tag.
3. **Docs & Release Notes**:
   - Update the Downloads tables in the GitHub Release notes and cross-compile examples in [`docs/en/getting-started.md`](getting-started.md) / [`docs/zh-CN/getting-started.md`](../zh-CN/getting-started.md).

---

## 3. Pre-Release Checklist

1. **Verification**:
   - `go vet ./...` and `GOOS=linux GOARCH=amd64 go vet ./...` pass;
   - `go test -race -count=1 ./...` passes;
   - `./android/scripts/build-core.sh` and `./gradlew testDebugUnitTest assembleRelease` pass with a signed Release APK.
2. **Packaging**:
   - Build desktop packages with [`build/macos/build-app.sh`](../../build/macos/build-app.sh) and [`build/linux/build-gui.sh`](../../build/linux/build-gui.sh);
   - Build server, CLI, and TTY binaries with `CGO_ENABLED=0` and `go build -trimpath` using the exact names above.
3. **Integrity**:
   - Regenerate `SHA256SUMS.txt` and verify every uploaded asset matches its entry;
   - For the archived v1.1.1-alpha distribution, verify the tag against `legacy`. Its original checksums cover the original packages. Verify the supplementary `THIRD_PARTY_NOTICES.zip` against its separate release-note digest and distribute it alongside those packages. See [third-party notices](../../THIRD_PARTY_NOTICES.md).

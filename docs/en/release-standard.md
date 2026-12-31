# Release Asset Naming & Publishing Standard

[简体中文](../zh-CN/release-standard.md) · **English**

This guide covers Rill/4 releases from [Chuyuuuu/Rill3](https://github.com/Chuyuuuu/Rill3). [v1.0.0](https://github.com/Chuyuuuu/Rill3/releases/tag/v1.0.0) belongs to Rill/4 on `main`. The older `v1.1.1-alpha` belongs to Rill/3 on `legacy`. Check the protocol generation before comparing version numbers and [upgrade both endpoints together](getting-started.md).

---

## 1. Release Asset Naming Table

Use role, platform and architecture to identify each binary.

| Role | Entrypoint | Standard asset name | Rill/3 name (through `v1.1.0-alpha`) | Notes |
| :--- | :--- | :--- | :--- | :--- |
| **Server / Core** | `cmd/rill` | `rill-server-linux-amd64`<br>`rill-server-linux-arm64` | `rill-linux-amd64`<br>`rill-linux-arm64` | Main server & core binary (`server` / `relay` / `keygen` / `client` / `update`) |
| **Subscription Server (optional)** | `cmd/rill-sub` | `rill-sub-linux-amd64`<br>`rill-sub-linux-arm64` | *(not packaged)* | Standalone encrypted `RILLSUB1` subscription generator & HTTPS server |
| **Lightweight CLI Client** | `cmd/rill-client` | `rill-cli-darwin-amd64`<br>`rill-cli-darwin-arm64`<br>`rill-cli-linux-amd64`<br>`rill-cli-linux-arm64`<br>`rill-cli-windows-amd64.exe` | `rill-client-<os>-<arch>[.exe]` | Single-file mixed SOCKS5+HTTP CLI client with multi-node JSON & `rill://` URIs |
| **Headless Linux TTY Client** | `cmd/rill-gui` (`-tags ttyonly`) | `rill-tty-linux-amd64`<br>`rill-tty-linux-arm64` | Unchanged | Static `CGO_ENABLED=0` interactive terminal menu + daemon + autostart |
| **Desktop Native GPU GUI** | `cmd/rill-gui` | `Rill-macOS-universal.dmg`<br>`rill-gui-windows-amd64.exe`<br>`rill-gui-linux-amd64`<br>`rill-gui-linux-arm64` | Unchanged | Native GPU Gio desktop client (zero browser/WebView dependency) |
| **Android Native VPN App** | `android/` + `cmd/rill-android` | `Rill-Android-universal.apk` | Unchanged | Signed Release APK bundling `arm64-v8a` / `armeabi-v7a` / `x86_64` pure-Go cores |
| **Licenses and notices** | [Index](../../THIRD_PARTY_NOTICES.md) | `THIRD_PARTY_NOTICES.zip` | See release notes | Distribute with binaries and installers |
| **Checksums** | — | `SHA256SUMS.txt` | Unchanged | Sorted SHA-256 digests of the release assets, including notices |

### Naming Rules

1. **Explicit Role Prefixes**: Use `rill-server-` for the server/core binary, `rill-sub-` for the standalone subscription service, `rill-cli-` for the lightweight CLI client, `rill-tty-` for the Linux interactive TTY client, and `rill-gui-` for desktop GUI binaries (end-user installers keep `Rill-macOS-universal.dmg` and `Rill-Android-universal.apk`).
2. **OS & Arch Suffixes**: Always use lowercase Go `GOOS` / `GOARCH` identifiers (`linux`, `darwin`, `windows`; `amd64`, `arm64`), appending `.exe` on Windows executables.
3. **No Embedded Version in Filenames**: Release tags already version download URLs; omitting version strings from filenames keeps download scripts and built-in update matching stable across releases.

---

## 2. Updater compatibility and build versions

The [updater](../../internal/update/update.go) checks GitHub releases in `Chuyuuuu/Rill3`. Its `MatchAssetNames` function already prefers role-specific names.

- `KindServer` (`cmd/rill`) prefers `rill-server-<os>-<arch>` and accepts `rill-<os>-<arch>` as a fallback.
- `KindCLI` (`cmd/rill-client`) prefers `rill-cli-<os>-<arch>` and accepts `rill-client-<os>-<arch>` as a fallback.
- If no asset matches, the updater links to the release page. A matching name alone does not establish Rill/4 wire compatibility. Check the release notes and upgrade both endpoints together.

For a tagged release, set `TAG` to the intended tag. Use the same linker option for each Go target that imports `internal/update`. This Linux server example keeps the existing module path.

```sh
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath \
  -ldflags "-s -w -X github.com/Chuyuuuu/Rill3/internal/update.CurrentVersion=${TAG:?set TAG}" \
  -o bin/rill-server-linux-amd64 ./cmd/rill
```

Check the embedded versions, including builds produced by packaging scripts. Increment Android's `versionCode` and set `versionName` in [the app build file](../../android/app/build.gradle.kts). Match the release notes to the packages actually uploaded.

## 3. Pre-release checks

1. Run the [contribution checks](../../CONTRIBUTING.md) and [updater tests](../../internal/update/update_test.go). Verify the source revision and tag against the intended commit on `origin/main`.
2. Build server, CLI and TTY binaries with `CGO_ENABLED=0` and `go build -trimpath`. Include `-tags ttyonly` for the TTY build. Use the [macOS](../../build/macos/build-app.sh) and [Linux](../../build/linux/build-gui.sh) desktop packaging scripts on supported hosts.
3. For Android, run `./android/scripts/build-core.sh` from the repository root and `./gradlew testDebugUnitTest assembleRelease` from `android/`. Verify that the APK contains all three ABIs and has the intended signature. The Gradle release build can complete without a signing configuration.
4. Compare `go version -m` for each binary and the Android release runtime classpath with [the notice index](../../THIRD_PARTY_NOTICES.md). Check embedded fonts, native libraries and upstream NOTICE files. Refresh the inventory and license texts for any changed components.
5. Build the companion archive with `python3 scripts/package-notices.py dist/THIRD_PARTY_NOTICES.zip` in a clean tagged checkout. Ship it with the binaries. Verify the notices under `assets/licenses/` in the APK and `Contents/Resources/licenses/` in Rill.app. Link the matching source and notices in the release notes.
6. Generate `SHA256SUMS.txt` for binaries, installers and the notice archive. Verify each uploaded filename and digest against it.

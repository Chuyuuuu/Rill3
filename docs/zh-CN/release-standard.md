# Release 产物命名与发版标准

[English](../en/release-standard.md) · **简体中文**

本文适用于 [Chuyuuuu/Rill3](https://github.com/Chuyuuuu/Rill3) 的 Rill/4 发版。[v1.0.0](https://github.com/Chuyuuuu/Rill3/releases/tag/v1.0.0) 对应 `main` 分支的 Rill/4，旧版 `v1.1.1-alpha` 对应 `legacy` 分支的 Rill/3。跨协议版本不能只看版本号大小，须[同步升级客户端和服务端](getting-started.md)。

---

## 1. 产物命名标准

二进制文件名标明角色、平台与架构。

| 角色 | 源码入口 | 标准产物命名 | Rill/3 旧命名（`v1.1.0-alpha` 及之前） | 说明 |
| :--- | :--- | :--- | :--- | :--- |
| **服务端 / 核心** | `cmd/rill` | `rill-server-linux-amd64`<br>`rill-server-linux-arm64` | `rill-linux-amd64`<br>`rill-linux-arm64` | 服务端主程序（含 `server` / `relay` / `keygen` / `client` / `update` 子命令） |
| **独立订阅服务端（可选）** | `cmd/rill-sub` | `rill-sub-linux-amd64`<br>`rill-sub-linux-arm64` | *(未单独打包)* | 独立 `RILLSUB1` 加密订阅生成与 HTTPS 托管服务 |
| **轻量 CLI 客户端** | `cmd/rill-client` | `rill-cli-darwin-amd64`<br>`rill-cli-darwin-arm64`<br>`rill-cli-linux-amd64`<br>`rill-cli-linux-arm64`<br>`rill-cli-windows-amd64.exe` | `rill-client-<os>-<arch>[.exe]` | 单文件命令行客户端（混合 SOCKS5+HTTP、多节点 JSON、`rill://`） |
| **Linux TTY 交互客户端** | `cmd/rill-gui` (`-tags ttyonly`) | `rill-tty-linux-amd64`<br>`rill-tty-linux-arm64` | 保持不变 | 静态 `CGO_ENABLED=0` 终端菜单客户端，支持后台守护与开机自启 |
| **桌面原生 GUI 客户端** | `cmd/rill-gui` | `Rill-macOS-universal.dmg`<br>`rill-gui-windows-amd64.exe`<br>`rill-gui-linux-amd64`<br>`rill-gui-linux-arm64` | 保持不变 | 原生 GPU Gio 客户端（无浏览器/WebView 依赖） |
| **Android 原生客户端** | `android/` + `cmd/rill-android` | `Rill-Android-universal.apk` | 保持不变 | 签名 Release APK，内置 `arm64-v8a` / `armeabi-v7a` / `x86_64` 纯 Go 内核 |
| **许可和声明** | [声明索引](../../THIRD_PARTY_NOTICES.md) | `THIRD_PARTY_NOTICES.zip` | 参见发布说明 | 与二进制及安装包共同分发 |
| **校验文件** | — | `SHA256SUMS.txt` | 保持不变 | 按文件名升序排列，覆盖二进制、安装包和声明压缩包 |

### 命名约定细则

1. **角色前缀明确**：服务端统一使用 `rill-server-`，订阅服务使用 `rill-sub-`，无界面命令行客户端使用 `rill-cli-`，终端菜单端使用 `rill-tty-`，桌面 GUI 使用 `rill-gui-`（macOS DMG 与 Android APK 使用首字母大写的面向终端用户的安装包名 `Rill-macOS-universal.dmg`、`Rill-Android-universal.apk`）。
2. **平台与架构标识**：遵循 Go 标准 `GOOS` / `GOARCH` 小写命名（`linux`、`darwin`、`windows`；`amd64`、`arm64`），Windows 可执行文件必须保留 `.exe` 后缀。
3. **无版本号后缀**：Release 资产文件名不内嵌版本号（版本号已由 GitHub Release tag 与目录路径承载），以保持自动化下载脚本与内建更新器匹配规则稳定。

---

## 2. 更新器兼容性与构建版本

[更新器](../../internal/update/update.go)查询 `Chuyuuuu/Rill3` 的 GitHub Release。`MatchAssetNames` 已优先匹配含角色前缀的名称。

- `KindServer`（`cmd/rill`）优先匹配 `rill-server-<os>-<arch>`，兼容 `rill-<os>-<arch>`。
- `KindCLI`（`cmd/rill-client`）优先匹配 `rill-cli-<os>-<arch>`，兼容 `rill-client-<os>-<arch>`。
- 未匹配到文件时，更新器提供发布页面链接。文件名匹配不能保证线协议兼容，请先确认发布说明，再同步升级两端。

正式发版时，将 `TAG` 设为目标标签，为引用 `internal/update` 的 Go 构建目标传入相同的链接参数。以下为 Linux 服务端示例，模块路径沿用原名。

```sh
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath \
  -ldflags "-s -w -X github.com/Chuyuuuu/Rill3/internal/update.CurrentVersion=${TAG:?set TAG}" \
  -o bin/rill-server-linux-amd64 ./cmd/rill
```

检查二进制文件内的版本号，包括打包脚本生成的文件。在 [Android 构建文件](../../android/app/build.gradle.kts)中递增 `versionCode` 并设置 `versionName`。发布说明只列出实际上传的文件。

## 3. 发版前检查清单

1. 执行[贡献指南](../../CONTRIBUTING.md)中的检查和[更新器测试](../../internal/update/update_test.go)，核对源码版本与标签均对应 `origin/main` 上的目标提交。
2. 服务端、CLI 和 TTY 使用 `CGO_ENABLED=0` 和 `go build -trimpath` 编译，TTY 另加 `-tags ttyonly`。桌面端在支持的平台运行 [macOS](../../build/macos/build-app.sh) 和 [Linux](../../build/linux/build-gui.sh) 打包脚本。
3. 在仓库根目录运行 `./android/scripts/build-core.sh`，再到 `android/` 目录运行 `./gradlew testDebugUnitTest assembleRelease`。核对 APK 包含全部三个 ABI，且签名符合预期。未配置签名时，Gradle 也可能成功构建 Release 包。
4. 逐个核对二进制的 `go version -m`、Android 发布版运行时依赖和[第三方声明](../../THIRD_PARTY_NOTICES.md)。检查嵌入字体、原生库和上游 NOTICE。组件变化时同步更新清单和许可原文。
5. 在干净的标签检出目录运行 `python3 scripts/package-notices.py dist/THIRD_PARTY_NOTICES.zip`，将生成的压缩包与二进制共同发布。核对 APK 的 `assets/licenses/` 和 Rill.app 的 `Contents/Resources/licenses/`。发布说明附上对应源码和第三方声明的链接。
6. 为二进制、安装包和声明压缩包生成 `SHA256SUMS.txt`，逐个核对已上传的文件名与摘要。

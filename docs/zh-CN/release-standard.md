# Release 产物命名与发版标准

[English](../en/release-standard.md) · **简体中文**

本文档定义 Rill/3 从**下一个 Release（`v1.1.0-alpha` 之后的版本）**起统一执行的 GitHub Release 产物命名规范、发版检查清单与更新器兼容性要求，解决旧版资产列表中服务端（`rill-linux-*`）与各类客户端（`rill-client-*` / `rill-gui-*` / `rill-tty-*`）角色不够直观的问题。

---

## 1. 产物命名标准

所有二进制与安装包按「**角色一目了然、平台与架构后缀统一**」的原则命名：

| 角色 | 源码入口 | 标准产物命名（下一 Release 起启用） | 旧命名（`v1.1.0-alpha` 及之前） | 说明 |
| :--- | :--- | :--- | :--- | :--- |
| **服务端 / 核心** | `cmd/rill` | `rill-server-linux-amd64`<br>`rill-server-linux-arm64` | `rill-linux-amd64`<br>`rill-linux-arm64` | 服务端主程序（含 `server` / `keygen` / `client` / `update` 子命令） |
| **独立订阅服务端（可选）** | `cmd/rill-sub` | `rill-sub-linux-amd64`<br>`rill-sub-linux-arm64` | *(未单独打包)* | 独立 `RILLSUB1` 加密订阅生成与 HTTPS 托管服务 |
| **轻量 CLI 客户端** | `cmd/rill-client` | `rill-cli-darwin-amd64`<br>`rill-cli-darwin-arm64`<br>`rill-cli-linux-amd64`<br>`rill-cli-linux-arm64`<br>`rill-cli-windows-amd64.exe` | `rill-client-<os>-<arch>[.exe]` | 单文件命令行客户端（混合 SOCKS5+HTTP、多节点 JSON、`rill://`） |
| **Linux TTY 交互客户端** | `cmd/rill-gui` (`-tags ttyonly`) | `rill-tty-linux-amd64`<br>`rill-tty-linux-arm64` | 保持不变 | 静态 `CGO_ENABLED=0` 终端菜单客户端，支持后台守护与开机自启 |
| **桌面原生 GUI 客户端** | `cmd/rill-gui` | `Rill-macOS-universal.dmg`<br>`rill-gui-windows-amd64.exe`<br>`rill-gui-linux-amd64`<br>`rill-gui-linux-arm64` | 保持不变 | 原生 GPU Gio 客户端（无浏览器/WebView 依赖） |
| **Android 原生客户端** | `android/` + `cmd/rill-android` | `Rill-Android-universal.apk` | 保持不变 | 签名 Release APK，内置 `arm64-v8a` / `armeabi-v7a` / `x86_64` 纯 Go 内核 |
| **校验文件** | — | `SHA256SUMS.txt` | 保持不变 | 按文件名升序排列，覆盖本次 Release 全部二进制与安装包 |

### 命名约定细则

1. **角色前缀明确**：服务端统一使用 `rill-server-`，订阅服务使用 `rill-sub-`，无界面命令行客户端使用 `rill-cli-`，终端菜单端使用 `rill-tty-`，桌面 GUI 使用 `rill-gui-`（macOS DMG 与 Android APK 使用首字母大写的面向终端用户的安装包名 `Rill-macOS-universal.dmg`、`Rill-Android-universal.apk`）。
2. **平台与架构标识**：遵循 Go 标准 `GOOS` / `GOARCH` 小写命名（`linux`、`darwin`、`windows`；`amd64`、`arm64`），Windows 可执行文件必须保留 `.exe` 后缀。
3. **无版本号后缀**：Release 资产文件名不内嵌版本号（版本号已由 GitHub Release tag 与目录路径承载），以保持自动化下载脚本与内建更新器匹配规则稳定。

---

## 2. 切换新命名时的代码与兼容清单

在下一次发版正式切换为上述命名时，需同步完成以下联动改动：

1. **同步更新内建更新器（[`internal/update/update.go`](../../internal/update/update.go)）**：
   - 调整 `matchAssetName`（及 [`internal/update/update_test.go`](../../internal/update/update_test.go)）：
     - `KindCore`（`cmd/rill`）优先匹配 `rill-server-<os>-<arch>`，并保留 `rill-<os>-<arch>` 作为回退兼容；
     - `KindClient`（`cmd/rill-client`）优先匹配 `rill-cli-<os>-<arch>[.exe]`，并保留 `rill-client-<os>-<arch>[.exe]` 作为回退兼容。
   - 注：旧版 `v1.1.0-alpha` 的 `rill` / `rill-client` 在扫描到新命名 Release 时，仍可正确检出新版本并回退打开 GitHub Release 页面下载。
2. **版本注入一致性**：
   - 所有 Go 产物编译时统一注入与 tag 一致的版本号：
     ```sh
     -ldflags "-s -w -X github.com/Chuyuuuu/Rill3/internal/update.CurrentVersion=<tag>"
     ```
   - 同步递增 [`android/app/build.gradle.kts`](../../android/app/build.gradle.kts) 中的 `versionCode` 与 `versionName`。
3. **文档与脚本同步**：
   - 同步更新 Release Notes 中的 Downloads 表格与 [`docs/zh-CN/getting-started.md`](getting-started.md) / [`docs/en/getting-started.md`](../en/getting-started.md) 中的交叉编译示例。

---

## 3. 发版前检查清单

1. **代码与测试**：
   - `go vet ./...` 与 `GOOS=linux GOARCH=amd64 go vet ./...` 通过；
   - `go test -race -count=1 ./...` 全部通过；
   - Android 侧执行 `./android/scripts/build-core.sh`、`./gradlew testDebugUnitTest assembleRelease` 全部通过且 APK 已签名。
2. **产物构建**：
   - 桌面端使用 [`build/macos/build-app.sh`](../../build/macos/build-app.sh) 与 [`build/linux/build-gui.sh`](../../build/linux/build-gui.sh) 打包；
   - 纯 Go 服务端与 CLI / TTY 使用 `CGO_ENABLED=0`、`go build -trimpath` 构建并按本标准命名。
3. **完整性校验**：
   - 生成并核对 `SHA256SUMS.txt`，确保与上传到 GitHub Release 的产物数量、文件名和校验和完全一致；
   - 归档的 v1.1.1-alpha 标签与 `legacy` 对齐。原校验文件覆盖原始发行物。另按发布说明中的独立摘要核对补充附件 `THIRD_PARTY_NOTICES.zip`，与原始发行物一起提供。详见[第三方声明](../../THIRD_PARTY_NOTICES.md)。

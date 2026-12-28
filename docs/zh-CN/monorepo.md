# Monorepo 组织与 Android 客户端指南

Rill/3 采用单仓库（Monorepo）统一维护协议核心、服务端、桌面端与 Android 客户端，所有客户端直接共享 [`internal/rill`](../../internal/rill) 协议栈，避免跨仓库版本漂移。同时通过 Git Cone-Mode **Sparse Checkout** 支持按需拉取，开发者无需下载无关子项目即可独立开发与构建。

---

## 仓库目录结构

```text
Rill3/
├── internal/rill/        # 核心协议引擎（QUIC v1 / TLS 1.3 ML-KEM / RLNC / CCv3 / RILLSUB1）
├── cmd/rill/             # 服务端与基础 SOCKS5
├── cmd/rill-client/      # 命令行混合代理客户端
├── cmd/rill-sub/         # RILLSUB1 加密订阅生成与托管工具
├── cmd/rill-gui/         # 桌面原生 Gio GUI（Windows / macOS / Linux）
├── internal/gui/         # 桌面 GUI 视图、托盘与伴侣模式实现
├── cmd/rill-android/     # Android 纯 Go VPN 内核（gVisor L3 TUN + 分流 + 控制 API）
├── android/              # Android Studio 工程（Kotlin + Jetpack Compose MD3）
├── scripts/              # Monorepo sparse-checkout 与辅助脚本
└── docs/                 # 中英文文档
```

---

## 按需拉取（Git Sparse-Checkout）

使用 `--filter=blob:none`（部分克隆）配合 `--cone` 稀疏检出，克隆时仅下载目标目录及仓库根目录文件（`go.mod`、`go.sum`、`README` 等）：

### 1. 仅拉取 Android 客户端 + Go VPN 内核（推荐 Android 开发者）

```bash
git clone --filter=blob:none --no-checkout https://github.com/Chuyuuuu/Rill3.git Rill3
cd Rill3
git sparse-checkout init --cone
git sparse-checkout set android cmd/rill-android internal/rill docs scripts
git checkout
```

### 2. 仅拉取 Android Kotlin UI（最小检出）

```bash
git clone --filter=blob:none --no-checkout https://github.com/Chuyuuuu/Rill3.git Rill3
cd Rill3
git sparse-checkout init --cone
git sparse-checkout set android docs scripts
git checkout
```

### 3. 仅拉取协议核心与服务端 / CLI

```bash
git clone --filter=blob:none --no-checkout https://github.com/Chuyuuuu/Rill3.git Rill3
cd Rill3
git sparse-checkout init --cone
git sparse-checkout set cmd/rill cmd/rill-client cmd/rill-sub internal/rill deploy docs scripts
git checkout
```

### 4. 仅拉取桌面端 GUI

```bash
git clone --filter=blob:none --no-checkout https://github.com/Chuyuuuu/Rill3.git Rill3
cd Rill3
git sparse-checkout init --cone
git sparse-checkout set cmd/rill-gui internal/gui internal/rill build docs scripts
git checkout
```

### 5. 在已有克隆中快速切换视图

仓库内置了 [`scripts/sparse-checkout.sh`](../../scripts/sparse-checkout.sh) 辅助脚本：

```bash
./scripts/sparse-checkout.sh android      # 切换到 Android 完整开发视图
./scripts/sparse-checkout.sh android-ui   # 仅保留 Android Studio 工程
./scripts/sparse-checkout.sh core         # 仅保留服务端 / CLI / 协议核心
./scripts/sparse-checkout.sh desktop      # 仅保留桌面 GUI
./scripts/sparse-checkout.sh full         # 恢复完整仓库
./scripts/sparse-checkout.sh status       # 查看当前稀疏检出目录
```

---

## Android 客户端架构与功能

### 技术架构（零 NDK 依赖）

- **纯 Go VPN 内核（`cmd/rill-android`）**：直接复用 `internal/rill` 全部特性（QUIC v1、ML-KEM 后量子 TLS 1.3、多路径 IPv4/IPv6 + TLS TCP 轨道、SIMD RLNC、CCv3、`RILLSUB1` 加密订阅），集成纯 Go `sagernet/gvisor` L3 IPv4/IPv6 TUN 协议栈。
- **打包方式**：通过 `CGO_ENABLED=0` 交叉编译为 `arm64-v8a`、`armeabi-v7a`、`x86_64` 的 `librillcore.so`，随 APK 打包到 `jniLibs/`（`useLegacyPackaging = true` + `extractNativeLibs = true`），**完全不需要安装 Android NDK**。
- **零环路 VPN 机制**：`RillVpnService` 将自身包名加入 `addDisallowedApplication(packageName)`，Go 子进程继承应用 UID 自动排除 TUN；系统 TUN 文件描述符经由 Android `LocalSocket` + Unix `SCM_RIGHTS` 直接移交给 Go 进程，控制面通过带随机 Token 的本地回环 HTTP 通信。

### 功能清单

- **一键全系统 VPN 代理**：前台通知栏实时显示下载/上传速率、RTT 与快捷断开按钮；支持下拉快捷设置磁贴（Quick Settings Tile）与开机自启。
- **节点全功能管理**：多节点切换（不断开 TUN 热切换）、手动新增与高级参数编辑（QUIC/Mimic、TLS 1.3 TCP 轨道、SNI、端口范围、多路 Lanes、带宽与 FEC 参数、流量整形等级等）、单节点/批量端到端延迟与出口 IP 测速、二维码与 `rill://` / JSON 分享。
- **全格式导入与订阅管理**：支持 `rill://` 链接、系统 Deep Link 唤起、相机扫码、JSON 文件导入、普通 HTTP(S) 订阅以及带 Salt / `#fp=` 证书指纹钉扎的 `RILLSUB1` 加密订阅，支持一键批量刷新与删除管理。
- **智能路由与加密 DNS**：支持**规则模式**、**局域网直连**、**全局模式**三种分流模式；代理域名经由 Rill/3 隧道内 TCP DNS 解析。
- **分应用代理（Split Tunneling）**：支持全部应用、排除所选应用（黑名单）、仅代理所选应用（白名单），内置已安装应用搜索与系统应用筛选器。
- **本地混合代理与局域网共享**：可选开启本地 SOCKS5 + HTTP 混合代理端口，支持局域网内其他设备连接。
- **网络无缝切换与 Material You**：监听 `ConnectivityManager.NetworkCallback` 在 Wi-Fi / 5G 切换时主动刷新 DNS 与底层会话；采用 Jetpack Compose Material Design 3，支持 Android 12+ 动态取色与浅色/深色/跟随系统主题。

---

## 在 Android Studio 中编译与运行

### 环境要求

- Go 1.24+（用于编译 `librillcore.so`，无需 Android NDK）
- Android Studio（内置 JDK 17+ / JBR 与 Android SDK 36）

### 构建步骤

1. **编译纯 Go 内核**（在仓库根目录执行）：

   ```bash
   # 编译全部三个 ABI（arm64-v8a、armeabi-v7a、x86_64）
   ./android/scripts/build-core.sh

   # 或者仅编译真机常用的 arm64-v8a（最快）
   ./android/scripts/build-core.sh arm64-v8a
   ```

2. **使用 Android Studio 打开**：
   - 在 Android Studio 中选择 **Open**，打开仓库下的 `android/` 目录即可自动完成 Gradle Sync、调试与运行。
   - 也可以直接在 Gradle 任务面板执行 `:app:buildGoCore` 触发内核重编。

3. **命令行构建 APK 与单测**：

   ```bash
   cd android
   ./gradlew testDebugUnitTest assembleDebug
   ```

   产物路径：`android/app/build/outputs/apk/debug/app-debug.apk`。

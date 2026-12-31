<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/rill4-banner-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="docs/assets/rill4-banner-light.svg">
    <img alt="Rill/4" src="docs/assets/rill4-banner-light.svg" width="320">
  </picture>
</p>

<p align="center">
  高性能、多路径异构传输的后量子加密代理与网络隧道引擎。
</p>

<p align="center">
  <a href="README.md">English</a> · <strong>简体中文</strong> · <a href="docs/zh-CN/getting-started.md">快速开始</a> · <a href="docs/zh-CN/benchmarks.md">实测数据</a> · <a href="docs/zh-CN/architecture.md">架构设计</a>
</p>

---

## 核心特性

- **QUIC v1 与 TLS 1.3** — 支持 `X25519MLKEM768` 混合后量子密钥交换和 `X25519`、ALPN `h3`、服务端公钥固定、绑定 TLS Exporter 的 Ed25519 客户端签名，以及可选的零拷贝 1-RTT 数据面（`-cover reality|masque|upgen|quic`、`-quic-cc rill|cubic`）。
- **双栈与多网卡聚合** — 原生 SOCKS5 与 HTTP/HTTPS 代理，用户态多路径调度。单条下载连接即可在同一网卡上同时经由 IPv4 和 IPv6 传输不同数据段（服务端 `-dual`，客户端 `-server` 与 `-alternate`），亦支持多网卡（`-interfaces`）与多入口中继（`-entries`）。
- **零主动冗余与选择性重传** — Rill/4 移除了前向纠错（FEC），省去校验流量与纠错编解码开销。两端开启 `-no-racing`、客户端设置 `-tcp-rail off` 时，每段数据只首发一次，丢包按需补发。五站 IPv4 实测中位数为每交付 1 MiB 双端合计发送 1.085 MiB，客户端消耗 20.04 ms CPU 时间。
- **自适应拥塞控制与并发调度** — 同一地址族的 UDP 路径共享拥塞预算，按交付速率、排队延迟与丢包反馈调整发送节奏。支持交互流优先调度、大流批量收发及可选的 TLS 1.3 TCP 通道（`-reality`、`-tcp-rail auto|always`）。
- **全平台客户端** — 提供 `rill`（服务端 + SOCKS5 TCP/UDP）、`rill-client`（混合 SOCKS5 + HTTP/HTTPS、多节点 JSON、`rill://` 链接）、`rill-gui`（原生 GPU Gio 桌面端、macOS/Windows 托盘、系统代理接管、终端交互菜单与 Universal `Rill.app`）以及 **Android Kotlin + Jetpack Compose MD3 原生 VPN 客户端**（`android/` + 纯 Go `cmd/rill-android`）。

## 文档

- **[快速开始](docs/zh-CN/getting-started.md)** — 编译、生成密钥、服务端与客户端部署、桌面 GUI、Mihomo 接入与 systemd 配置。
- **[实测数据](docs/zh-CN/benchmarks.md)** — 公网测试环境及 Rill/4 与 Hysteria2 实测对比表。
- **[架构设计](docs/zh-CN/architecture.md)** — 协议传输栈、选择性重传、拥塞控制、多路径调度与仓库目录结构。
- **[线协议](docs/zh-CN/protocol.md)** — 认证版本 4、通道加入、Fast1RTT 切换及帧格式。
- **[形式化验证](formal/README.zh-CN.md)** — Tamarin 认证与准入证明、Z3 重放窗口归纳证明、TLC 有界检查及[论文](formal/paper.pdf)。
- **[Monorepo 与 Android 客户端](docs/zh-CN/monorepo.md)** — Git 稀疏检出（Sparse-Checkout）按需拉取指南、Android 纯 Go VPN 架构与 Android Studio 编译说明。
- **[Release 产物命名与发版标准](docs/zh-CN/release-standard.md)** — 二进制与安装包命名规范、更新器兼容、第三方声明与发版检查清单。
- **[参与贡献](CONTRIBUTING.md)** — 约定式提交（Conventional Commits）规范、测试与 PR 流程。

## 贡献者

<table>
  <tr>
    <td align="center">
      <a href="https://github.com/Chuyuuuu">
        <img src="https://github.com/Chuyuuuu.png?size=64" width="64" alt="Chuyuuuu" /><br />
        <sub><b>Chuyuuuu</b></sub>
      </a>
    </td>
    <td align="center">
      <a href="https://github.com/Kyaron233">
        <img src="https://github.com/Kyaron233.png?size=64" width="64" alt="Kyaron233" /><br />
        <sub><b>Kyaron233</b></sub>
      </a>
    </td>
    <td align="center">
      <a href="https://github.com/ZherKing">
        <img src="https://github.com/ZherKing.png?size=64" width="64" alt="ZherKing" /><br />
        <sub><b>ZherKing</b></sub>
      </a>
    </td>
    <td align="center">
      <a href="https://github.com/Murlors">
        <img src="https://github.com/Murlors.png?size=64" width="64" alt="murlors" /><br />
        <sub><b>murlors</b></sub>
      </a>
    </td>
  </tr>
</table>

## 开源协议

本项目采用 [GNU General Public License v3.0](LICENSE) 协议开源。

[第三方许可及版权声明](THIRD_PARTY_NOTICES.md)

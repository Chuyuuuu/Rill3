<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/rill3-banner-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="docs/assets/rill3-banner-light.svg">
    <img alt="Rill/3" src="docs/assets/rill3-banner-light.svg" width="320">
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

- **QUIC v1 与 TLS 1.3** — 支持 `X25519MLKEM768` 混合后量子密钥交换和 `X25519`、ALPN `h3`、服务端公钥固定、绑定 TLS Exporter 的 Ed25519 客户端签名，以及可选的零拷贝 1-RTT 数据面（`-cover quic`、`-quic-cc rill|cubic`）。
- **异构多轨并发传输** — 支持 IPv4/IPv6 双栈多路 UDP 聚合，并可挂载零 root 内核标准 **TLS 1.3 TCP** 轨道（`-reality`、`-tcp-rail auto|always`，未认证连接透明回落至目标 HTTPS 站点）实现 UDP 受限环境回退与跨协议聚合，同时内置 Fake-TCP 引擎。
- **低流量开销 SIMD 条带 RLNC 与低尾延迟数据面** — 双轨互不相交条带 RLNC + 接收端驱动 HARQ 与自适应跨通道偏斜保护，原生 4-way AVX2/SSSE3 与 ARM64 NEON GF(2⁸) 汇编内核，支持 `UDP_SEGMENT` GSO / `UDP_GRO` / `sendmmsg` 批量收发、SRPT 交互抢占与 0-RTT 双通道首包竞速。
- **自适应拥塞控制 v3** — 基于前向单向排队延迟（OWD）彻底免疫反向拥塞，结合滑动窗 `MinLoss` 防猛灌守恒机制、共享瓶颈识别、被动 SACK 包长丢包自适应优化与 `QoSProfiler` 热备轮换。
- **全平台客户端** — 提供 `rill`（服务端 + SOCKS5 TCP/UDP）、`rill-client`（混合 SOCKS5 + HTTP/HTTPS、多节点 JSON、`rill://` 链接）、`rill-gui`（原生 GPU Gio 桌面端、macOS/Windows 托盘、系统代理接管、终端交互菜单与 Universal `Rill.app`）以及 **Android Kotlin + Jetpack Compose MD3 原生 VPN 客户端**（`android/` + 纯 Go `cmd/rill-android`）。

## 文档

- **[快速开始](docs/zh-CN/getting-started.md)** — 编译、生成密钥、服务端与客户端部署、桌面 GUI、Mihomo 接入与 systemd 配置。
- **[实测数据](docs/zh-CN/benchmarks.md)** — 公网测试环境及 Rill/3 与 Hysteria2 实测对比表。
- **[架构设计](docs/zh-CN/architecture.md)** — 协议传输栈、条带 RLNC、拥塞控制机制与仓库目录结构。
- **[线协议](docs/zh-CN/protocol.md)** — 认证版本 4、通道加入、Fast1RTT 切换及帧格式。
- **[形式化验证](formal/README.zh-CN.md)** — Tamarin 认证与准入组合证明、Z3 重放窗口归纳证明、TLC 有界检查及其适用范围。
- **[Monorepo 与 Android 客户端](docs/zh-CN/monorepo.md)** — Git 稀疏检出（Sparse-Checkout）按需拉取指南、Android 纯 Go VPN 架构与 Android Studio 编译说明。
- **[Release 产物命名与发版标准](docs/zh-CN/release-standard.md)** — 各端二进制与安装包命名规范（下一 Release 起启用）、更新器兼容与发版检查清单。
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
  </tr>
</table>

## 开源协议

本项目采用 [GNU General Public License v3.0](LICENSE) 协议开源。

[第三方许可及版权声明](THIRD_PARTY_NOTICES.md) · [v1.1.1-alpha 发布文件](https://github.com/Chuyuuuu/Rill3/releases/tag/v1.1.1-alpha)

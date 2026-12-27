# 架构设计

[English](../en/architecture.md) · **简体中文**

## 1. 标准 QUIC v1 与后量子 TLS 1.3 传输栈

- **原生 RFC 9000/9001/9221 QUIC v1（`-cover quic`，默认；兼容 `mimic` 别名）**：主通道与全部兄弟 UDP 通道均由未魔改上游 `quic-go` 与 `crypto/tls` 完成标准 QUIC v1 + TLS 1.3（`X25519MLKEM768`，ALPN `h3`）握手，线上包头与密钥调度严格遵循 RFC 9001。
- **TLS Exporter 绑定的 Ed25519 双向认证**：在加密 QUIC Stream 0 内交换绑定 RFC 8446 TLS 1.3 `ExportKeyingMaterial` 上下文的 Ed25519 签名鉴权帧，支持 `MultiIdentity` 多用户完全隔离；未认证连接仅按标准 QUIC/HTTP3 错误码关闭，不暴露协议指纹。
- **零拷贝 RFC 9001 1-RTT 高速数据面（`-quic-cc rill` vs `-quic-cc cubic`）**：Stream 0 完成鉴权后，默认 `-quic-cc rill` 依据 RFC 9001 §5.1/5.3/5.4 直接从本次 TLS 1.3 协商的 1-RTT 流量密钥派生加解密与包头保护状态，将 1-RTT `DATAGRAM`（`0x30`）数据面切换至零分配原地 Short Header 管线并直通 Linux `UDP_GSO` / `UDP_GRO`（仅 26B 线开销）；`-quic-cc cubic` 则保留 `quic-go` 原生 RFC 9221 数据报泵与 Cubic 拥塞控制。
- **传输回退与兼容模式**：`-cover auto` 在 UDP 受限或不可用时无缝切换至标准 TLS 1.3 TCP（`-reality`）；`-cover webrtc` / `-cover raw` 保留用于兼容诊断。

## 2. 异构多轨并发传输

- **标准内核 TLS 1.3 TCP 轨道（`-reality-listen` / `-reality`）**：零 root 权限运行于原生 OS TCP 协议栈，完成标准 TLS 1.3（`X25519MLKEM768`）与 Exporter 绑定 Ed25519 鉴权；未认证连接透明拼接至 `-reality-fallback` 目标 HTTPS 站点。可在 UDP 受限环境下独立运行，或通过 `-tcp-rail auto|always` 与 QUIC UDP 通道跨协议并发聚合。
- **Fake-TCP 引擎**：内置高保真 Fake-TCP 轨道，支持 SYN-ISN 时间窗 HMAC 鉴权、RFC 5961 盲 RST 抵御与 TLS 1.3 ApplicationData GSO/GRO 合并重组。

## 3. 低开销条带 RLNC 与 SIMD 数据面

- **双轨互不相交条带 RLNC + HARQ**：拆分低延迟交互快轨与高吞吐主轨（64 包 L2 缓存驻留分代条带）。主轨采用贴近 Shannon 下界的紧致首轮冗余，配合连续二项式接收端驱动 HARQ 与自适应跨通道偏斜保护（`rttSpread` + 实测无损源条带到达跨度 `rxSpan`），在消除多 RTT 队头阻塞的同时将线流量消耗紧压在纯 ARQ 附近。
- **原生 SIMD GF(2⁸) 内核**：为 `amd64`（AVX2/SSSE3 `VPSHUFB`/`PSHUFB`）与 `arm64`（NEON `VTBL`）手写 4-way 向量汇编核，并保留通用纯 Go 回退实现。
- **低尾延迟发包管线**：支持多包 GSO（`UDP_SEGMENT`，8 包去相关批次）、内核 `UDP_GRO` 超大包原地拆包、`sendmmsg`、RTT 衰减 SRPT 交互流抢占与 0-RTT 双通道首包竞速。

## 4. 自适应拥塞控制 v3

- **前向单向排队延迟（OWD）**：`FrameAck` 携带接收端单调微秒时钟，精确剥离反向链路拥塞干扰。
- **丢包、`MinLoss` 与多路聚合守恒**：结合突发丢包方差（`Mood`）、与 BBR `MinRTT` 对称的 15 秒滑动窗口 `MinLoss` 滤波器（精准剥离链路底噪随机丢包与多路过载丢包）、`≥320 ms` 平滑聚合带宽守恒、成对 OWD 协方差共享瓶颈识别以及原生 DF 位 DPLPMTUD。
- **被动包长丢包自适应优化**：基于精确 SACK 的 48×32B 分桶统计与 KL 散度检验及双向同步，自动触发 Pad-Up / Split-Down 适应链路特定包长丢包特征。
- **在线 `QoSProfiler`**：在线学习有状态 per-5-tuple 限速阈值，在触及阈值前按 `0.80×` 执行 Make-Before-Break 热备通道轮换。

## 5. 仓库目录结构

| 目录 | 说明 |
| :--- | :--- |
| `cmd/rill` | 服务端与 SOCKS5（`TCP CONNECT` + `UDP ASSOCIATE`）命令行入口 |
| `cmd/rill-client` | 独立混合 SOCKS5 + HTTP/HTTPS 客户端命令行入口 |
| `cmd/rill-sub` | `RILLSUB1` 加密订阅生成与托管工具 |
| `cmd/rill-gui` | 桌面 GUI / TTY / 守护进程薄入口（及 Windows `.syso` 资源） |
| `cmd/rill-android` | Android 纯 Go VPN 内核（gVisor L3 TUN、分流与本地控制 API） |
| `android` | Android Studio Kotlin + Jetpack Compose MD3 客户端工程 |
| `internal/rill` | 核心传输引擎（QUIC v1 / TLS 1.3 传输、后量子握手、RLNC/SIMD、CC v3、TLS TCP 轨道） |
| `internal/gui` | 原生 Gio 桌面 UI、系统托盘/系统代理/自启/守护进程与终端交互菜单 |
| `scripts` | Monorepo Git 稀疏检出辅助脚本 |
| `build/macos` | Universal macOS `Rill.app` 清单（`Info.plist`）与 DMG 打包脚本 |
| `build/linux` | Linux `amd64`/`arm64` 原生 Gio GUI 交叉构建脚本 |
| `build/tools` | 跨平台图标渲染器（`gen_icon.m`）与 Windows `.ico`/`.syso` 生成器（`gen_win_res.go`） |
| `deploy/systemd` | 加固 Linux `systemd` 服务单元 |
| `deploy/macos` | macOS `launchctl` 启动脚本 |
| `docs` | 中英双语文档（`en/`、`zh-CN/`）与横幅素材（`assets/`） |

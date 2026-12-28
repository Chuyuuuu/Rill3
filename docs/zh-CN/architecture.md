# 架构设计

[English](../en/architecture.md) · **简体中文**

## 1. 标准 QUIC v1 与后量子 TLS 1.3 传输栈

- **QUIC v1（默认 `-cover quic`，兼容 `mimic`）**。每条 UDP 通道用 `github.com/metacubex/quic-go` 与 `github.com/metacubex/tls` 独立完成 TLS 1.3 握手。ALPN 为 `h3`，支持 `X25519MLKEM768` 和 `X25519`。
- **连接认证与会话准入**。每条连接禁用 TLS 1.3 会话恢复并执行完整握手，客户端核对服务端 Ed25519 公钥，随后在首条双向流发送绑定该连接 TLS Exporter 的签名。服务端通过 `MultiIdentity` 验签，创建时保存匹配的客户端公钥。QUIC 和 TCP 共用准入逻辑，在会话锁内核对创建者、当前实例和存活状态，再消耗加入序号。详见[线协议](protocol.md)与[验证范围](../../formal/README.zh-CN.md)。
- **零拷贝 RFC 9001 1-RTT 高速数据面（`-quic-cc rill` vs `-quic-cc cubic`）**：Stream 0 完成鉴权后，默认 `-quic-cc rill` 依据 RFC 9001 §5.1/5.3/5.4 直接从本次 TLS 1.3 协商的 1-RTT 流量密钥派生加解密与包头保护状态，将 1-RTT `DATAGRAM`（`0x30`）数据面切换至零分配原地 Short Header 管线并直通 Linux `UDP_GSO` / `UDP_GRO`（仅 26B 线开销）；`-quic-cc cubic` 则保留 `quic-go` 原生 RFC 9221 数据报泵与 Cubic 拥塞控制。
- **传输回退与兼容模式**：`-cover auto` 在 UDP 受限或不可用时无缝切换至标准 TLS 1.3 TCP（`-reality`）；`-cover webrtc` / `-cover raw` 保留用于兼容诊断。

## 2. 异构多轨并发传输

- **标准内核 TLS 1.3 TCP 轨道（`-reality-listen` / `-reality`）**：零 root 权限运行于原生 OS TCP 协议栈，完成标准 TLS 1.3（`X25519MLKEM768`）与 Exporter 绑定 Ed25519 鉴权；未认证连接透明拼接至 `-reality-fallback` 目标 HTTPS 站点。可在 UDP 受限环境下独立运行，或通过 `-tcp-rail auto|always` 与 QUIC UDP 通道跨协议并发聚合。
- **Fake-TCP 引擎**：内置高保真 Fake-TCP 轨道，支持 SYN-ISN AES-Feistel 时间窗鉴权、RFC 5961 盲 RST 抵御与 TLS 1.3 ApplicationData GSO/GRO 合并重组。

## 3. 低开销条带 RLNC 与 SIMD 数据面

- **双轨互不相交条带 RLNC + HARQ**：拆分低延迟交互快轨与高吞吐主轨（64 包 L2 缓存驻留分代条带）。主轨采用贴近 Shannon 下界的紧致首轮冗余，配合连续二项式接收端驱动 HARQ 与自适应跨通道偏斜保护（`rttSpread` + 实测无损源条带到达跨度 `rxSpan`），在消除多 RTT 队头阻塞的同时将线流量消耗紧压在纯 ARQ 附近。
- **原生 SIMD GF(2⁸) 内核**：为 `amd64`（AVX2/SSSE3 `VPSHUFB`/`PSHUFB`）与 `arm64`（NEON `VTBL`）手写 4-way 向量汇编核，并保留通用纯 Go 回退实现。
- **低尾延迟发包管线**：支持多包 GSO（`UDP_SEGMENT`，8 包去相关批次）、内核 `UDP_GRO` 超大包原地拆包、`sendmmsg`、RTT 衰减 SRPT 交互流抢占与 0-RTT 双通道首包竞速。

## 4. 自适应拥塞控制 v3

- **前向单向排队延迟（OWD）**：`FrameAck` 携带接收端单调微秒时钟，精确剥离反向链路拥塞干扰。
- **丢包、`MinLoss` 与多路聚合守恒**：结合滑动窗口中位数/MAD 丢包离散度估计（`lossWindow`）、与 BBR `MinRTT` 对称的 15 秒滑动窗口 `MinLoss` 滤波器（精准剥离链路底噪随机丢包与多路过载丢包）、`≥320 ms` 平滑聚合带宽守恒、成对 OWD 协方差共享瓶颈识别以及原生 DF 位 DPLPMTUD。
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
| `formal` | Tamarin 组合证明、Z3 重放窗口归纳证明、TLA+ 模型、复验入口及结果 |
| `internal/gui` | 原生 Gio 桌面 UI、系统托盘/系统代理/自启/守护进程与终端交互菜单 |
| `scripts` | Monorepo Git 稀疏检出辅助脚本 |
| `build/macos` | Universal macOS `Rill.app` 清单（`Info.plist`）与 DMG 打包脚本 |
| `build/linux` | Linux `amd64`/`arm64` 原生 Gio GUI 交叉构建脚本 |
| `build/tools` | 跨平台图标渲染器（`gen_icon.m`）与 Windows `.ico`/`.syso` 生成器（`gen_win_res.go`） |
| `deploy/systemd` | 加固 Linux `systemd` 服务单元 |
| `deploy/macos` | macOS `launchctl` 启动脚本 |
| `docs` | 中英双语文档（`en/`、`zh-CN/`）与横幅素材（`assets/`） |

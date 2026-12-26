# 架构设计

[English](../en/architecture.md) · **简体中文**

## 1. 协议拟态与后量子认证

- **真 RFC 9001 Chrome QUIC v1 Initial（`-cover mimic`）**：1-RTT 会话握手发射标准 2×1250B QUIC v1 Initial 报文，可使用公开 Initial salt 解密出合法 TLS 1.3 ClientHello（含 GREASE、SNI、ALPN `h3`、`0x11ec` `X25519MLKEM768`、`0xfe0d` ECH、`0x0039` QUIC Transport Parameters）。
- **混合后量子密钥派生**：主密钥融合 Static-Static X25519、Ephemeral X25519 与 **ML-KEM-768 (FIPS 203)**，配合 Ed25519 双向签名认证，零离线口令爆破面，支持 `MultiIdentity` 多用户完全隔离。
- **兄弟通道与零额外开销数据面**：多路并发通道建链与动态轮换均由 Chrome 0-RTT PSK Initial 发起；数据面运行于 0 额外封装开销的 RFC 9001 1-RTT Short Header（单通道恒定 8B DCID）。
- **多协议兜底与抗探测回落**：内置 `-cover webrtc`（DTLS 1.2 + SRTP/RTP）与 `-cover auto`（`mimic -> webrtc -> raw -> REALITY TCP`）自动降级；未认证探测透明转发至 `-fallback` 真实 HTTP/3 站点，严格执行 RFC 9000 3× 防放大与 ≥8B 后端 SCID 验证，并支持 `-probe-site` 启动自动镜像目标站点握手画像。

## 2. 异构多轨并发传输

- **真实内核 TLS 1.3 REALITY TCP（`-reality-listen` / `-reality`）**：零 root 权限运行于原生 OS TCP 协议栈，完成 Chrome TLS 1.3 REALITY 握手；未认证连接透明拼接至 `-reality-fallback` 真实 HTTPS 站点。可在 UDP 全阻断时独立运行，或通过 `-tcp-rail auto|always` 与 UDP 通道跨协议并发聚合。
- **Fake-TCP 引擎**：内置高保真 Fake-TCP 轨道，支持 SYN-ISN 时间窗 HMAC 鉴权、RFC 5961 盲 RST 抵御与 TLS 1.3 ApplicationData GSO/GRO 合并重组。

## 3. 条带 RLNC 与 SIMD 数据面

- **双轨滑动窗口 RLNC**：拆分低延迟交互快轨（8 包窗口）与高吞吐主轨（32 包窗口），采用互不相交条带分代编码与 Coded-ARQ 新线性组合重传。
- **原生 SIMD GF(2⁸) 内核**：为 `amd64`（AVX2/SSSE3 `VPSHUFB`/`PSHUFB`）与 `arm64`（NEON `VTBL`）手写 4-way 向量汇编核，并保留通用纯 Go 回退实现。
- **低尾延迟发包管线**：支持多包 GSO（`UDP_SEGMENT`，8 包去相关批次）、`sendmmsg`、`SO_TXTIME` 硬件/内核级发包平滑、RTT 衰减 SRPT 交互流抢占与 0-RTT 双通道首包竞速。

## 4. 自适应拥塞控制 v3

- **前向单向排队延迟（OWD）**：`FrameAck` 携带接收端单调微秒时钟，精确剥离反向链路拥塞干扰。
- **丢包与共享瓶颈识别**：结合突发丢包方差（`Mood`）、最高 65% 纯自适应随机丢包补偿、成对 OWD 协方差共享瓶颈识别、已验证 MTU 保护以及 30 秒聚合带宽滤波器。
- **被动 Drop-Window 长度黑洞规避**：基于精确 SACK 的 48×32B 分桶统计与 KL 散度检验及双向同步，自动触发 Pad-Up / Split-Down 绕过 ISP 包长黑洞。
- **在线 `QoSProfiler`**：在线学习有状态 per-5-tuple 限速阈值，在触及阈值前按 `0.80×` 执行 Make-Before-Break 热备通道轮换。

## 5. 仓库目录结构

| 目录 | 说明 |
| :--- | :--- |
| `cmd/rill` | 服务端与 SOCKS5（`TCP CONNECT` + `UDP ASSOCIATE`）命令行入口 |
| `cmd/rill-client` | 独立混合 SOCKS5 + HTTP/HTTPS 客户端命令行入口 |
| `cmd/rill-gui` | 桌面 GUI / TTY / 守护进程薄入口（及 Windows `.syso` 资源） |
| `internal/rill` | 核心传输引擎（协议拟态、后量子握手、RLNC/SIMD、CC v3、REALITY/Fake-TCP） |
| `internal/gui` | 原生 Gio 桌面 UI、系统托盘/系统代理/自启/守护进程与终端交互菜单 |
| `build/macos` | Universal macOS `Rill.app` 清单（`Info.plist`）与 DMG 打包脚本 |
| `build/linux` | Linux `amd64`/`arm64` 原生 Gio GUI 交叉构建脚本 |
| `build/tools` | 跨平台图标渲染器（`gen_icon.m`）与 Windows `.ico`/`.syso` 生成器（`gen_win_res.go`） |
| `deploy/systemd` | 加固 Linux `systemd` 服务单元 |
| `deploy/macos` | macOS `launchctl` 启动脚本 |
| `docs` | 中英双语文档（`en/`、`zh-CN/`）与横幅素材（`assets/`） |

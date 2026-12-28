# Rill/3 线协议

[English](../en/protocol.md) · **简体中文**

Rill/3 当前的 Go 实现使用**认证版本 4**。本文说明标准 QUIC、TLS over TCP 和可选的 Fast1RTT 切换。旧版封装、Fake-TCP、订阅格式、编码算法及拥塞控制算法不在本文范围内。[形式化模型](../../formal/README.zh-CN.md)的假设与验证范围另有说明。

## 1. 传输与认证

每条通道独立建立 TLS 1.3 连接，**禁用会话恢复**（两端均设置 `SessionTicketsDisabled: true`，不启用 `ClientSessionCache`，并显式拒绝 `DidResume`）。两种传输都提供 `X25519MLKEM768` 和 `X25519`。在每次完整握手期间，客户端将叶证书中的 Ed25519 公钥与配置的服务端公钥比对。服务端不请求 TLS 客户端证书，客户端在首条应用消息中完成身份认证。

| 传输 | ALPN | 请求和响应的位置 |
| --- | --- | --- |
| [QUIC](../../internal/rill/std_quic.go) | `h3` | 客户端发起的首条双向流，通常为流 0。认证完成后关闭该流。 |
| [TCP](../../internal/rill/rail_reality.go) | `h2`、`http/1.1` | 解密后字节流的起点。后续数据复用该字节流。 |

Rill 的整数均为无符号整数，按大端序编码。偏移量从 0 开始，字节区间左闭右开。魔数为 ASCII 字面值。认证请求和响应均无长度前缀。

### 客户端请求 · 92 字节

| 字节范围 | 字段 | 编码 |
| --- | --- | --- |
| `[0,4)` | Magic | QUIC 用 `RL3Q`，TCP 用 `RL3T` |
| `[4,5)` | Version | `0x04` |
| `[5,6)` | Flags | `0x01` 为 PathJoin，`0x02` 为 Fast1RTT（仅 QUIC），按位或组合 |
| `[6,7)` | Lanes | 请求的通道数 |
| `[7,8)` | Reserved | 发送端写零 |
| `[8,16)` | SessionID | 创建时填零，加入时填已有会话 ID |
| `[16,20)` | LaneID | 创建时填 1，加入时填请求的通道 ID |
| `[20,28)` | JoinSeq | 创建时填 1，加入时使用会话级计数器 |
| `[28,92)` | Signature | 64 字节 Ed25519 签名 |

[std_quic.go](../../internal/rill/std_quic.go) 中的 `buildStdAuthReq` 和 `verifyStdAuthReq` 使用当前连接的 TLS exporter。两者都将配置中的 PSK 字符串直接转换为字节，用作上下文。`||` 表示拼接。

```text
ekm = ExportKeyingMaterial("EXPORTER-rill-v3-auth", bytes(PSK), 32)
signature = Ed25519.Sign(clientPrivateKey, ekm || request[0:28])
```

服务端先检查固定长度、传输魔数和版本，再依次使用已登记对端的 PSK 上下文和 Ed25519 公钥验签，直至匹配。签名输入共 60 字节，其中包括保留字节。发送端将未使用的标志位置零，验签函数不单独检查保留字节和未知标志位。

### 可选 QUIC 元数据 · 40 字节

若请求设置了 Fast1RTT 标志位，下列字段在同一条流中紧跟签名。这段扩展由 QUIC 保护。签名覆盖标志位，不覆盖扩展本身。

| 请求字节范围 | 值 | 用途 |
| --- | --- | --- |
| `[92,124)` | TLS ClientRandom | 与当前连接独占的 `KeyLogWriter` 条目比对，取得本连接两个方向的应用流量密钥材料 |
| `[124,128)` | ClientDCID | 服务端 → 客户端的目的连接 ID（须与本连接 QUIC 追踪器观测到的 4 字节 CID 集合一致） |
| `[128,132)` | ServerDCID | 客户端 → 服务端的目的连接 ID（须与本连接 QUIC 追踪器观测到的 4 字节 CID 集合一致） |

### 服务端响应 · 20 字节

| 字节范围 | 字段 | 编码 |
| --- | --- | --- |
| `[0,4)` | Magic | 两种传输都用 `RL3A` |
| `[4,5)` | Status | 零表示成功，客户端拒绝其他值 |
| `[5,6)` | Flags | QUIC 回退时清除请求中的 Fast1RTT 位，TCP 原样返回请求标志 |
| `[6,8)` | Reserved | 发送端写零 |
| `[8,16)` | SessionID | 新分配或已加入的会话 ID |
| `[16,20)` | LaneID | 分配的通道 ID |

响应由传输层保护，无独立签名。客户端检查响应的长度、魔数和状态。加入已有会话时，客户端还要求响应中的 SessionID 与现有会话一致，并使用返回的 LaneID。认证失败时，客户端不应等待结构化错误响应。QUIC 会关闭连接。在 TCP 上，若魔数或签名不匹配，服务端可将解密后的字节转交给配置的回退服务，未配置时则关闭连接。

## 2. 会话与通道生命周期

1. **创建。** 仅当 PathJoin 置位**且** SessionID 非零时，服务端才执行加入流程。其余情况下，服务端分配随机非零 SessionID 和通道 1，将验签匹配的客户端 Ed25519 公钥按值保存为创建者。若会话号已占用则拒绝创建。请求的通道数在 1–16 之间时覆盖服务端设置。创建不消耗 JoinSeq。
2. **加入。** 新连接携带已有 SessionID 和 PathJoin 重新认证。Go 客户端递增分配 LaneID，零值由服务端分配。QUIC 和 TCP 共享一个 JoinSeq 计数器，首次加入取 1。查表后，服务端在会话锁内复核表项仍指向该实例、服务端和会话仍有效，且本次验签匹配的公钥与创建者相同。共享公钥的配置视为同一主体。更换公钥后须新建会话。
3. **消耗 JoinSeq。** 在同一临界区内，[ReplayFilter](../../internal/rill/crypto.go) 拒绝零值、已接收值，以及落后最大已接收值至少 16,384 的序号。窗口内的新序号允许乱序到达。位图有 257 个 64 位字，多出的字保留跨字边界的有效位。任一准入条件失败都关闭新连接且不消耗序号。准入成功即记录序号，后续挂接或响应失败也不退回。若会话在准入后、通道挂接前并发关闭，`AddPlainRail`/`AddStdQUICLane`/`AddFastQUICLane` 拒绝挂接并回滚快速路径表项；若挂接后写响应失败，则通过 `removeUnconfirmedLane` 清理未确认通道。
4. **激活。** TCP 与普通 QUIC 通道直接进入活跃态。Fast1RTT 客户端在进入活跃态时将 Rill Ping 入队。服务端收到首个通过通道包号检查的非空快速路径数据报后，通道才从加入中转为活跃。超过 10 秒仍未确认的通道会被移除。
5. **退役或关闭。** 轮换时，客户端先加入替代通道，再发送 LaneRetire 请求旧通道退役。排空中的通道退出调度，未确认的可靠数据可转移到其他通道。最后一条传输连接关闭后，服务端及独立 TCP 客户端关闭会话，QUIC 客户端可先尝试补建通道。会话取消后，服务端将其从表中移除。

参见 [server.go](../../internal/rill/server.go) 的 `admitStdSession`、`spawnSession`、`acceptStdJoin`，以及 [session.go](../../internal/rill/session.go) 的 `joinNewLane`、`processPlainDatagram` 和 `onRailClosed`。

## 3. 数据包与 Fast1RTT

在每条通道上，两个方向的 Rill 包号（PN）均从 1 开始。各通道的接收位图相互独立，与 JoinSeq 分开。普通传输根据下一个预期包号，用低 32 位还原 64 位 PN。

| 路径 | 传输层解密后的载荷 |
| --- | --- |
| 普通 QUIC | 每个 QUIC DATAGRAM 携带 `PN_low32 \|\| frames`。 |
| TLS over TCP | 连续读取 `length_u16 \|\| PN_low32 \|\| frames`。长度只计算前缀之后的字节，与 TLS 记录边界无关。读取器接受 4–1500 字节，仅含包号的数据包会被忽略。 |
| Fast1RTT | 可选的 QUIC ACK 后接 `0x30 \|\| frames`。该 DATAGRAM 占据 QUIC 载荷的剩余部分。Rill 包号为 `QUIC_PN - 4096`，无需内层包号字段。 |

非 Cubic 客户端在当前连接取得两个方向的 TLS 应用流量密钥材料、QUIC 追踪器观测到本连接协商的四字节连接 ID、引导阶段收发 1-RTT 包号均严格小于 `3840`（`4096 - 256`）且未发生 `KeyPhase` 密钥轮换时，才请求 Fast1RTT。服务端在当前连接独立校验上述元数据与包号上界，且能以非覆盖方式（`TryRegisterFast`）注册四字节 `ServerDCID` 时才接受请求；任一条件不满足则清除对应标志位，继续使用普通 QUIC DATAGRAM 传输。客户端只有在已发起请求、收到带该标志位的成功响应且成功初始化本地包保护状态后，才会切换。TCP 不切换。

[Fast1RTT](../../internal/rill/std_quic_fast1rtt.go) 使用当前连接各方向的 TLS 应用流量密钥材料和协商出的密码套件保护 QUIC 包及包头（单密钥相位 `KeyPhase=0`，暂不实现 RFC 9001 §6 密钥更新）。发送端采用短包头（保护前首字节 `0x43`）、四字节目的连接 ID、四字节截断 QUIC 包号和 16 字节认证标签。首个数据包的 QUIC 包号为 4097。[服务端分发器](../../internal/rill/std_quic_mux.go)按 DCID 路由，表项注册禁止覆盖且注销时核对指针归属，引导阶段出站包抑制按 `(对端地址, ClientDCID)` 作用域与引用计数隔离。识别快速路径时，分发器要求包号采用四字节编码，且还原后的包号 ≥ 4096。接收端也接受带长度的 DATAGRAM（`0x31`），并识别 CONNECTION_CLOSE（`0x1c` 或 `0x1d`）。

## 4. Rill 帧

各帧直接拼接，无帧数前缀。帧类型占一字节，位于每帧开头。下表以十六进制列出类型值。`uN` 为 N 位整数，`B` 为 `u16` 字节长度及对应字节串，`n × (…)` 表示重复 n 组。[ParseFrames](../../internal/rill/wire.go) 遇到未知类型、非法长度或截断字段即停止，此前的帧可能已分发。

| 类型 | 帧 | 类型字节之后的字段顺序 |
| --- | --- | --- |
| `00` | Padding | 无 |
| `01` | StreamOpen | `stream u32, address B, initialData B` |
| `02` / `05` | StreamAccept / StreamReset | `stream u32, statusOrCode u8` |
| `03` | StreamData | `stream u32, flags u8, offset u64, data B`。第 0 位表示 FIN。 |
| `04` | StreamWindow | `stream u32, maxOffset u64` |
| `06` | Ack | `lane u32, largest u64, cumulative u64, delayUS u32, rxMonoUS u32, bitmap u64, n u8, n × (gap u16, run u16)`，n ≤ 24 |
| `07` / `0f` | FEC 源帧 / 快速源帧 | `symbol u32, innerFrames B` |
| `08` / `10` | FEC 修复帧 / 快速修复帧 | `base u32, window u8, seed u16, repair B`，window 范围 1–32 |
| `09` | Datagram | `flow u32, address B, payload B` |
| `0a` / `0b` | Ping / Pong | `token u64, padding B` |
| `0c` | LaneRetire | `lane u32` |
| `0d` / `11` | FEC 确认帧 / 快速确认帧 | `largest u32, cumulative u32, bitmap u64` |
| `0e` | DropWindow | `low u16, high u16` |
| `12` | StripeSource | `stripe u32, index u8, flags u8, innerFrames B` |
| `13` | StripeRepair | `stripe u32, count u8, flags u8, seed u16, repair B` |
| `14` | StripeAck | `flags u8, cumulative u32, highest u32, n u8, n × (stripe u32, missing u8)`，n ≤ 16 |

客户端的流 ID 从 1 开始，每次加 2。StreamOpen 携带 1–270 字节的 `host:port` 地址，初始数据从偏移 0 开始。StreamAccept 的状态值为 0 时表示连接成功，为 5 时表示拨号失败。Datagram 地址可为空，长度上限与前述地址相同。ACK 位图的第 `k` 位对应 `largest - 1 - k`。分条编码的标志位和限制见 [stripe_fec.go](../../internal/rill/stripe_fec.go)。

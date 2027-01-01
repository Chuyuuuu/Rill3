# Rill/4 线协议

[English](../en/protocol.md) · **简体中文**

Rill/4 当前的 Go 实现使用**认证版本 4**。本文说明标准 QUIC、TLS over TCP 和可选的 Fast1RTT 切换。旧版封装、订阅格式及拥塞控制算法不在本文范围内。[形式化模型](../../formal/README.zh-CN.md)的假设与验证范围另有说明。

线协议保留历史常量 `RL3Q`、`RL3T`、`RL3A` 和 `EXPORTER-rill-v3-auth`。认证过程不协商旧版编码修复帧的兼容性，请两端一起升级。Rill/4 使用选择性重传，不使用 FEC。竞速由本端发送策略决定，握手中没有对应的协商位。参见[纯 UDP 配置](getting-started.md)，可在两个方向分别关闭竞速。

## 1. 传输与认证

每条通道独立建立 TLS 1.3 连接，**严禁会话恢复**（常规模式服务端设置 `SessionTicketsDisabled: true`；裸 IP REALITY 模式在回落目标站下发会话票据时可发送诱饵 `NewSessionTicket` 记录以对齐握手形态，但通过返回 `nil` 的 `UnwrapSession` 回调彻底禁止任何 PSK 票据恢复；客户端在 `quic` 兼容模式禁用票据，在 `reality`/`masque` 模式使用零存储 `noOpMetaSessionCache` 以保持标准浏览器 `psk_key_exchange_modes` 扩展形态，且两端均显式拒绝 `DidResume`）。`reality`/`masque` 客户端提供浏览器对齐的密码套件、密钥组（`X25519MLKEM768`、`X25519`、`P-256`、`P-384`）与 TCP ALPN（`h2`、`http/1.1`），并在握手后强制校验 `TLS 1.3` 与 `h2`/`h3`。在裸 IP 模式每次完整握手期间，客户端将叶证书中的 Ed25519 公钥与配置的服务端公钥比对；服务端不请求 TLS 客户端证书，客户端在首条应用消息中完成身份认证。

| 传输 | ALPN | 请求和响应的位置 |
| --- | --- | --- |
| [双栈 REALITY](../../internal/rill/reality_knock.go)（`-cover reality`，默认） | `h3` / `h2` | 预握手门禁：密钥由每对端 Static-Static X25519 DH `ObfsKey` 派生（`HMAC-SHA256(ObfsKey, "rill4-reality-knock-key-v2:")`，绝不依赖公开 `serverPub`），并将敲门标签密码学绑定至 `ClientHello` 中的 `X25519MLKEM768` 封装公钥摘要 `ekHash` 与 `SNI`，同时预校验 TLS 1.3 密码套件、`ALPN`（`h3`/`h2`）及 `signature_algorithms`（`0x0807` Ed25519）以消除篡改告警预言机。默认回落目标为同时支持 HTTP/3 与 `X25519MLKEM768` 的双栈站（`www.cloudflare.com:443`）；服务端启动时并行探测目标站的 TCP/QUIC 特征，自动镜像其 QUIC `ServerDCID` 长度（4–20B，未测得时回落至 8B）、证书链长度、`NewSessionTicket` 行为及 `VPS↔Donor` 握手 RTT（若目标站不支持 QUIC/HTTP3 或后量子曲线将打印告警，并建议有域名时优先使用 `-cover masque`）。QUIC 严格锁定 QUIC v1（禁用 QUIC v2 并拒绝一切非 v1-Handshake 长包头绕过）、使用标准 8B 客户端 CID，将 32B 敲门（`salt12 \|\| preTag8 \|\| fullTag12`）嵌入 `ClientHello.Random`（Initial #1 须满足 `≥1200B` 且 0ms 通过 `preTag` 校验方可进入按 IP 限流的 `750ms` 重组缓存，未认证探针 0ms 直转目标站，重传宽限严格绑定 `(from, DCID, ekHash)`）；TCP 将 `salt16 \|\| HMAC16` 嵌入 `ClientHello.SessionID`（绑定 `ClientRandom \|\| ekHash \|\| SNI`）。未授权、重放或被篡改的探针在 TLS 握手前直接 L4 转发至回落目标站；授权后走 HTTP/3 MASQUE / HTTP/2 HTTPT + Fast1RTT（支持 4–20B 变长 `ClientDCID` 与 `ServerDCID` 扩展元数据）。 |
| [HTTP/3 MASQUE](../../internal/rill/masque.go)（`-cover masque`） | `h3` | RFC 9298 `Extended CONNECT`（`:protocol=connect-udp`），秘密路径由 `-masque-path` 指定或由 `HMAC-SHA256(ObfsKey, "rill4-masque-path-v2:")` 按租户独立派生。请求携带 `Proxy-Authorization: Bearer <base64url(authReq92 \|\| optionalFastMeta)>`，服务端返回 `200 OK`、`Capsule-Protocol: ?1` 与 `X-Capsule-Token: <base64url(resp20 \|\| serverSig64)>`。未认证请求交由真实 HTTP/3 回落站处理。 |
| [HTTP/2 HTTPT](../../internal/rill/masque.go)（`-cover masque`） | `h2` | 全双工 `POST` 至秘密路径，请求头携带 `Authorization: Bearer <base64url(authReq92)>`，服务端返回 `200 OK` + `X-Capsule-Token` 后复用请求/响应流双向传输带长度前缀的 Rill 帧。未认证请求交由真实 HTTP/2 回落站处理。 |
| [UPGen](../../internal/rill/upgen.go)（`-cover upgen`） | 无（自定义） | 按每对端 `ObfsKey` 通过 HKDF 派生隔离的 PSF（完整支持 `MultiIdentity` 多用户）：首包从 `Ex1`–`Ex4` 结构封装中择一承载 `X25519 + ML-KEM-768` 混合后量子握手（UDP 静默丢弃、TCP 对所有未认证握手失败统一做 4.5–7.5s 静默排空以消除 NDSS ’20 时序预言机）；UPGen-TCP 采用 2-RTT 握手使首包在全部 4 类策略下严格满足 `Ex1`–`Ex4` 且 PQ 帧带 18B AEAD 长度头与随机填充；UPGen-UDP 的 PQ 升级包携带对端 `DataPrefix` 并做随机长度填充（`<1280B`、零放大），数据面使用 AES-128 标签头部保护掩盖全部 13B 元数据；TCP 数据面为每个 2B 长度头附加独立 16B AEAD 认证标签（18B 长度块），并支持向活跃 UDP 会话动态挂接 UPGen-TCP 轨道。 |
| [QUIC / TCP 兼容](../../internal/rill/std_quic.go)（`-cover quic`） | `h3` / `h2` | 历史裸流模式：QUIC 双向流 0（`RL3Q`）与 TLS 解密字节流起点（`RL3T`），用于旧版客户端兼容与滚动迁移。 |

在 `-cover masque` 模式下，外层使用真实 CA / ACME 证书链进行标准 X.509 校验；服务端响应中的 `serverSig64` 使用固定服务端 Ed25519 私钥签名，绑定当前连接 TLS Exporter 与客户端签名前缀，防止恶意 CA 中间人伪造：

```text
serverSig = Ed25519.Sign(serverPrivateKey, ekm || "RILL4-MASQUE-RESP" || resp20[0:20] || clientSig[0:16])
```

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

### 可选 QUIC 元数据 · 40–74 字节

若请求设置了 Fast1RTT 标志位，下列字段在同一条流或 `Proxy-Authorization` 载荷中紧跟签名。这段扩展由 QUIC 保护。签名覆盖标志位，不覆盖扩展本身。服务端兼容三种格式：

1. **紧凑 40 字节（4B + 4B）**：`ClientRandom[32] || ClientDCID[4] || ServerDCID[4]`
2. **变长客户端 CID（`meta[32] & 0x80 == 0`）**：`ClientRandom[32] || cLen(1B, 4..20) || ClientDCID[cLen] || ServerDCID[4]`
3. **双端变长 CID（`meta[32] & 0x80 != 0`，用于 REALITY 镜像回落目标站 4–20B ServerDCID）**：`ClientRandom[32] || (0x80|cLen)(1B) || ClientDCID[cLen] || sLen(1B, 4..20) || ServerDCID[sLen]`

| 字段 | 用途 |
| --- | --- |
| TLS ClientRandom（32B） | 与当前连接独占的 `KeyLogWriter` 条目比对，取得本连接两个方向的应用流量密钥材料 |
| ClientDCID（4–20B） | 服务端 → 客户端的目的连接 ID（须与本连接 QUIC 追踪器观测到的 CID 集合一致） |
| ServerDCID（4–20B） | 客户端 → 服务端的目的连接 ID（须与本连接 QUIC 追踪器观测到的 CID 集合一致） |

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

非 Cubic 客户端在当前连接取得两个方向的 TLS 应用流量密钥材料、QUIC 追踪器观测到本连接协商的连接 ID（4–20 字节）、引导阶段收发 1-RTT 包号均严格小于 `3840`（`4096 - 256`）且未发生 `KeyPhase` 密钥轮换时，才请求 Fast1RTT。服务端在当前连接独立校验上述元数据与包号上界，且能以非覆盖方式（`TryRegisterFastKey`）注册 `ServerDCID`（4–20 字节）时才接受请求；任一条件不满足则清除对应标志位，继续使用普通 QUIC DATAGRAM 传输。客户端只有在已发起请求、收到带该标志位的成功响应且成功初始化本地包保护状态后，才会切换。TCP 不切换。

[Fast1RTT](../../internal/rill/std_quic_fast1rtt.go) 使用当前连接各方向的 TLS 应用流量密钥材料和协商出的密码套件保护 QUIC 包及包头，并支持 RFC 9001 §6 `KeyPhase` 密钥更新（每 64–192 MiB 基于 `"quic ku"` HKDF 派生下一相位密钥，包头保护密钥按规范保持不变）。发送端采用短包头（保护前首字节依 KeyPhase 为 `0x43` / `0x47`）、协商长度（4–20 字节）的目的连接 ID、四字节截断 QUIC 包号和 16 字节认证标签。首个数据包的 QUIC 包号为 4097。[服务端分发器](../../internal/rill/std_quic_mux.go)按变长 DCID 位掩码表路由，表项注册禁止覆盖且注销时核对指针归属，引导阶段出站包抑制按 `(对端地址, ClientDCID)` 作用域与引用计数隔离。识别快速路径时，分发器要求包号采用四字节编码，且还原后的包号 ≥ 4096。接收端也接受带长度的 DATAGRAM（`0x31`），并识别 CONNECTION_CLOSE（`0x1c` 或 `0x1d`）。

## 4. Rill 帧

各帧直接拼接，无帧数前缀。帧类型占一字节，位于每帧开头。下表以十六进制列出类型值。`uN` 为大端无符号 N 位整数，`varint` 为 RFC 9000 变长整数，`V` 为 `varint` 字节长度及对应字节串，`n × (…)` 表示重复 n 组。[ParseFrames](../../internal/rill/wire.go) 遇到未知类型、非法长度或截断字段即停止，此前的帧可能已分发。

| 类型 | 帧 | 类型字节之后的字段顺序 |
| --- | --- | --- |
| `00` | Padding | 无 |
| `01` | StreamOpen | `stream varint, address V, initialData V` |
| `02` / `05` | StreamAccept / StreamReset | `stream varint, statusOrCode u8` |
| `04` | StreamWindow | `stream varint, maxOffset varint` |
| `06` | PathAck | `lane varint, largest varint, cumDelta varint, delayUS varint, rxMonoUS u32, bitmap u64, n u8, n × (gap varint, run varint)`，n ≤ 24 |
| `07` | PathAckClean | `lane varint, largest varint, delayUS varint, rxMonoUS u32`（当 `cumAck == largest` 时的紧凑连续确认） |
| `09` | Datagram | `flow varint, address V, payload V` |
| `0a` / `0b` | Ping / Pong | `token u64, padLen varint, padLen × 0x00` |
| `0c` | LaneRetire | `lane varint` |
| `0e` | DropWindow | `low u16, high u16` |
| `0f` | QoSHint | `flags u8`（位 0：`WantTCP`，位 1：`UDPDegraded`） |
| `15` | SymTail | `symID varint, innerFrames`（占据数据包剩余字节） |
| `16` | SymLen | `symID varint, innerFrames V` |
| `18` | SymAck | `cumSym varint, highestDelta varint, rxBitmap u64`（以 `cumSym + 1` 为起点向上锚定） |
| `19` | SymSkip | `symID varint` |
| `30`–`37` | StreamData | `stream varint, [offset varint（当 type&0x04 置位）], [len varint（当 type&0x02 置位）], data`（第 0 位 FIN，第 1 位 HAS_LEN，第 2 位 HAS_OFF） |

客户端的流 ID 从 1 开始，每次加 2。StreamOpen 携带 1–270 字节的 `host:port` 地址，初始数据从偏移 0 开始。StreamAccept 的状态值为 0 时表示连接成功，为 5 时表示拨号失败。Datagram 地址可为空，长度上限与前述地址相同。PathAck 位图的第 `k` 位对应 `largest - 1 - k`。

`SymTail` 和 `SymLen` 用会话级符号 ID 标识一组原始帧。重传时沿用原 ID，接收端据此去重。`SymAck` 位图的第 `k` 位为 1 时，表示已确认 `cumSym + 1 + k`。若路径 MTU 变小导致符号需要拆分，发送端用 `SymSkip` 注销原 ID，并为拆分后的各部分分配新 ID。详见[选择性重传实现](../../internal/rill/arq.go)。

## 5. 确认与恢复

- **通道级**。`cumAck = largest - cumDelta` 表示连续确认到的包号。位图覆盖 64 个位置。当 `largest > 65` 时，从 `largest - 65` 开始向较小包号解析额外区间。每个区间先跳过 `gap` 个包号，再按降序确认接下来的 `run` 个包号。两个值均不能超过 16 位无符号整数的上限。为控制 ACK 长度，发送端可以省略更早的区间。
- **会话内单个方向**。`highestDelta` 表示最高已观测符号 ID 与 `cumSym` 的差。连续前缀和位图中置位的符号均已收到或注销。不同路径的延迟可能不同，不能仅凭某一位为零判丢。
- **每次发送**。每次重传均在所选通道上使用新包号。任一次发送的路径确认或对应的符号确认均可终止后续重传。迟到确认可能在重传发出后才到达。独立的 `Datagram` 帧没有符号 ID，不参与此恢复流程。

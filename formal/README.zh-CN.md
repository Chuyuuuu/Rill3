# Rill/4 形式化验证

[English](README.md) · **简体中文** · [线协议](../docs/zh-CN/protocol.md) · [论文（PDF）](paper.pdf) · [机器结果](results.json)

标准 QUIC 与 TLS over TCP 使用认证版本 4，并在两端禁用 TLS 1.3 会话恢复。Tamarin 在同一理论中验证了 15 条全轨迹性质和 5 条可达性引理，覆盖未认证 TLS 通道、同服租户私钥泄露与认证消息的传输保护。Z3 检查了生产参数重放窗口的 8 项归纳证明义务。TLC 完成四组有限状态搜索与覆盖检查。[机器结果](results.json)中的 `go_sha256` 标识本次对照的 `internal/rill/` 源文件。

**核心结论。** 在下述假设下，即使同服其他已登记客户端密钥泄露且攻击者主动向服务端发起任意数量的 TLS 1.3 连接，诚实用户确认加入成功仍可追溯到同一公钥签名的创建和加入请求、其固定公钥 TLS 通道上的唯一准入与匹配应答。准入时会话仍有效，同一会话的同一序号至多准入一次。Go 实现对应这些规则，并额外执行单连接隔离的 Fast1RTT 元数据校验、引导包号上界检查、防覆盖路由表及关闭会话挂接回滚，配有跨传输、竞态与隔离测试。模型由人工编写，尚无 Go 代码与模型等价的机器证明。

## 复验

复验需要 Python 3.9+、Java、[Tamarin 1.12.0](https://github.com/tamarin-prover/tamarin-prover/releases/tag/1.12.0)、[Maude 3.5.1](https://github.com/maude-lang/Maude/releases/tag/Maude3.5.1)、[Z3](https://github.com/Z3Prover/z3) 和 [TLA+ Tools 1.8.0 的 tla2tools.jar](https://github.com/tlaplus/tlaplus/releases/tag/v1.8.0)。记录使用 JDK 27 和 Z3 5.5.0。将 `java`、`maude`、`tamarin-prover`、`z3` 加入 PATH 后，在仓库根目录运行以下命令。

```sh
export TLA2TOOLS_JAR=/path/to/tla2tools.jar
python3 formal/verify.py
go test -race -count=1 ./internal/rill -run 'TestStdSession|TestReplay|TestStdQUIC_NoTLSResumption|TestStdQUIC_Fast1RTT_'
```

[运行器](verify.py)离线调用 Tamarin（`--prove --quit-on-warning`），逐条核对引理声明与验证摘要。Z3 对每项性质的否定都须返回 `unsat`。TLC 在临时目录中以单线程运行，指纹多项式为 0，种子为 1，要求配置中的 `POSTCONDITION` 成立。计数只取成功结束后唯一的零队列汇总行，忽略进度输出。单项超时 180 秒或结果不完整时返回非零退出码。仅在刷新证据时添加 `--write-report`，全部形式检查通过后才写入报告。Go 测试单独运行。

## L1 · 信任边界

- 网络可并发调度、延迟、重复、丢弃和重排消息。模型显式包含 `Attacker_TLS`（对应 `ClientAuth=NoClientCert`，攻击者可主动与服务端完成 TLS 1.3 握手并掌握该连接的流量秘密）和 `Reveal_client_key`（`Corrupt(u)`，同服任意已登记租户的长期签名私钥可泄露，同一客户端密钥对也可注册到多个服务端）。认证模型同时向网络公开 `<e, m, sig>`，服务端仍根据本地连接计算绑定值，请求来源的证明不依赖 PSK 上下文、请求头或 exporter 的保密性。
- 假定注册表和预置服务端公钥可信，未被攻破的诚实客户端长期签名密钥及诚实固定公钥 TLS 1.3 连接的流量秘密不泄露。标准 QUIC 与 TCP 实现禁用 TLS 1.3 会话恢复（`SessionTicketsDisabled: true`，无 `ClientSessionCache`，显式拒绝 `DidResume`）。模型假定完整握手验证预置公钥对应的服务端身份，并提供双方一致且跨连接独立的 exporter 以及方向独立的流量密钥。模型用理想对称加密表示 QUIC 包保护和 TCP 上的 TLS 记录保护。见 [RFC 8446 §7.5](https://www.rfc-editor.org/rfc/rfc8446.html#section-7.5) 与[附录 E.1](https://www.rfc-editor.org/rfc/rfc8446.html#appendix-E.1)。
- 符号模型使用理想签名、理想加密、无歧义字段编码，以及新鲜的连接和会话实例。随机 64 位 SessionID 的碰撞、整数回绕、TLS 恢复和早期数据均不在验证结论的适用范围内（其中 TLS 恢复已在标准传输运行时禁用）。模型不评价密码原语强度、后量子安全等级、流量指纹、可用性或侧信道。
- [组合模型](tamarin/rill.spthy)把公钥视为主体。任一注册客户端（含被攻破租户）均可指定公开的会话号。签名验证产生的 `Authorized` 携带服务端、公钥、连接、流量秘密和原请求，创建或加入只能消耗一次。模型对传输标签做全称量化（覆盖 `RL3Q`、`RL3T` 及任意公开标签），抽象了响应标志和通道分配策略，不验证通道号全局唯一性。`multi_user_isolation` 附带的 `session_first` 策略仅调整搜索启发式次序，不改变协议规则或结论。

## L2 · 符号证明

| 目标 | 已验证引理 | 精确含义 |
| --- | --- | --- |
| 基础秘密保护 | `client_key_secrecy`、`pinned_secret_secrecy`、`pinned_traffic_secrecy` | 未发生 `Corrupt(pk(sk))` 时客户端私钥不泄露；诚实固定公钥 TLS 连接的主秘密与双向流量密钥永不泄露给攻击者。 |
| R1 客户端来源、R3 连接绑定 | `request_agreement`、`honest_channel`、`single_acceptance`、`pinned_uplink` | 对未泄露私钥的客户端 `u`，每次验签成功都能追溯到相同服务端、公钥、连接、完整 28 字节请求头的更早签名，且必发生在固定公钥 TLS 通道（而非 `Attacker_TLS`）上。每连接至多认证一次；在固定公钥通道上即使私钥事后泄露，服务端验签仍只能对应诚实客户端的签名。 |
| R2 服务端响应 | `pinned_response` | 客户端确认成功响应前，同一固定公钥连接上依次发生握手、对同一公钥及请求的验签、同内容成功应答。服务端响应不单独签名，其真实性由下行传输保护保证。 |
| R4 会话归属 | `authenticated_join`、`session_ownership`、`session_live` | 对诚实主体 `u`，每次准入可追溯到相同参数的加入签名、验签，以及同一主体签名并验签的创建。准入先于该实例的任何关闭。 |
| R5 一次性准入 | `join_once` | 模型用原子空读与插入记录所有已准入序号。QUIC 与 TCP 共享同一会话的历史。 |
| R6 身份隔离 | `multi_user_isolation` | 同一会话的任意两次准入主体一致（即使同服其他租户私钥已泄露）。只涉及通道准入。 |
| 认证与准入组合 | `confirmed_join` | 诚实客户端确认对非零会话的 PathJoin 成功，必有同一公钥的创建与加入、同一固定公钥连接上的唯一对应准入及匹配应答。准入时序号非零且未用，且在同服存在被攻破租户与 `Attacker_TLS` 连接时仍成立。响应会话号与请求一致，非零通道号保持不变，零号由服务端分配非零值。 |
| R8 载荷保密 | `payload_secrecy` | 对未泄露私钥的客户端 `u`，外部网络（即使同时控制被攻破租户与 `Attacker_TLS`）无法推出理想传输保护下任一方向的新鲜示例载荷。此性质不覆盖应用转发或端点本地读写。 |

五个可达性见证验证模型未过约束：`quic_usable` 与 `tcp_usable` 要求两种传输的双向数据发送分别可达；`mixed_rails` 要求 QUIC 创建和 TCP 首次加入都携带序号 1，再以序号 2 加入 QUIC 并由服务端分配通道号，三次均确认且最后一次准入后、响应前会话关闭；`independent_users` 要求不同用户在不同会话复用同一序号；`corrupt_cotenant_isolated` 见证同一服务端上被攻破租户经 `Attacker_TLS` 完成建连的同时，诚实用户仍可正常跨 QUIC/TCP 建连并双向收发载荷。见证只说明存在相应执行。

### 生产参数下的重放窗口

[Z3 证明](state-machine/ReplayWindow.smt2)覆盖单个从零初始化、串行调用的窗口和任意有限 `uint64` 输入历史。令 `B` 为所有成功序号，`t = max(B ∪ {0})`。参考规范恰在 `n > 0 ∧ n ∉ B ∧ t < n + 16384` 时接受。这里使用数学整数。Go 先比较再作差，包含 `MaxUint64` 时也无须计算可能溢出的和。

归纳不变量要求最大值正确，窗口内每个正序号对应的位与完整历史一致，最高字尚未到达的位保持为零。物理环有 257 个 64 位字，足以容纳数值窗口的两个不完整边界字。Z3 分别检查位运算、清位循环、整数边界、初态、接收判定、拒绝不变、最大值保持和逐位不变量保持。由此可归纳到任意有限步，无须限制输入顺序或历史长度。

每次接受都满足 Tamarin 永久集合的非零、未用条件。位图还拒绝已过期但从未出现的序号，因而只需把成功准入映射到符号模型。证明不涉及发送计数器回绕后重新编号或跨会话持久化。

## L3 · 有界状态检查

| 模型 | 生成状态 | 不同状态 | 深度 | 范围 |
| --- | ---: | ---: | ---: | --- |
| [MultiLane](state-machine/MultiLane.tla) | 123,107 | 39,402 | 14 | 两个公钥、两个已有会话，QUIC 与 TCP 各至多一次加入尝试，序号 0–2 |
| [ReplayWindow](state-machine/ReplayWindow.tla) | 196,855 | 14,061 | 14 | 每字 2 位，数值窗口 3 字，物理环 4 字，输入 0–13 |
| [Fast1RTT](state-machine/Fast1RTT.tla) | 139,256 | 31,738 | 32 | 一条双向通道、同服并发竞争连接与关闭回滚，每方向至多 3 个数据包和一次关闭，引导边界样本 3839 |
| [KeyPhase](state-machine/KeyPhase.tla) | 7,687 | 1,508 | 11 | 切换后单方向串行处理至多 5 个代表性 DATAGRAM，密钥代号 0–2 |

- **并发加入。** 查表、准入、挂接、退役、取消与移除可交错。模型检查归属、准入时存活、拒绝理由及序号记账。八个见证覆盖混合通道、跨会话同序号、挂接失败后仍拒绝重复、错误公钥不消耗序号、拒绝零值、服务端关闭、会话取消后仍在表中和表项已移除。
- **重放窗口。** 在给定有限域内，所有可达状态的所有输入都与完整历史判定一致。四个见证覆盖跨圈复用已置位的同槽同位、最老边界字内的乱序接受和重复拒绝，以及恰好过期的未见序号被拒绝。
- **R7 包号、方向与快速路径表完整性。** 检查切换顺序、防覆盖表项与按指针注销不变量（`TableIntegrity`）、挂接前并发会话关闭的回滚清理，并核对封包次数是否与不同 `(key, PN)` 的数量一致。检查还包括接收方向与连接的绑定，以及 DATAGRAM 是否至多分发一次。固定 IV 下完整 PN 与 nonce 一一对应，见 [RFC 9001 §5.3](https://www.rfc-editor.org/rfc/rfc9001.html#section-5.3)。七个见证可来自不同的执行，覆盖双向收齐且至少一向乱序、分配后先关闭再封完在途包、过滤重复数据、收到对端关闭、同服竞争连接碰撞被拒绝且按指针清理不破坏原连接表项、挂接前并发关闭触发回滚，以及竞争连接先占槽迫使原连接回退普通 QUIC。观测器只记录覆盖情况，不决定准入。
- **切换后的密钥更新。** 独立模型允许在代表包之间任意选择更新时机，允许乱序与重复接收。模型核对接收端的当前代、最大包号、上一代包号上界与分发历史是否一致，检查每个包号至多分发一次且接收端不跳代。六个见证覆盖两次更新后全部收齐、接收上一代迟到包、过滤重复包、拒绝超过上界的上一代迟到包，以及拒绝落后或超前两代的数据包。模型假定密钥派生成功、包号重建正确和理想认证，不模拟实际字节阈值、包头保护、控制包或多线程交错，不证明最终送达或完整符合 RFC 9001 §6。

## Go 实现与证明边界

| Go 对照点 | 当前行为与证明边界 |
| --- | --- |
| [QUIC](../internal/rill/std_quic.go)、[TCP](../internal/rill/rail_reality.go) 与[准入](../internal/rill/server.go) | 两端禁止 TLS 1.3 会话恢复（常规模式设置 `SessionTicketsDisabled: true`；裸 IP REALITY 模式可发送诱饵票据但以返回 `(nil, nil)` 的 `UnwrapSession` 拒绝恢复，`reality`/`masque` 客户端使用零存储 `noOpMetaSessionCache`，且两端显式拒绝 `DidResume`）。`verifyStdAuthReq` 按值记录匹配的公钥。`spawnSession` 在发布前写入创建者，不覆盖已有实例。`acceptStdJoin` 在锁内复核表项、创建者和存活状态并消耗序号。后续失败不回滚。见[会话测试](../internal/rill/std_session_test.go)与 `TestStdQUIC_NoTLSResumption`。 |
| [Session 挂接与关闭](../internal/rill/session.go) | `Session.Close()` 在 `stateMu` 下置 `closed=true`；`AddPlainRail`、`AddStdQUICLane`、`AddFastQUICLane` 在锁内检查关闭状态并调用 `onRegister`，已关闭会话返回 `nil` 触发回滚；响应发送失败时通过 `removeUnconfirmedLane` 清理。 |
| [ReplayFilter.Accept](../internal/rill/crypto.go) 与[接收端](../internal/rill/session.go) | JoinSeq 与每条通道的接收包号各用独立窗口，分别由 `joinReplayMu` 与 `rxMu` 串行化。[Go 测试](../internal/rill/replay_test.go)核对完整历史、槽复用、数值上界与累计确认。 |
| [Fast1RTT 切换](../internal/rill/std_quic.go)与[分发器](../internal/rill/std_quic_mux.go) | 服务端经 `Transport.ConnContext`、`GetConfigForClient` 和 `quic.Config.Tracer` 为每连接隔离 `KeyLogWriter` 与观测到的 4–20 字节 CID 集合，切换前检查已观测的引导阶段 1-RTT 收发包号 `< 3840` 且 `KeyPhase=0`。`fastQUICTable` 使用非覆盖 `TryRegister` 与指针核对 `UnregisterEntry`，出站抑制按 `(对端地址, ClientDCID)` 引用计数隔离。见 `TestStdQUIC_Fast1RTT_MetadataBindingAndTableIsolation` 与 `TestStdQUIC_Fast1RTT_BootstrapPNBoundAndClosedSessionAttach`。首次切换模型假定 AEAD 完整、包号重建正确、每方向单发送循环，去重检查仅覆盖首个 64 位字内的 DATAGRAM。套接字清理时序和 CLOSE 去重不在验证范围内。 |
| [Fast1RTT 密钥更新](../internal/rill/std_quic_fast1rtt.go) | `SealDatagram` 使用每代随机选取的字节阈值，范围为 [64, 192) MiB。`NextPhase` 保留包头保护密钥。`OpenDatagramWithScratch` 仅在包号不超过升代前已见最大包号时尝试上一代密钥。超过该上界的上一代有效包仍可能因迟到被丢弃。`TestStdQUIC_Fast1RTT_AllCipherSuites` 检查三种套件的初始代行为，代际切换另用 TLC 检查抽象状态。 |

修改线格式、身份选择、准入时机、重放窗口、Fast1RTT 元数据校验、包号分配或密钥更新时，应重新核对映射，运行模型并同步证据。预握手 REALITY 门禁、HTTP/3 MASQUE / HTTP/2 HTTPT 封装、UPGen、EntryRelay 回程、Phase-1 BWR 拆流、旧版封装（`webrtc`/`raw`）、选择性重传、拥塞控制、操作系统 I/O 及 Go 运行时并发均不在本次形式化验证范围内。

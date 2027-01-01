# 架构设计

[English](../en/architecture.md) · **简体中文**

[纯 UDP 示例配置](getting-started.md)用 UDP 承载 QUIC，两端都加 `-no-racing`，客户端另加 `-tcp-rail off`。每段新数据只首发一次。前一段尚未到达时，发送端可以通过另一条 UDP 路径发送后续偏移的数据。接收端按流偏移连续交付。

## 1. 默认双栈 REALITY、HTTP/3 MASQUE 与可选 UPGen

- **默认开箱即用双栈 REALITY（`-cover reality`，零域名/零证书）**。针对无自购域名与 CA 证书的裸 IP 部署，[reality_knock.go](../../internal/rill/reality_knock.go) 在握手触发之前完成防重放、抗 `key_share` 替换的密码学门禁（敲门密钥由每对端 Static-Static X25519 DH `ObfsKey` 独立派生，泄漏公开 `server.crt` 或多租户之间互不影响）：
  - **QUIC-REALITY（UDP）**：服务端严格锁定 QUIC v1（禁用 QUIC v2 并拒绝非 v1-Handshake 长包头绕过）；客户端使用标准 8 字节 QUIC CID，经 `metacubex/tls.Config.Rand` 预生成 ML-KEM-768 密钥并将 `salt[12] || preTag[8] || fullTag[12]`（绑定 `30s时间窗 || ekHash || salt || lower(SNI)`）写入 TLS 1.3 `ClientHello.Random`（保持 `TokenLen=0`）。服务端在 [std_quic_mux.go](../../internal/rill/std_quic_mux.go)（以及多入口 `coreIngressPacketConn`）进入 `quic-go` 之前按 RFC 9001 公开盐解密并重组 1–2 包 Initial CRYPTO 帧（Initial #1 须满足 `≥1200B` 且 0ms 通过 `preTag` 校验方可进入按 IP 限流的 `750ms` 抖动缓存，未认证探针 0ms 立即回落）、校验 `X25519MLKEM768 key_share` / `SNI` / `ALPN` / `0x0807 Ed25519` 扩展，并将同端重传宽限严格锁定至 `(from, DCID, ekHash)`；所有主动探测、QUIC v2 / 版本协商探测、重放与篡改流量均由 RFC 9000 §8.1 3x 抗放大（带周期性 DNS 刷新）[fallback.go](../../internal/rill/fallback.go) 全程 L4 透明转发至默认双栈 HTTP/3+PQ 回落目标站（`-reality-dest`，默认 `www.cloudflare.com:443`），绝不暴露自签证书。
  - **TCP-REALITY（TCP）**：合法客户端经 `metacubex/tls.Config.Rand` 将 `salt[16] || HMAC-SHA256(knockKey, 30s时间窗 || ClientRandom || ekHash || salt || lower(SNI))[:16]` 写入 TLS 1.3 `ClientHello.SessionID`（保持 `ClientRandom` 完整随机熵，并提供浏览器对齐的 TLS 1.2+1.3 套件、`P-256/P-384` 与 `psk_key_exchange_modes` 扩展，握手后强制 `TLS 1.3 + h2` 且禁用恢复）。服务端在 TLS 握手前 Peek 完整 ClientHello（最高 16 KiB）并预校验 `SNI`、`ALPN` 及 `signature_algorithms`（`0x0807`），未通过、重放或被篡改的探针直接 L4 透传至真实目标 HTTPS 站。
  - **回落目标站双栈画像与指纹对齐**：服务端启动时并行探测回落目标站的 TCP 与 QUIC/HTTP3 特征，自动对齐 QUIC `ServerDCID` 长度（4–20B，未测得时回落 8B）、按目标站证书链长度填充的 Ed25519 证书（标准 CT SCT List OID `1.3.6.1.4.1.11129.2.4.2`）、与目标站一致的诱饵 `NewSessionTicket` 记录（同时以返回 `nil` 的 `UnwrapSession` 彻底禁止会话恢复）以及 `VPS↔Donor` 握手 RTT 对齐；若目标站不支持 HTTP/3 或 `X25519MLKEM768` 将输出明确告警，并建议有域名时优先使用 `-cover masque`。认证通过后统一运行 HTTP/3 MASQUE + HTTP/2 HTTPT + 变长 CID `Fast1RTT` + 客户端 Ed25519 钉扎。
- **真实 CA / ACME 证书与站点回落（`-cover masque`）**。服务端配置 `-tls-cert`/`-tls-key`（自动热重载）或内置 ACME `-acme-domain` 时，自动启用标准 **HTTP/3 `Extended CONNECT` (`:protocol=connect-udp`)** 与 **HTTP/2 全双工 `POST`** 引导，默认秘密路径由每对端 `ObfsKey` 独立派生。所有未认证请求与主动探测由 `-web-fallback` 反向代理、`-web-root` 静态目录或内置极简静态页透明响应（不伪造矛盾的 `Server: nginx` 头），并在 TCP HTTPS 响应中通告 `Alt-Svc: h3`。客户端在完成标准 CA 证书链校验的同时，额外验证服务端以固定 Ed25519 私钥对 `TLS Exporter || 响应字段` 签名的 `X-Capsule-Token`，保留完整的端到端抗中间人安全。
- **可选 UPGen 不可识别协议生成（`-cover upgen`，按对端派生帧格式与 `Ex1`–`Ex4` 封装规则）**。[upgen.go](../../internal/rill/upgen.go) 为每对端 `ObfsKey` 通过 HKDF 确定性派生隔离的协议规范（完整支持 `MultiIdentity` 多租户）：首包从 4 类满足 `Ex1`–`Ex4` 结构规则的封装中采样并执行 2-RTT `X25519 + ML-KEM-768` 混合后量子握手（UDP 静默丢弃、TCP 对所有未认证握手错误做 4.5–7.5s 统一静默排空以消除前缀/长度时序预言机，且 TCP 与 UDP PQ 帧均做变长随机填充并携带对端 PSF/18B AEAD 长度认证）；UDP 数据面采用 AES-128 标签头部保护掩盖全部 13 字节元数据；TCP 数据面对每个 2 字节长度头独立做 18 字节 AEAD 认证（消除长度预言机），并支持 `-tcp-rail auto|always` 向 UPGen-UDP 会话动态挂接 UPGen-TCP 轨道。
- **QUIC v1 与兼容模式（`-cover quic`）**。保留标准 `quic-go` + `metacubex/tls`（默认开启 USENIX ’25 ClientHello SNI 乱序分片与 `X25519MLKEM768`）及 `-allow-legacy-auth` 滚动迁移兼容。
- **连接认证与会话准入**。每条连接禁用 TLS 1.3 会话恢复并执行完整握手，客户端在首条流或 HTTP/3/HTTP/2 认证头中发送绑定该连接 TLS Exporter 的 Ed25519 签名。服务端通过 `MultiIdentity` 验签，创建时保存匹配的客户端公钥。QUIC 和 TCP 共用准入逻辑，在会话锁内核对创建者、当前实例和存活状态，再消耗加入序号。详见[线协议](protocol.md)与[验证范围](../../formal/README.zh-CN.md)。
- **Fast1RTT**。使用默认 `-quic-cc rill` 时，两端可在标准 QUIC、QUIC-REALITY 或 HTTP/3 MASQUE 认证后无缝切换至 [QUIC 原地加解密](../../internal/rill/std_quic_fast1rtt.go)。发送端每隔 64–192 MiB 随机轮换 RFC 9001 §6 KeyPhase 密钥。协商未成功或任一端选择 `-quic-cc cubic` 时，在 `quic` 模式下使用 RFC 9221 DATAGRAM，在 `reality`/`masque` 模式下使用 RFC 9297 HTTP/3 Stream DATAGRAM。

## 2. 多入口聚合、真多归属与 Phase-1 拆流

- **多入口零知识中继（`rill relay` → 共享 Rill Core）**。可在多个独立 ASN/IP 部署无状态 [Entry Relay](../../internal/rill/entry_relay.go)（不持有任何 TLS 私钥或 Rill 主密钥），通过方向隔离密钥的 `XChaCha20-Poly1305`（192 位 `bootID || seq` 随机数）+ AES-128 标签头部保护（无明文魔数、无可见单调计数器）以及 `±60s` 时间戳 + 每 `(entryID, bootID)` `ReplayFilter` 认证回程将公网 UDP/TCP 通道汇聚至后端单台 Rill Core（`-core-ingress` / `-core-tcp-ingress`），仅在严格推进的新鲜报文上更新回程映射，杜绝重放劫持与黑洞攻击。客户端配置 `-entries`（或 JSON `entries`）即可在多入口间分散通道，并在单入口失效时无缝切换到存活入口。
- **客户端多网卡真多归属（`-interfaces` / Android Wi-Fi + 5G）**。桌面/路由端通过 [multihome.go](../../internal/rill/multihome.go) 支持按通道将 UDP/TCP 套接字绑定至多张物理网卡（Linux `SO_BINDTODEVICE`、macOS `IP_BOUND_IF`/`IPV6_BOUND_IF`、Windows `IP_UNICAST_IF`/`IPV6_UNICAST_IF`、无特权源 IP 回退及 `-interfaces auto` 物理网卡自动发现）；Android 端 `RillVpnService` 通过 `ConnectivityManager.requestNetwork` 同时保活 Wi-Fi 与蜂窝网络，并经 `LocalSocket + SCM_RIGHTS` 调用 `Network.bindSocket(fd)` 实现免 Root 真多归属。每个 `(EntryID, InterfaceID, 协议族)` 在 [path_fabric.go](../../internal/rill/path_fabric.go) 中拥有独立的瓶颈组与拥塞控制。
- **Phase-1 BWR 握手拆分与单轨 TCP 填充（`-handshake-split auto|off|bwr`、默认 `-elastic=true`）**。[handshake_split.go](../../internal/rill/handshake_split.go) 在每条流前 10–24 KiB 内按两阶段执行零填充多路径拆流：Stage 1a（前 4–7 KiB）主动切分 5 字节内层 TLS 记录边界，Stage 1b（后续至预算结束）恢复正常 MTU 避免小包风暴；全程采用注水截断的 Dirichlet 权重（限制单路占比 ≤ 0.60）、可变微突发与按入向字节连续衰减的反向路径避让；单路 TCP 轨道与小控制帧叠加随机切片与填充（48–256B / 96–384B），且 CLI 默认开启弹性通道（启动单通道 + 随机错峰扩容）。预算结束后无感恢复 Phase-2 GSO 批量与 DAPS 预取。
- **UDP 与可选 TLS over TCP**。设置 UDP 服务端地址后，`-cover reality|masque|upgen|quic|auto` 均先尝试 UDP/QUIC。服务端以 `-listen` 指定 UDP 监听地址，客户端可用 `-alternate` 添加另一个地址族，或用 `-entries` 指定多入口。TCP 服务端通过 `-reality-listen` 开启 TLS/HTTP2/UPGen-TCP 监听，客户端通过 `-tcp-rail off|auto|always` 控制启用策略。`-cover webrtc` 和 `-cover raw` 保留用于兼容诊断。
- **调度**。[path_fabric.go](../../internal/rill/path_fabric.go) 中用来选择交互流和修复路径的专用函数只考虑 UDP。通用选路可以使用 TCP，有健康 UDP 路径时会降低慢速或积压 TCP 的优先级。要确认实际用量，请查阅[遥测](../../internal/rill/telemetry.go)中的各通道字节计数。单凭 TCP 已建连无法确认它承载了流数据。

## 3. 按符号选择性重传与批量收发

Rill/4 不发送 FEC 帧。CLI 默认允许跨路径竞速。两端分别设置 `-no-racing` 后，建流、小请求、窗口更新、数据报及收尾重传均不再额外发送副本。零主动数据冗余仍允许在判丢、超时或路径失效后按需重传。乱序或反馈延迟可能导致多余重传。

- **可靠传输** — [发送端](../../internal/rill/arq.go)保留每个未确认符号的原始帧。路径确认和会话级 `SymAck` 均可确认送达。路径检测到丢包、等待确认超时或路径失效时，发送端按符号重传。不同路径的到达顺序可能不同，仅凭 `SymAck` 位图中的缺口无法判定丢包。
- **跨路径去重** — 接收端按符号 ID 去重，每个符号只交付一次。各条流按偏移量重组数据。单独发送的不可靠数据报不参与符号重传。
- **批量收发** — 传输层支持通过 `UDP_SEGMENT` 和 `sendmmsg` 批量发送、通过 `UDP_GRO` 批量接收，也可启用双通道首包竞速。Linux 复用同步批量发送的系统调用描述符，归还前清除对报文的引用。接收端只在解析完整路径确认帧时分配区间缓冲。直接写 UDP 时，[发送计数](../../internal/rill/udp_submit.go)只纳入本地套接字接受的报文。未提交的部分撤销在途记账，可靠符号重新排队。遇到本地包长限制后，只有本方向的探测成功才能提高发送上限。

- **确认与重传** — 路径按包数或确认期限返回反馈，尚未上报就被补齐的短暂缺口不单独触发一轮确认。即使两个方向的数据窗口都满了，确认仍可单独发出。快速重传需要同一路径上多个已确认的后继包。若只有少量后继确认，则按时间复查缺口。纯尾丢仍由该路径的平滑往返时间、偏差和确认延迟决定超时。
- **收尾** — 新数据发完、按当前报文上限折算的在途符号跨度落在交互预算内，且没有进入排空状态时，可为已判丢并重传的符号选择其他路径。只有一个活动符号，或活动符号数乘以重传路径估计丢包率至少为一时，才尝试额外补发。备选路径必须满足发送时钟、窗口和时延要求。提交成功后才记录副本并迁移超时计时，任一路径的确认都可结束重传。关闭竞速会禁用额外尝试。
- **乱序缓存** — 接收端按流偏移写入稀疏页，页内位图记录已到达的字节。重叠区间只计一次，连续的整页可以直接交给读取方。前缀缺失时，已有读者的流可按实际接收量提前通知一次扩窗。更新仍以已消费偏移为基准，受原有重组上限约束。

## 4. 多路径拥塞控制与调度

- **交付与发送预算** — [会话](../../internal/rill/session.go)合并同一报文中的路径确认，逐路判丢，每个组只调速一次。[控制器](../../internal/rill/coupled_cc.go)对齐同一批报文的发送跨度、确认跨度和发送时按组速率累计的服务时间，取三者最大值作为分母。连续两轮覆盖同一段发送时间时，控制器只扣除上轮已覆盖的部分，修正后的计时至少覆盖本轮反馈周期。供数中断、空闲和降速重置会切断这项修正。空闲发送循环已安排更早的检查时，接收端省略重复的路径首包唤醒，缺口变化和包数阈值仍立即通知。IPv4 和 IPv6 的 UDP 路径各自分组，共用会话速率上限。TCP 拥塞控制仍由内核负责。
- **Linux 发送队列背压** — 同一 UDP 组的活跃路径共用一个套接字时，[发送循环](../../internal/rill/udp_backlog.go)每个延迟确认周期最多读取一次该套接字的发送内存占用。只有连续两次超过组内一个周期的发送预算，且仍有近期交付率低于发送速率的证据时，才按交付率限制本周期新正文。已经提交的批次计入预算，最后一批可跨过限额。确认、控制和必要修复仍能发送。多个套接字、观测到写入组切换、反馈过期或读数不可用时回到原调度。内存占用不能直接换算成线上丢包。
- **启动与恢复** — 每条路径从一个批次起步。组内确认逐步解锁初始带宽时延积，各路已确认字节另计入可用窗口。两项相加仍受当前速率与最小 RTT 加延迟确认预算的约束。启动和恢复时，在一轮内按已交付字节扣减暂判损失后增加额度。轮内和整轮增长共享交付峰值上限。仅在判断是否提前结束启动时，相邻判决属于同一提交时刻的报文按一次观测计算损失率分辨率，避免把同批缺失重复当成独立证据。迟到确认修正交付字节，不新增观测。反馈交错仍可能拆散同一批次。短窗紧急降速、整轮调速与交付额度保持原口径。如果启动时已观测到负载上升，损失率增幅超过两轮各自采样分辨率之和，且新增缺失速率不低于新增交付速率，按此前的交付比例折算线速，提前停止本次增长。若整轮反馈不足或发送端转为空闲，收回未经验证的增量。应用断供时，不用稀疏样本估计链路容量。增加负载后，只有交付也增长、排队低且损失率稳定，才把两轮共有的损失计入可持续速率。仅剩修复任务时不据此扩大预算。
- **降速** — 短窗只合并同一连续发送段的反馈。收发跨度均覆盖延迟确认周期、暂判损失显著超过一半且交付下降时，控制器立即退速，旧包反馈仍可确认数据或触发修复。整轮评估允许跨发送段，但保留空档，供数不足时不提速。即使在途上限压低实发量，连续排队仍能触发退速。恢复时可用较新的 RTT 缩短决策周期，路径的判丢时钟和超时规则不变。
- **按需修复** — [发送环](../../internal/rill/arq.go)用位图查找最早待修复的符号。[选路](../../internal/rill/path_fabric.go)比较当前可发路径的 RTT、排队和再次丢失的预期代价，同分优先换路。只剩修复时将下一次可发时间计入比较，允许等待已验证的快路径。发送循环按路径队首最早的超时时刻复查，不提前重发。首次修复优先，连续修复同一批缺口时给可发送的新数据保留发送机会。迟到确认可撤销尚未提交的重传，修正开放的组和路径窗口。近期判丢批次保留[路径损失权重](../../internal/rill/path_loss.go)，已覆盖的权重不作猜测。在途字节只释放一次。
- **并发与批量** — [调度器](../../internal/rill/stream_schedule.go)每批选择一条可发流，按已提交的首发流帧字节计费。新流和解除阻塞的流从当前服务进度加入。比较下一帧的预计完成位置，同分时优先填补能衔接已发区间的缺口。按预计到达时间差分摊多路径预取量。[UDP 批量](../../internal/rill/udp_quantum.go)由一个延迟确认周期的包数预算、路径窗口和损失率共同约束，空闲后不累积额外发送额度。
- **交互流** — 初始速率下一个延迟确认周期内能发完的数据采用低时延选路。独占时可借用同组发送额度，按实际提交量和借用速率更新下一次发送时间。服务端有短前缀时最多等一次相邻写入，等待不超过一个报文的发送时间和最近的反馈期限。末尾已知且只剩两个报文时尽量均分剩余数据。
- **包长、同步限速探针与通道轮换** — [包长检测器](../../internal/rill/dropwindow.go)以 32 字节为一档，在 48 档内统计已确认和暂判丢失的报文。检测到异常包长区间后，可通知对端并调整填充或拆分报文。会话内的每组 `QoSProfiler` 根据观测到的限速现象调整通道轮换；当组内全部兄弟通道同步骤降时，触发单次 `RotateSyncProbe` 探针轮换以区分同步 5 元组配额限速（新五元组恢复则学习配额）与全组链路限速（未改善则指数退避并升级 `Degraded` 触发 TCP 救援），同时针对首字节即受限在 ~3–10 Mbps 的预限速 UDP 区间及时发出 `QoSHintWantTCP` 启动 TCP 救援。判丢含估计值，迟到反馈可能修正判断。

## 5. 仓库目录结构

| 目录 | 说明 |
| :--- | :--- |
| `cmd/rill` | 服务端、多入口中继（`relay`）与 SOCKS5（`TCP CONNECT` + `UDP ASSOCIATE`）命令行入口 |
| `cmd/rill-client` | 独立混合 SOCKS5 + HTTP/HTTPS 客户端命令行入口 |
| `cmd/rill-sub` | `RILLSUB1` 加密订阅生成与托管工具 |
| `cmd/rill-gui` | 桌面 GUI / TTY / 守护进程薄入口（及 Windows `.syso` 资源） |
| `cmd/rill-android` | Android 纯 Go VPN 内核（gVisor L3 TUN、分流与本地控制 API） |
| `cmd/internal` | 兼容旧版命令行参数 |
| `internal/update` | 查询版本并匹配发布文件 |
| `android` | Android Studio Kotlin + Jetpack Compose MD3 客户端工程 |
| `internal/rill` | 核心传输引擎（双栈 REALITY、HTTP/3 MASQUE/HTTPT、UPGen、QUIC v1/TLS 1.3 后量子握手、多入口中继、多网卡多归属、Phase-1 BWR 拆流、按符号选择性重传与耦合拥塞控制） |
| `formal` | Tamarin 组合证明、Z3 重放窗口归纳证明、TLA+ 模型、复验入口及结果 |
| `internal/gui` | 原生 Gio 桌面 UI、系统托盘/系统代理/自启/守护进程与终端交互菜单 |
| `scripts` | Monorepo Git 稀疏检出辅助脚本 |
| `build/macos` | Universal macOS `Rill.app` 清单（`Info.plist`）与 DMG 打包脚本 |
| `build/linux` | Linux `amd64`/`arm64` 原生 Gio GUI 交叉构建脚本 |
| `build/tools` | 跨平台图标渲染器（`gen_icon.m`）与 Windows `.ico`/`.syso` 生成器（`gen_win_res.go`） |
| `deploy/systemd` | 加固 Linux `systemd` 服务单元 |
| `deploy/macos` | macOS `launchctl` 启动脚本 |
| `docs` | 中英双语文档（`en/`、`zh-CN/`）与横幅素材（`assets/`） |

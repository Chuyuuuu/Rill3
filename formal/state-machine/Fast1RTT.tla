----------------------------- MODULE Fast1RTT -----------------------------
EXTENDS Naturals, FiniteSets, Sequences, TLC

\* 一条 lane 的首次切换，包含连接隔离的元数据校验、防覆盖且按指针注销的
\* fastTable、引导包号上界检查及准入后并发关闭的回滚清理。
\* 假定各连接、方向的 traffic secret 独立，AEAD 完整，PN 重建正确且不溢出。
\* 不模拟密钥派生、密文比特、密钥更新、套接字时序、重连或丢包后的活性。
CONSTANT DataLimit
ASSUME DataLimit \in 1..63
StartPN == 4096
BootstrapMaxPN == StartPN - 256
CloseStep == 10000
Roles == {"C", "S"}
Peer(r) == IF r = "C" THEN "S" ELSE "C"

\* std_quic.go 两端 newFastQUICCrypto 的参数次序，分别建模发送与接收。
Secrets(i) == [client |-> 2*i - 1, server |-> 2*i]
Tx(i, r) == IF r = "C" THEN Secrets(i).client ELSE Secrets(i).server
Rx(r) == IF r = "C" THEN Secrets(1).server ELSE Secrets(1).client
CID(r) == IF r = "C" THEN 11 ELSE 22
Packet(i, r, kind, pn) ==
    [conn |-> i, src |-> r, kind |-> kind, pn |-> pn, key |-> Tx(i, r),
     dcid |-> IF r = "C" THEN CID("S") ELSE CID("C")]

\* 引导 1-RTT 包号样本取紧贴运行时上界的边界值；
\* 另一条 TLS 连接的固定样本复用 CID 和 PN，仅密钥不同。
Samples == {Packet(1, r, "boot", BootstrapMaxPN - 1) : r \in Roles}
           \cup {Packet(2, r, "data", StartPN + 1) : r \in Roles}

VARIABLES phase, bootDone, sessionClosed, table, rogueState,
          issued, step, high, closed, wire, seals, seen, delivered
vars == <<phase, bootDone, sessionClosed, table, rogueState,
          issued, step, high, closed, wire, seals, seen, delivered>>
tx == <<issued, step, high, closed, wire, seals>>
rx == <<seen, delivered>>

Init ==
    /\ \A i \in 1..7 : TLCSet(i, FALSE)
    /\ phase = "TLS"
    /\ bootDone = FALSE
    /\ sessionClosed = FALSE
    /\ table = "none"
    /\ rogueState = "idle"
    /\ issued = [r \in Roles |-> 0]
    /\ step = [r \in Roles |-> "idle"]
    /\ high = [r \in Roles |-> 0]
    /\ closed = {}
    /\ wire = Samples
    /\ seals = Cardinality(Samples)
    /\ seen = [r \in Roles |-> {}]
    /\ delivered = [r \in Roles |-> <<>>]

\* 服务端先按连接隔离的元数据与引导包号上界校验，再以 TryRegisterFast 占槽；
\* 若槽位已被同服另一连接占用则回退普通 QUIC；若挂接前会话关闭则回滚释放表项。
Handshake ==
    /\ \/ /\ phase = "TLS"
          /\ \/ /\ phase' = "denied"
                /\ UNCHANGED table
             \/ /\ phase' = "fallback"
                /\ (table = "conn2" => TLCSet(7, TRUE))
                /\ UNCHANGED table
             \/ /\ ~sessionClosed
                /\ table = "none"
                /\ table' = "conn1"
                /\ phase' = "preattach"
       \/ /\ phase = "preattach"
          /\ IF sessionClosed
             THEN /\ table' = IF table = "conn1" THEN "none" ELSE table
                  /\ phase' = "aborted"
                  /\ TLCSet(6, TRUE)
             ELSE /\ phase' = "registered"
                  /\ UNCHANGED table
       \/ /\ phase = "registered"
          /\ phase' = "fast"
          /\ UNCHANGED table
    /\ UNCHANGED <<bootDone, sessionClosed, rogueState, tx, rx>>

\* 会话可在注册前或 preattach 阶段抢先关闭，测试准入后挂接前的回滚清理。
CloseSession ==
    /\ ~sessionClosed
    /\ phase \in {"TLS", "preattach"}
    /\ sessionClosed' = TRUE
    /\ UNCHANGED <<phase, bootDone, table, rogueState, tx, rx>>

\* 同服竞争连接 conn2 尝试以相同 4 字节 CID("S") 注册（碰撞或并发复用），
\* 随后按指针语义 UnregisterEntry("conn2") 清理：
\* - 槽位空闲时可占槽，此时 conn1 只能回退而不能覆盖；
\* - 槽位已被 conn1 占用时 TryRegister 失败，后续按指针注销也不会删掉 conn1。
RogueAttempt ==
    \/ /\ rogueState = "idle"
       /\ IF table = "none"
          THEN /\ table' = "conn2"
               /\ rogueState' = "own_same"
          ELSE /\ rogueState' = "collision_rejected"
               /\ UNCHANGED table
    \/ /\ rogueState = "own_same"
       /\ table' = IF table = "conn2" THEN "none" ELSE table
       /\ rogueState' = "done"
    \/ /\ rogueState = "collision_rejected"
       /\ table' = IF table = "conn2" THEN "none" ELSE table
       /\ (table = "conn1" => TLCSet(5, TRUE))
       /\ rogueState' = "done"
    /\ UNCHANGED <<phase, bootDone, sessionClosed, tx, rx>>

Installed(r) == phase = "fast" \/ (r = "S" /\ phase = "registered")
Ready(r) == Installed(r) /\ r \notin closed

Timeout ==
    /\ Installed("S") /\ ~bootDone
    /\ bootDone' = TRUE
    /\ UNCHANGED <<phase, sessionClosed, table, rogueState, tx, rx>>

Reserve(r) ==
    /\ Ready(r) /\ (r = "C" \/ seen[r] # {})
    /\ step[r] = "idle" /\ issued[r] < DataLimit
    /\ issued' = [issued EXCEPT ![r] = @ + 1]
    /\ step' = [step EXCEPT ![r] = "reserved"]
    /\ UNCHANGED <<phase, bootDone, sessionClosed, table, rogueState, high, closed, wire, seals, rx>>

UpdateMax(r) ==
    /\ step[r] = "reserved"
    /\ high' = [high EXCEPT ![r] = IF issued[r] > @ THEN issued[r] ELSE @]
    /\ step' = [step EXCEPT ![r] = "updated"]
    /\ UNCHANGED <<phase, bootDone, sessionClosed, table, rogueState, issued, closed, wire, seals, rx>>

Seal(r, kind, n) ==
    /\ wire' = wire \cup {Packet(1, r, kind, StartPN + n)}
    /\ seals' = seals + 1

SealData(r) ==
    /\ step[r] = "updated"
    /\ Seal(r, "data", issued[r])
    /\ step' = [step EXCEPT ![r] = "idle"]
    /\ UNCHANGED <<phase, bootDone, sessionClosed, table, rogueState, issued, high, closed, rx>>

\* sync.Once 和 txMaxPN.Add 的线性化点。服务端关闭同步按指针注销 table。
Close(r) ==
    /\ Ready(r)
    /\ high' = [high EXCEPT ![r] = @ + CloseStep]
    /\ Seal(r, "close", high'[r])
    /\ closed' = closed \cup {r}
    /\ bootDone' = (bootDone \/ r = "S")
    /\ table' = IF r = "S" /\ table = "conn1" THEN "none" ELSE table
    /\ UNCHANGED <<phase, sessionClosed, rogueState, issued, step, rx>>

Opens(r, p) ==
    /\ Ready(r) /\ p.pn >= StartPN
    /\ (r = "C" \/ (p.dcid = CID("S") /\ table = "conn1"))
    /\ p.key = Rx(r)

Dispatch(r, p) ==
    /\ p.kind = "data"
    /\ LET n == p.pn - StartPN
           bit == n % 64
       IN IF n # 0 /\ bit \notin seen[r]
          THEN /\ seen' = [seen EXCEPT ![r] = @ \cup {bit}]
               /\ delivered' = [delivered EXCEPT ![r] = Append(@, n)]
          ELSE /\ (bit \in seen[r] => TLCSet(3, TRUE))
               /\ UNCHANGED rx
    /\ bootDone' = (bootDone \/ r = "S")
    /\ UNCHANGED <<phase, sessionClosed, table, rogueState, tx>>

Receive(r, p) ==
    /\ Opens(r, p)
    /\ IF p.kind = "close"
       THEN /\ TLCSet(4, TRUE)
            /\ Close(r)
       ELSE Dispatch(r, p)

Done ==
    /\ phase \in {"denied", "fallback", "aborted"} \/
       (closed = Roles /\ \A r \in Roles : step[r] = "idle")
    /\ rogueState \in {"idle", "done"}
    /\ UNCHANGED vars

Next ==
    \/ Handshake \/ CloseSession \/ RogueAttempt \/ Timeout \/ Done
    \/ \E r \in Roles :
          \/ Reserve(r) \/ UpdateMax(r) \/ SealData(r) \/ Close(r)
          \/ \E p \in wire : Receive(r, p)

UniqueKeyNonce == Cardinality({<<p.key, p.pn>> : p \in wire}) = seals

Handoff ==
    /\ (bootDone => Installed("S"))
    /\ (seen["S"] # {} => bootDone)
    /\ \A r \in Roles :
        /\ (issued[r] > 0 \/ r \in closed => Installed(r))
        /\ (r = "S" /\ issued[r] > 0 => seen[r] # {})
        /\ high[r] >= (IF step[r] = "reserved" THEN issued[r] - 1 ELSE issued[r])

Conn1Holds == phase = "preattach" \/ (phase \in {"registered", "fast"} /\ "S" \notin closed)
Conn2Holds == rogueState = "own_same"

TableIntegrity ==
    /\ ~(Conn1Holds /\ Conn2Holds)
    /\ (Conn1Holds <=> table = "conn1")
    /\ (Conn2Holds <=> table = "conn2")
    /\ ((~Conn1Holds /\ ~Conn2Holds) <=> table = "none")

Binding ==
    \A r \in Roles, p \in wire :
        /\ p.dcid = CID(Peer(p.src))
        /\ Opens(r, p) <=>
            (Ready(r) /\ p.conn = 1 /\ p.src = Peer(r) /\ p.kind # "boot")

DispatchOnce ==
    \A r \in Roles :
        LET d == delivered[r]
            numbers == {d[j] : j \in DOMAIN d}
        IN /\ Cardinality(numbers) = Len(d)
           /\ numbers \subseteq 1..DataLimit
           /\ \A n \in numbers : Packet(1, Peer(r), "data", StartPN + n) \in wire

Success ==
    /\ closed = Roles
    /\ \A r \in Roles : Len(delivered[r]) = DataLimit
    /\ DataLimit = 1 \/ (\E r \in Roles : Head(delivered[r]) # 1)

CloseBeforeUpdate ==
    \E r \in closed :
        /\ step[r] = "idle" /\ issued[r] > 0
        /\ high[r] + 1 = CloseStep + issued[r]

Observe ==
    /\ (Success => TLCSet(1, TRUE))
    /\ (CloseBeforeUpdate => TLCSet(2, TRUE))

Covered ==
    \A i \in 1..7 :
        LET workers == TLCGet("all")[i]
        IN \E w \in DOMAIN workers : workers[w]

=============================================================================

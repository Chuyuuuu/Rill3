----------------------------- MODULE KeyPhase -----------------------------
EXTENDS Naturals, FiniteSets, Sequences, TLC

\* Fast1RTT 切换后，单方向、串行处理非空 DATAGRAM。数组下标是减去
\* startPN 的包号。只保留各代的代表包，更新点不模拟实际字节配额。
\* 假定包号正确还原，密钥派生成功，只有同代密钥能打开该代的数据包。
CONSTANT PacketLimit
ASSUME PacketLimit \in 4..63
VARIABLES sent, current, prevMax, largest, seen, delivered
rx == <<current, prevMax, largest, seen, delivered>>

Init ==
    /\ \A i \in 1..6 : TLCSet(i, FALSE)
    /\ sent = <<>>
    /\ current = 0
    /\ prevMax = 0
    /\ largest = 0
    /\ seen = {}
    /\ delivered = <<>>

\* 第一包从 0 代开始。任意两次发送之间可更换一代，最多更新两次。
Send ==
    /\ Len(sent) < PacketLimit
    /\ LET g == IF sent = <<>> THEN 0 ELSE sent[Len(sent)]
       IN \E k \in (IF sent = <<>> \/ g = 2 THEN {g} ELSE {g, g + 1}) :
           sent' = Append(sent, k)
    /\ UNCHANGED rx

\* 线路只携带代号的最低位。接收者按此位与包号选择候选密钥，
\* 仅在理想化的 Open 成功判定中使用发送端记录的真实代号。
Opens(p, key) == sent[p] = key
Select(p) ==
    IF sent[p] % 2 = current % 2 THEN current
    ELSE IF current > 0 /\ p <= prevMax /\ Opens(p, current - 1)
         THEN current - 1
         ELSE current + 1

Receive(p) ==
    /\ UNCHANGED sent
    /\ LET key == Select(p)
       IN IF Opens(p, key)
          THEN /\ IF key > current
                   THEN /\ current' = key
                        /\ prevMax' = largest
                   ELSE UNCHANGED <<current, prevMax>>
               /\ largest' = IF p > largest THEN p ELSE largest
               /\ IF p \in seen
                   THEN /\ TLCSet(3, TRUE)
                        /\ UNCHANGED <<seen, delivered>>
                   ELSE /\ (key < current => TLCSet(2, TRUE))
                        /\ seen' = seen \cup {p}
                        /\ delivered' = Append(delivered, p)
          ELSE /\ (sent[p] + 1 = current /\ p > prevMax => TLCSet(4, TRUE))
               /\ (sent[p] + 2 = current => TLCSet(5, TRUE))
               /\ (sent[p] = current + 2 => TLCSet(6, TRUE))
               /\ UNCHANGED rx

Next == Send \/ \E p \in DOMAIN sent : Receive(p)

\* 从实际分发历史独立重建最高包号、当前代及升代前的包号上界。
MaxOrZero(s) == CHOOSE n \in s \cup {0} : \A m \in s : m <= n
HistoryAgreement ==
    LET packets == {delivered[i] : i \in DOMAIN delivered}
    IN /\ packets \subseteq DOMAIN sent
       /\ Cardinality(packets) = Len(delivered)
       /\ packets = seen
       /\ largest = MaxOrZero(packets)
       /\ current = MaxOrZero({sent[p] : p \in packets})
       /\ prevMax = MaxOrZero({p \in packets : sent[p] < current})

\* 分发的首包至多为第 1 代，此后新一代必须有紧邻的前一代支撑。
NoSkippedUpdate ==
    \A i \in DOMAIN delivered :
        LET before == MaxOrZero({sent[delivered[j]] : j \in 1..(i - 1)})
            g == sent[delivered[i]]
        IN /\ g <= before + 1
           /\ before <= g + 1

Observe == (current = 2 /\ Len(delivered) = PacketLimit) => TLCSet(1, TRUE)
Covered ==
    \A i \in 1..6 :
        LET workers == TLCGet("all")[i]
        IN \E w \in DOMAIN workers : workers[w]

=============================================================================

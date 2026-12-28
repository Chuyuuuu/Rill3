---------------------------- MODULE ReplayWindow ----------------------------
EXTENDS Naturals, TLC

\* 单个 Session 的接收窗口。序号不回绕，参考规范使用数学整数。
\* WordBits 是字宽，WindowWords 是数值窗口的字数；Go 中分别为 64 和 256。
\* 窗口两端可能各占一个不完整的字，因此环多保留一个边界字。
CONSTANTS WordBits, WindowWords, MaxSeq
VARIABLES top, seen, history

Window == WordBits * WindowWords
Inputs == 0..MaxSeq
Words == WindowWords + 1
Slots == 0..(Words - 1)
Empty == [i \in Slots |-> {}]

ASSUME /\ WordBits >= 2 /\ WindowWords >= 2 /\ MaxSeq >= 2 * Window

Init ==
    /\ top = 0
    /\ seen = Empty
    /\ history = {}
    /\ \A i \in 1..4 : TLCSet(i, FALSE)

\* ReplayFilter.Accept 的整字清零循环。每个字用置位下标集合表示。
Prepare(n) ==
    IF n <= top THEN seen
    ELSE IF n - top >= Window THEN Empty
    ELSE [i \in Slots |->
            IF \E w \in ((top \div WordBits) + 1)..(n \div WordBits) :
                   w % Words = i
            THEN {} ELSE seen[i]]

Rejected == [ok |-> FALSE, high |-> top, bits |-> seen]

Expired(n) == n <= top /\ top - n >= Window

Accept(n) ==
    IF n = 0 \/ Expired(n) THEN Rejected
    ELSE LET ready == Prepare(n)
             i == (n \div WordBits) % Words
             b == n % WordBits
         IN [ok   |-> b \notin ready[i],
             high |-> IF n > top THEN n ELSE top,
             bits |-> [ready EXCEPT ![i] = @ \cup {b}]]

\* 跨字增量清零后复用一圈前已置位的同一槽、同一位，排除整环清空路径。
ReusedBit(n) ==
    /\ n > top /\ n - top < Window
    /\ n \div WordBits > top \div WordBits
    /\ n >= Words * WordBits /\ n - Words * WordBits \in history
    /\ n % WordBits \in seen[(n \div WordBits) % Words]

\* 最老的部分字内，既要能乱序接收新值，也要能识别重复值。
Observe(n, r) ==
    LET boundary == n + Window > top /\ n \div WordBits + WindowWords = top \div WordBits
    IN /\ ((ReusedBit(n) /\ r.ok) => TLCSet(1, TRUE))
       /\ ((boundary /\ n < top /\ r.ok) => TLCSet(2, TRUE))
       /\ ((boundary /\ n \in history /\ ~r.ok) => TLCSet(3, TRUE))
       /\ ((n > 0 /\ n \notin history /\ n + Window = top /\ ~r.ok) => TLCSet(4, TRUE))

Witnesses ==
    \A i \in 1..4 :
       LET workers == TLCGet("all")[i]
       IN \E w \in DOMAIN workers : workers[w]

\* joinReplayMu 将并发调用串行化。拒绝也执行一次完整的状态转移。
Next ==
    \E n \in Inputs :
        LET r == Accept(n)
        IN /\ Observe(n, r)
           /\ top' = r.high
           /\ seen' = r.bits
           /\ history' = IF r.ok THEN history \cup {n} ELSE history

TypeOK ==
    /\ top \in Inputs
    /\ seen \in [Slots -> SUBSET (0..(WordBits - 1))]
    /\ history \subseteq 1..top

RejectZeroAndExpired ==
    \A n \in Inputs : (n = 0 \/ n + Window <= top) => Accept(n) = Rejected

NoRepeat ==
    \A n \in history : Accept(n) = Rejected

FreshWordAccepted ==
    \A n \in Inputs : (n \div WordBits) > (top \div WordBits) => Accept(n).ok

\* 参考规范只读完整成功历史，不用环、位图或实现的 top 计算接收条件。
Fresh(n) ==
    /\ n # 0
    /\ n \notin history
    /\ \A h \in history : h < n + Window

HistoryAgreement ==
    /\ top = 0 \/ top \in history
    /\ \A n \in Inputs : Accept(n).ok = Fresh(n)
=============================================================================

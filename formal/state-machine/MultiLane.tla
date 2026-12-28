----------------------------- MODULE MultiLane -----------------------------
EXTENDS Naturals, FiniteSets, TLC

\* 每条新连接至多提交一次已验签的 PathJoin。A、B 是不同的 Ed25519 公钥。
\* 只考虑两个已创建的会话，sid 不复用，current 表示原实例仍在会话表中。
Sessions == {1, 2}
Keys == {"A", "B"}
Owner(s) == IF s = 1 THEN "A" ELSE "B"
Rails == {"Q", "T"}
Requests == [sid : Sessions, key : Keys, seq : 0..2]

VARIABLES serverOpen, current, live, req, phase, used, openAtDecision
lifecycle == <<serverOpen, current, live>>
joins == <<req, phase, used, openAtDecision>>
vars == <<lifecycle, joins>>

Init ==
    /\ serverOpen = TRUE
    /\ current = Sessions
    /\ live = Sessions
    /\ req = [t \in Rails |-> [sid |-> 0, key |-> "", seq |-> 0]]
    /\ phase = [t \in Rails |-> "ready"]
    /\ used = [s \in Sessions |-> {}]
    /\ openAtDecision = {}
    /\ \A i \in 1..8 : TLCSet(i, FALSE)

\* 查表只取得候选实例。准入前服务端可以开始关闭，会话可先取消再异步移除。
Lookup(t) ==
    /\ phase[t] = "ready"
    /\ \E r \in Requests :
        /\ r.sid \in current
        /\ req' = [req EXCEPT ![t] = r]
    /\ phase' = [phase EXCEPT ![t] = "pending"]
    /\ UNCHANGED <<lifecycle, used, openAtDecision>>

StopServer ==
    /\ serverOpen
    /\ serverOpen' = FALSE
    /\ UNCHANGED <<current, live, joins>>

Cancel(s) ==
    /\ s \in live
    /\ live' = live \ {s}
    /\ UNCHANGED <<serverOpen, current, joins>>

Remove(s) ==
    /\ s \in current \ live
    /\ current' = current \ {s}
    /\ UNCHANGED <<serverOpen, live, joins>>

\* 在实际决策时记录场景，区分准入前拒绝与挂接失败后的重试。
ObserveDecision(t, ok) ==
    LET r == req[t]
        s == r.sid
        fresh == r.seq # 0 /\ r.seq \notin used[s]
        owner == r.key = Owner(s)
        open == serverOpen /\ s \in current /\ s \in live
    IN /\ ((open /\ ~ok /\ t = "T" /\ phase["Q"] = "failed" /\ r = req["Q"])
           => TLCSet(3, TRUE))
       /\ ((ok /\ t = "T" /\ phase["Q"] = "rejected" /\ req["Q"].key # r.key
            /\ req["Q"].sid = s /\ req["Q"].seq = r.seq) => TLCSet(4, TRUE))
       /\ ((open /\ owner /\ ~ok /\ r.seq = 0) => TLCSet(5, TRUE))
       /\ ((~serverOpen /\ s \in live /\ owner /\ fresh /\ ~ok) => TLCSet(6, TRUE))
       /\ ((serverOpen /\ s \in current \ live /\ owner /\ fresh /\ ~ok) => TLCSet(7, TRUE))
       /\ ((serverOpen /\ s \notin current /\ owner /\ fresh /\ ~ok) => TLCSet(8, TRUE))

\* 复查表项、存活状态、公钥及序号和消费序号共享一个准入点。
\* 正序号 1、2 同属第一个字，跨字行为另见 ReplayWindow。
Decide(t) ==
    /\ phase[t] = "pending"
    /\ LET r == req[t]
           s == r.sid
           ok == /\ s \in current /\ r.key = Owner(s) /\ serverOpen /\ s \in live
                 /\ r.seq # 0 /\ r.seq \notin used[s]
       IN /\ phase' = [phase EXCEPT ![t] = IF ok THEN "admitted" ELSE "rejected"]
          /\ used' = IF ok THEN [used EXCEPT ![s] = @ \cup {r.seq}] ELSE used
          \* 不论准入结果如何，都独立记录决策时的存活状态。
          /\ openAtDecision' = IF serverOpen /\ s \in current /\ s \in live
                               THEN openAtDecision \cup {t} ELSE openAtDecision
          /\ ObserveDecision(t, ok)
    /\ UNCHANGED <<lifecycle, req>>

\* 准入后即使响应、挂接失败或通道退役，序号也不会退回窗口。
Finish(t) ==
    /\ phase[t] \in {"admitted", "active"}
    /\ \E next \in (IF phase[t] = "admitted" THEN {"active", "failed"} ELSE {"retired"}) :
           phase' = [phase EXCEPT ![t] = next]
    /\ UNCHANGED <<lifecycle, req, used, openAtDecision>>

Next ==
    \/ \E t \in Rails : Lookup(t) \/ Decide(t) \/ Finish(t)
    \/ StopServer
    \/ \E s \in Sessions : Cancel(s) \/ Remove(s)
    \/ /\ current = {} /\ ~serverOpen
       /\ \A t \in Rails : phase[t] \notin {"pending", "admitted", "active"}
       /\ UNCHANGED vars

Admitted == {t \in Rails : phase[t] \in {"admitted", "active", "retired", "failed"}}
For(s) == {t \in Admitted : req[t].sid = s}
Accounting ==
    /\ \A t \in Admitted : req[t] \in Requests /\ req[t].seq # 0
    /\ \A s \in Sessions : used[s] = {req[t].seq : t \in For(s)}
SingleUse ==
    \A s \in Sessions : Cardinality(used[s]) = Cardinality(For(s))
Ownership ==
    \A t \in Admitted : req[t].key = Owner(req[t].sid)
LiveAtAdmission ==
    /\ live \subseteq current
    /\ Admitted \subseteq openAtDecision

\* 反向检查：存活时拒绝创建者的非零序号，必有同会话的既有准入记录。
RejectionJustified ==
    \A t \in openAtDecision :
        LET r == req[t]
        IN (phase[t] = "rejected" /\ r.key = Owner(r.sid) /\ r.seq # 0) =>
               \E prior \in For(r.sid) : req[prior].seq = r.seq

\* 同一会话混合通道、独立会话复用同一序号。
Observe ==
    LET both == serverOpen /\ \A t \in Rails : phase[t] = "active" /\ req[t].sid \in live
    IN /\ ((both /\ req["Q"].sid = req["T"].sid) => TLCSet(1, TRUE))
       /\ ((both /\ req["Q"].sid # req["T"].sid /\ req["Q"].seq = req["T"].seq)
           => TLCSet(2, TRUE))

Covered ==
    \A i \in 1..8 :
       LET workers == TLCGet("all")[i]
       IN \E w \in DOMAIN workers : workers[w]
=============================================================================

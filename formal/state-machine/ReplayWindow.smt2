; ReplayFilter.Accept 的生产参数归纳证明。每个查询均求性质的否定，
; 自由常量代表任意输入、任意观察位置。verify.py 要求所有查询均为 unsat。
(set-logic QF_BV)
(declare-const a (_ BitVec 64))
(declare-const i (_ BitVec 64))
(declare-const j (_ BitVec 64))
(define-fun mask ((k (_ BitVec 64))) (_ BitVec 64) (bvshl (_ bv1 64) k))
(define-fun test ((v (_ BitVec 64)) (k (_ BitVec 64))) Bool
  (distinct (bvand v (mask k)) (_ bv0 64)))
(assert (and (bvult i (_ bv64 64)) (bvult j (_ bv64 64))))
(echo "bit_update")
(assert (not (and (not (test (_ bv0 64) j))
                  (= (test (bvor a (mask i)) j) (or (= i j) (test a j))))))
(check-sat)
(reset)

(set-logic QF_UFLIA)
(define-fun Max () Int 18446744073709551615)
(define-fun W () Int 16384)
(define-fun Ring () Int 257)
(define-fun uint ((v Int)) Bool (<= 0 v Max))
(define-fun word ((v Int)) Int (div v 64))
(define-fun slot ((v Int)) Int (mod (word v) Ring))
(define-fun offset ((v Int)) Int (mod v 64))
(declare-const t Int) ; top
(declare-const n Int) ; 本次输入
(declare-const x Int) ; 任意受观察序号
(assert (and (uint t) (uint n) (uint x)))

; 在 (word(t), end] 逐字清零。最后一个同槽字大于旧字 ⇔ 循环清过此槽。
(define-fun cleared ((end Int) (s Int)) Bool
  (> (- end (mod (- end s) Ring)) (word t)))
(push)
(declare-const s Int)
(declare-const w Int)
(assert (and (<= 0 s) (< s Ring) (<= (word t) w (word Max))))
(echo "clear_loop")
(assert (not (and (not (cleared (word t) s))
                  (= (cleared (+ w 1) s) (or (cleared w s) (= (mod (+ w 1) Ring) s)))
                  (uint (+ w 1)))))
(check-sat)
(pop)

; 数学整数只用于规格。实现的两处 uint64 减法均有顺序保护。
(define-fun expired () Bool (and (<= n t) (>= (- t n) W)))
(define-fun jump () Bool (and (> n t) (>= (- n t) W)))
(push)
(echo "integer_bounds")
(assert (not (and (=> (<= n t) (uint (- t n))) (=> (> n t) (uint (- n t)))
                  (<= 0 (offset n) 63) (<= 0 (slot n)) (< (slot n) Ring)
                  (= expired (>= t (+ n W))))))
(check-sat)
(pop)

; B 是永不删除的成功历史。t=0 或 t∈B，且每个历史成员都在 1..t。
; 除窗口内的正序号，还跟踪最高字内尚未到达的位，这保证同字前进时不会误拒。
(define-fun inv ((top Int) (v Int) (member Bool) (marked Bool)) Bool
  (and (=> member (<= 1 v top))
       (=> (and (> v 0) (< top (+ v W)) (<= (word v) (word top)))
           (= marked member))))
(define-fun maximum ((top Int) (member Bool)) Bool
  (and (uint top) (or (= top 0) member)))
(push)
(echo "initial")
(assert (not (and (maximum 0 false) (inv 0 x false false))))
(check-sat)
(pop)

; 归纳假设只需在 t、n、x 实例化。环中其他位不受约束。
(declare-fun B (Int) Bool)
(declare-fun bit (Int Int) Bool)
(define-fun old ((v Int)) Bool (bit (slot v) (offset v)))
(assert (maximum t (B t)))
(assert (inv t t (B t) (old t)))
(assert (inv t n (B n) (old n)))
(assert (inv t x (B x) (old x)))

; 实现先清位再测试。相等或倒退时没有清位动作。
(define-fun ready ((v Int)) Bool
  (and (old v) (not jump) (not (and (> n t) (cleared (word n) (slot v))))))
(define-fun ok () Bool (and (distinct n 0) (not expired) (not (ready n))))
(define-fun fresh () Bool (and (> n 0) (not (B n)) (< t (+ n W))))
(define-fun nextTop () Int (ite (> n t) n t))
(define-fun nextBit ((v Int)) Bool
  (or (ready v) (and ok (= (slot n) (slot v)) (= (offset n) (offset v)))))
(define-fun nextB ((v Int)) Bool (or (B v) (and fresh (= v n))))

(push)
(echo "history_agreement")
(assert (not (= ok fresh)))
(check-sat)
(pop)

(push)
(echo "reject_unchanged")
(assert (and (not ok) (not (and (= nextTop t) (= (nextBit x) (old x))))))
(check-sat)
(pop)

(push)
(echo "preserve_maximum")
(assert (not (maximum nextTop (nextB nextTop))))
(check-sat)
(pop)

(push)
(echo "preserve_history")
(assert (not (inv nextTop x (nextB x) (nextBit x))))
(check-sat)
(pop)

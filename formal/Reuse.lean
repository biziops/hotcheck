import Std

/-! The bitmap is the wire format shared with the Go planner. We deliberately
    use kernel reduction (decide) rather than native_decide in this module. -/
namespace HotCheck

structure Gates where
  trusted : Bool
  matched : Bool
  passed : Bool
  cleaned : Bool
  fresh : Bool
  notRevoked : Bool
  depsValid : Bool
  forceLive : Bool
  deriving DecidableEq, Repr

def accept (g : Gates) : Bool :=
  g.trusted && g.matched && g.passed && g.cleaned && g.fresh &&
  g.notRevoked && g.depsValid && !g.forceLive

def decode (n : Nat) : Gates :=
  ⟨n.testBit 0, n.testBit 1, n.testBit 2, n.testBit 3,
   n.testBit 4, n.testBit 5, n.testBit 6, n.testBit 7⟩

def pack (g : Gates) : Nat :=
  g.trusted.toNat + g.matched.toNat * 2 + g.passed.toNat * 4 +
  g.cleaned.toNat * 8 + g.fresh.toNat * 16 + g.notRevoked.toNat * 32 +
  g.depsValid.toNat * 64 + g.forceLive.toNat * 128

theorem roundTrip (g : Gates) : pack g < 256 ∧ decode (pack g) = g := by
  rcases g with ⟨a,b,c,d,e,f,g,h⟩
  cases a <;> cases b <;> cases c <;> cases d <;> cases e <;> cases f <;>
    cases g <;> cases h <;> decide

def cell (n : Nat) : Char := if accept (decode n) then '1' else '0'
def table : List Char := (List.range 256).map cell

theorem tableSize : table.length = 256 := by simp [table]

theorem wireCorrect (g : Gates) : table[pack g]? = some '1' ↔ accept g = true := by
  obtain ⟨hlt, hid⟩ := roundTrip g
  simp [table, List.getElem?_map, List.getElem?_range, hlt, cell, hid]

/-- Identity of an obligation, with a digest of effective contracts,
    behavior and runtime dependencies. Equality is exact, never a prefix. -/
structure Key where
  scope : String
  id : String
  digest : String
  deriving DecidableEq

structure Receipt where
  key : Key
  issued : Nat
  expires : Nat
  trusted : Bool
  passed : Bool
  cleaned : Bool

structure Task where
  key : Key
  forceLive : Bool
  notRevoked : Bool
  receipt : Option Receipt

structure Context where
  now : Nat
  ttl : Nat
  task : Nat → Option Task
  deps : Nat → List Nat

def gates (c : Context) (i : Nat) (deps : Bool) : Gates :=
  match c.task i with
  | some ⟨key, forceLive, active, some e⟩ =>
      ⟨e.trusted, decide (e.key = key), e.passed, e.cleaned,
       decide (0 < e.issued ∧ e.issued ≤ c.now ∧ c.now < e.expires ∧ c.now - e.issued < c.ttl), active, deps, forceLive⟩
  | _ => ⟨false, false, false, false, false, false, deps, true⟩

/-- This proposition deliberately does not refer to decisions or the table. -/
def Eligible (c : Context) (i : Nat) : Prop :=
  ∃ key e, c.task i = some ⟨key, false, true, some e⟩ ∧ e.trusted = true ∧ e.key = key ∧
    e.passed = true ∧ e.cleaned = true ∧ 0 < e.issued ∧ e.issued ≤ c.now ∧ c.now < e.expires ∧
    c.now - e.issued < c.ttl

theorem localCorrect (c : Context) (i : Nat) (d : Bool) :
    accept (gates c i d) = true ↔ Eligible c i ∧ d = true := by
  unfold Eligible gates
  cases c.task i with
  | none => simp [accept]
  | some t =>
    obtain ⟨k,f,r,o⟩ := t
    cases o <;> cases f <;> cases r <;> simp [accept, and_assoc]

/-- Each edge consumes fuel. Use number of tasks for a finite validated DAG.
    Missing nodes, missing evidence, exhausted fuel and cycles fail closed. -/
def skip (c : Context) : Nat → Nat → Bool
  | 0, _ => false
  | fuel + 1, i => accept (gates c i ((c.deps i).all (skip c fuel)))

theorem step (c : Context) (n i : Nat) :
    skip c (n+1) i = true ↔ Eligible c i ∧ ∀ j ∈ c.deps i, skip c n j = true := by
  simp only [skip, localCorrect, List.all_eq_true]

inductive Walk (c : Context) : Nat → Nat → Nat → Prop
  | here (i : Nat) : Walk c i i 0
  | via {i j k d : Nat} : j ∈ c.deps i → Walk c j k d → Walk c i k (d + 1)

/-- Exact characterization, including the converse. Reuse is possible whenever
    all reachable obligations hold and every dependency chain fits the bound. -/
theorem skipIff (c : Context) (n i : Nat) :
    skip c n i = true ↔ ∀ k d, Walk c i k d → Eligible c k ∧ d < n := by
  induction n generalizing i with
  | zero =>
    constructor
    · simp [skip]
    · intro h
      exact False.elim (Nat.not_lt_zero _ (h i 0 (.here i)).2)
  | succ n ih =>
    rw [step]
    constructor
    · rintro ⟨current,children⟩ k d path
      cases path with
      | here => exact ⟨current, Nat.zero_lt_succ _⟩
      | via edge rest =>
        obtain ⟨valid,lt⟩ := (ih _).mp (children _ edge) _ _ rest
        exact ⟨valid,Nat.succ_lt_succ lt⟩
    · intro h
      refine ⟨(h _ _ (.here i)).1, ?_⟩
      intro j edge
      apply (ih j).mpr
      intro k d path
      obtain ⟨valid,lt⟩ := h _ _ (.via edge path)
      exact ⟨valid,Nat.lt_of_succ_lt_succ lt⟩

/-- Relate a lookup in the generated table to the full dependency closure. -/
theorem wireIff (c : Context) (n i : Nat) :
    table[pack (gates c i ((c.deps i).all (skip c n)))]? = some '1' ↔
    ∀ k d, Walk c i k d → Eligible c k ∧ d < n + 1 := by
  rw [wireCorrect, ←skipIff, skip]

theorem transitiveInvalidation {c : Context} {i k d : Nat}
    (path : Walk c i k d) (stale : ¬Eligible c k) (n : Nat) : skip c n i = false := by
  apply Bool.eq_false_iff.mpr
  exact fun valid => stale (((skipIff c n i).mp valid k d path).1)

theorem cycleFails {c : Context} {i d : Nat} (loop : Walk c i i (d+1)) (n : Nat) :
    skip c n i = false := by
  have extend : ∀ {a b x y}, Walk c a b x → Walk c b i y → Walk c a i (y+x) := by
    intro a b x y left right
    induction left with
    | here => exact right
    | via edge _ ih => exact .via edge (ih right)
  have unbounded : ∀ m : Nat, ∃ len, Walk c i i len ∧ m ≤ len := by
    intro m
    induction m with
    | zero => exact ⟨0,.here i,Nat.le_refl _⟩
    | succ _ ih =>
      obtain ⟨len,p,h⟩ := ih
      exact ⟨_,extend loop p,by omega⟩
  obtain ⟨len,p,h⟩ := unbounded n
  apply Bool.eq_false_iff.mpr
  exact fun valid => Nat.not_lt_of_ge h (((skipIff c n i).mp valid _ _ p).2)

/-- A change can affect any number of unrelated nodes. Only the reachable
    effective gates and edges need to agree to preserve the skip decision. -/
theorem locality {a b : Context} {i : Nat}
    (same : ∀ j d, Walk a i j d → (Eligible a j ↔ Eligible b j) ∧ a.deps j = b.deps j)
    (n : Nat) : skip a n i = skip b n i := by
  induction n generalizing i with
  | zero => rfl
  | succ n ih =>
    obtain ⟨gate,edges⟩ := same i 0 (.here i)
    have congruent : ∀ j ∈ a.deps i, skip a n j = skip b n j := by
      intro j edge
      exact ih (fun k d path => same k (d+1) (.via edge path))
    apply Bool.eq_iff_iff.mpr
    rw [step,step,gate,←edges]
    exact and_congr_right fun _ => forall_congr' fun j => forall_congr' fun hj =>
      iff_of_eq (congrArg (· = true) (congruent j hj))

/-- No receipt can become eligible by increasing the local TTL after its
    signed expiry. Skipping at time t never creates a new issuance time. -/
theorem expiredAtDeadline {c : Context} {i : Nat} {key : Key} {forced active : Bool} {e : Receipt}
    (observed : c.task i = some ⟨key,forced,active,some e⟩)
    (past : e.expires ≤ c.now) : ¬Eligible c i := by
  rintro ⟨_,_,eq,_,_,_,_,_,_,lt,_⟩
  rw [observed] at eq
  cases eq
  exact Nat.not_lt_of_ge past lt

namespace Examples
private def key : Key := ⟨"customer", "check", "effective"⟩
private def valid : Receipt := ⟨key, 10, 30, true, true, true⟩
private def deps : Nat → List Nat
  | 2 => [1]
  | 1 => [0]
  | _ => []
private def graph (r : Option Receipt) (forced := false) (now := 20) (ttl := 15) (revoked := false) : Context :=
  ⟨now,ttl, fun i => some ⟨key, i == 0 && forced, !(i == 0 && revoked), if i == 0 then r else some valid⟩, deps⟩

example : skip (graph (some valid)) 3 2 = true := by decide
example : skip (graph (some valid)) 2 2 = false := by decide
example : skip (graph none) 3 2 = false := by decide
example : skip (graph none) 4 3 = true := by decide
example : skip (graph (some valid) true) 3 2 = false := by decide
example : skip (graph (some {valid with issued := 0})) 3 2 = false := by decide
example : skip (graph (some {valid with issued := 21})) 3 2 = false := by decide
example : skip (graph (some {valid with expires := 20})) 3 2 = false := by decide
example : skip (graph (some valid) false 20 10) 3 2 = false := by decide
example : skip (graph (some {valid with trusted := false})) 3 2 = false := by decide
example : skip (graph (some valid) (revoked := true)) 3 2 = false := by decide
example : skip (graph (some {valid with cleaned := false})) 3 2 = false := by decide
example : skip (graph (some {valid with passed := false})) 3 2 = false := by decide
example : skip (graph (some {valid with key := {key with scope := "other"}})) 3 2 = false := by decide
example : skip (graph (some {valid with key := {key with digest := "other"}})) 3 2 = false := by decide
example : skip {graph (some valid) with deps := fun i => [i]} 3 2 = false := by decide
end Examples

end HotCheck

def main : IO Unit := IO.print (String.mk HotCheck.table)

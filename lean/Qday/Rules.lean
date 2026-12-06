/-! Mirror of src/rules.rs. Keep the two in step: tests/lean_diff.rs runs both on 10,000+ fact sets. -/
namespace Qday

inductive Slot | onCurve | offCurve | unsignable
  deriving DecidableEq, Repr

/-- Who can sign for a control route. `unsignable` = small-order point (verify_strict rejects it). -/
inductive Addr
  | onCurve | offCurve | unsignable | absent
  | multisig (m : Nat) (slots : List Slot)
  deriving DecidableEq, Repr

inductive Facts
  | noAccount | other | tokenUnparsed
  | wallet (addr : Addr) (hasData : Bool)
  | tokenInactive (owner : Addr)
  | tokenActive (routes : List Addr)
  | mint (mintAuth freezeAuth : Addr) (permanentDelegate otherExt : Bool)
  | program (authority : Addr)   -- `absent` = upgrade authority removed
  deriving DecidableEq, Repr

inductive Planned
  | attack (route : Nat) | indirect | safe | unknown
  deriving DecidableEq, Repr

/-- Number of member slots that are on-curve keys. Slots are counted, not distinct keys. -/
def onCurveCount (l : List Slot) : Nat := (l.filter (· == Slot.onCurve)).length

/-- m = 0 is not a valid SPL multisig and is never attackable (same as rules.rs). -/
def attackable : Addr → Bool
  | .onCurve => true
  | .multisig m slots => decide (1 ≤ m) && decide (m ≤ onCurveCount slots)
  | _ => false

def firstAttackable : List Addr → Option Nat
  | [] => none
  | a :: rest => if attackable a then some 0 else (firstAttackable rest).map (· + 1)

def plan : Facts → Planned
  | .noAccount | .other | .tokenUnparsed => .unknown
  | .wallet a d =>
    if attackable a then (if d then .unknown else .attack 0)
    else match a with
      | .offCurve | .unsignable => .indirect
      | _ => .unknown
  | .tokenInactive o => if attackable o || o == .absent then .unknown else .indirect
  | .tokenActive rs =>
    match firstAttackable rs with
    | some i => .attack i
    | none => if rs.isEmpty then .unknown else .indirect
  | .mint ma fa pd ext =>
    match firstAttackable [ma, fa] with
    | some i => .attack i
    | none =>
      if pd || ext then .unknown
      else if ma != .absent || fa != .absent then .indirect
      else .safe
  | .program a =>
    if a == .absent then .safe else if attackable a then .attack 0 else .indirect

/-- The control routes the verdict is about (what the README calls "any route"). -/
def routes : Facts → List Addr
  | .wallet a _ => [a]
  | .tokenInactive o => [o]
  | .tokenActive rs => rs
  | .mint ma fa _ _ => [ma, fa]
  | .program a => [a]
  | _ => []

end Qday

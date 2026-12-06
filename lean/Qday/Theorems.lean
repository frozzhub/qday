import Qday.Rules
namespace Qday

theorem firstAttackable_some (l : List Addr) (i : Nat) (h : firstAttackable l = some i) :
    ∃ a, l[i]? = some a ∧ attackable a = true := by
  induction l generalizing i with
  | nil => simp [firstAttackable] at h
  | cons a rest ih =>
    simp only [firstAttackable] at h
    split at h
    · simp at h; subst h; simp_all
    · simp at h
      obtain ⟨j, hj, rfl⟩ := h
      obtain ⟨b, hb, hab⟩ := ih j hj
      exact ⟨b, by simpa using hb, hab⟩

theorem firstAttackable_none (l : List Addr) (h : firstAttackable l = none) :
    ∀ a ∈ l, attackable a = false := by
  induction l with
  | nil => simp
  | cons a rest ih =>
    simp only [firstAttackable] at h
    split at h
    · simp at h
    · intro b hb
      simp at h
      rcases List.mem_cons.1 hb with rfl | hb
      · simp_all
      · exact ih h b hb

/-- A multisig is attackable iff its on-curve slot count is at least m, with m ≥ 1. -/
theorem multisig_attackable_iff (m : Nat) (slots : List Slot) :
    attackable (.multisig m slots) = true ↔ 1 ≤ m ∧ m ≤ onCurveCount slots := by
  simp [attackable]

/-- A multisig with fewer than m on-curve slots cannot be attacked, however many members it has. -/
theorem multisig_below_threshold (m : Nat) (slots : List Slot) (h : onCurveCount slots < m) :
    attackable (.multisig m slots) = false := by
  simp [attackable]; omega

/-- m = 0 is never attackable. -/
theorem multisig_zero (slots : List Slot) : attackable (.multisig 0 slots) = false := by
  simp [attackable]

/-- Off-curve, unsignable and absent routes are never attackable. -/
theorem dead_never_attackable (a : Addr) (h : a = .offCurve ∨ a = .unsignable ∨ a = .absent) :
    attackable a = false := by
  rcases h with rfl | rfl | rfl <;> rfl

/-- A multisig whose slots are all off-curve or unsignable is never attackable. -/
theorem multisig_dead_slots (m : Nat) (slots : List Slot) (h : ∀ s ∈ slots, s ≠ Slot.onCurve) :
    attackable (.multisig m slots) = false := by
  have : onCurveCount slots = 0 := by
    unfold onCurveCount
    rw [List.length_eq_zero_iff, List.filter_eq_nil_iff]
    intro s hs; simpa using h s hs
  simp [attackable, this]; omega

/-- Attack(i) is only returned when route i is attackable: off-curve and unsignable addresses
never give Attack. -/
theorem attack_implies_attackable_route (f : Facts) (i : Nat) (h : plan f = .attack i) :
    ∃ a, (routes f)[i]? = some a ∧ attackable a = true := by
  cases f with
  | noAccount | other | tokenUnparsed => simp [plan] at h
  | wallet a d =>
    simp only [plan] at h
    split at h
    · rename_i ha; split at h <;> simp at h; subst h; simp [routes, ha]
    · split at h <;> simp at h
  | tokenInactive o => simp only [plan] at h; split at h <;> simp at h
  | tokenActive rs =>
    simp only [plan] at h
    split at h
    · rename_i j hj; simp at h; subst h; exact firstAttackable_some rs j hj
    · split at h <;> simp at h
  | mint ma fa pd ext =>
    simp only [plan] at h
    split at h
    · rename_i j hj; simp at h; subst h; exact firstAttackable_some [ma, fa] j hj
    · split at h <;> (try split at h) <;> simp at h
  | program a =>
    simp only [plan] at h
    split at h
    · simp at h
    · split at h
      · rename_i _ ha; simp at h; subst h; simp [routes, ha]
      · simp at h

/-- SAFE or INDIRECT is never returned when any route is an on-curve key, or a multisig whose
on-curve slots are at least m (m ≥ 1). -/
theorem no_safe_or_indirect_when_attackable (f : Facts)
    (h : ∃ a ∈ routes f, attackable a = true) : plan f ≠ .safe ∧ plan f ≠ .indirect := by
  obtain ⟨a, ha, hat⟩ := h
  cases f with
  | noAccount | other | tokenUnparsed => simp [routes] at ha
  | wallet w d =>
    simp [routes] at ha; subst ha
    simp [plan, hat]; split <;> simp
  | tokenInactive o =>
    simp [routes] at ha; subst ha; simp [plan, hat]
  | tokenActive rs =>
    simp only [routes] at ha
    have : firstAttackable rs ≠ none := fun hn => by
      have := firstAttackable_none rs hn a ha; simp_all
    cases hf : firstAttackable rs with
    | none => exact absurd hf this
    | some i => simp [plan, hf]
  | mint ma fa pd ext =>
    simp only [routes, List.mem_cons, List.not_mem_nil, or_false] at ha
    have : firstAttackable [ma, fa] ≠ none := fun hn => by
      have := firstAttackable_none [ma, fa] hn a (by simpa using ha); simp_all
    cases hf : firstAttackable [ma, fa] with
    | none => exact absurd hf this
    | some i => simp [plan, hf]
  | program p =>
    simp [routes] at ha; subst ha
    have : (a == Addr.absent) = false := by
      cases a <;> simp_all [attackable]
    simp [plan, this, hat]

/-- SAFE only for a mint with no authorities and no extensions, or a program with its upgrade
authority removed. -/
theorem safe_iff (f : Facts) :
    plan f = .safe ↔ f = .mint .absent .absent false false ∨ f = .program .absent := by
  constructor
  · intro h
    cases f with
    | noAccount | other | tokenUnparsed => simp [plan] at h
    | wallet a d => simp only [plan] at h; split at h <;> (try split at h) <;> simp at h
    | tokenInactive o => simp only [plan] at h; split at h <;> simp at h
    | tokenActive rs => simp only [plan] at h; split at h <;> (try split at h) <;> simp at h
    | mint ma fa pd ext =>
      simp only [plan] at h
      split at h
      · simp at h
      · rename_i hn
        split at h
        · simp at h
        · split at h
          · simp at h
          · rename_i h1 h2 h3
            simp at h2 h3
            simp_all
    | program a =>
      simp only [plan] at h
      split at h
      · rename_i ha; simp at ha; simp [ha]
      · split at h <;> simp at h
  · rintro (rfl | rfl) <;> rfl

/-- Every fact the rule cannot classify gives UNKNOWN, never a safe verdict. -/
theorem unclassified_is_unknown : plan .noAccount = .unknown ∧ plan .other = .unknown ∧ plan .tokenUnparsed = .unknown :=
  ⟨rfl, rfl, rfl⟩

#print axioms firstAttackable_some
#print axioms multisig_attackable_iff
#print axioms multisig_below_threshold
#print axioms multisig_zero
#print axioms dead_never_attackable
#print axioms multisig_dead_slots
#print axioms attack_implies_attackable_route
#print axioms no_safe_or_indirect_when_attackable
#print axioms safe_iff
#print axioms unclassified_is_unknown

end Qday

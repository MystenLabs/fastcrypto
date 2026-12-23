-- THIS FILE IS AI-ONLY
import fndsa512_verify.Proofs.Poly

/-!
The NTT and the inverse NTT of `fn_dsa_comm::mq` do not panic, and keep the coefficients in the
range `1..=q`.
-/

open Aeneas Aeneas.Std Result
open fastcrypto_pq fastcrypto_pq.fn_dsa_comm.mq

namespace FNDSA512VerifyProofs

/-- A slice of length `L` whose first `N` coefficients are in the range `1..=q`. -/
def Good (N L : ℕ) (a : Slice U16) : Prop :=
  a.length = L ∧ ∀ j < N, InRange16 a.val[j]!

theorem Good.set {N L : ℕ} {a a' : Slice U16} {k : ℕ} {v : U16} (h : Good N L a)
    (hk : k < a.length) (hv : InRange16 v) (ha' : a'.val = a.val.set k v) : Good N L a' := by
  obtain ⟨hl, hr⟩ := h
  have hk' : k < a.val.length := hk
  refine ⟨?_, ?_⟩
  · simp only [Slice.length] at hl ⊢; rw [ha']; simpa using hl
  · intro j hj
    by_cases hjk : j = k
    · subst hjk; rw [ha', getElem!_set_eq _ _ _ hk']; exact hv
    · rw [ha', getElem!_set_ne _ _ _ _ (Ne.symm hjk)]; exact hr j hj

theorem Good.get {N L : ℕ} {a : Slice U16} {k : ℕ} (h : Good N L a) (hk : k < N)
    (hkl : k < a.length) : InRange16 a.val[k] := by
  have := h.2 k hk
  rwa [getElem!_pos a.val k hkl] at this

theorem cast32_inRange {x : U16} (h : InRange16 x) : InRange (UScalar.cast .U32 x) := by
  simp only [InRange, InRange16] at *; simpa using h

theorem cast16_inRange {x : U32} (h : InRange x) : InRange16 (UScalar.cast .U16 x) := by
  simp only [InRange, InRange16] at *
  rw [cast16_val _ (by omega)]; exact h

/-! ## `mqpoly_int_to_NTT` -/

theorem int_to_NTT_inner_spec (N L : ℕ) (iter : core.ops.range.Range Usize) (a : Slice U16)
    (ht j0 : Usize) (s : U32) (hN : N ≤ L) (hend : iter.end = ht)
    (hstart : iter.start.val ≤ ht.val) (hj0 : j0.val + 2 * ht.val ≤ N) (hs : s.val ≤ 65535)
    (ha : Good N L a) :
    mqpoly_int_to_NTT_loop0_loop0_loop0 iter a ht j0 s ⦃ r => Good N L r ⦄ := by
  unfold mqpoly_int_to_NTT_loop0_loop0_loop0
  apply loop.spec_decr_nat
    (measure := fun (x : core.ops.range.Range Usize × Slice U16) => ht.val - x.1.start.val)
    (inv := fun (x : core.ops.range.Range Usize × Slice U16) =>
      x.1.end = ht ∧ x.1.start.val ≤ ht.val ∧ Good N L x.2)
  · rintro ⟨it, a⟩ ⟨he, hst, hg⟩
    unfold mqpoly_int_to_NTT_loop0_loop0_loop0.body
    simp only at he hst hg ⊢
    let* ⟨ o, it1, ho, hend1 ⟩ ← core.iter.range.IteratorRange.next_Usize_spec
    split_ifs at ho with hlt
    · obtain ⟨rfl, hstart1⟩ := ho
      simp only
      generalize it.start = j at *
      have hlt' : j.val < ht.val := by rw [← he]; exact hlt
      have hL : a.length = L := hg.1
      step as ⟨j1, j1_post⟩
      step as ⟨j2, j2_post⟩
      have hj1 : j1.val < a.length := by omega
      have hj2 : j2.val < a.length := by omega
      step as ⟨i, i_post⟩
      step as ⟨x1, x1_post⟩
      step as ⟨i1, i1_post⟩
      step as ⟨i2, i2_post⟩
      have hx1 : InRange x1 := by
        rw [x1_post, i_post]; exact cast32_inRange (hg.get (by omega) hj1)
      have hi2 : InRange i2 := by
        rw [i2_post, i1_post]; exact cast32_inRange (hg.get (by omega) hj2)
      have hmul : i2.val * s.val ≤ 4294967295 :=
        le_trans (Nat.mul_le_mul hi2.2 hs) (by norm_num)
      step as ⟨x2, hx2⟩
      step as ⟨i3, hi3⟩
      step as ⟨i4, i4_post⟩
      step as ⟨a1, a1_post⟩
      step as ⟨i5, hi5⟩
      step as ⟨i6, i6_post⟩
      have hg1 : Good N L a1 :=
        hg.set (v := i4) hj1 (by rw [i4_post]; exact cast16_inRange hi3) (by simp [a1_post])
      have hj2' : j2.val < a1.length := by rw [hg1.1, ← hL]; exact hj2
      step as ⟨s1, s1_post⟩
      refine ⟨by rw [hend1, he], by omega, ?_, by omega⟩
      exact hg1.set (v := i6) hj2' (by rw [i6_post]; exact cast16_inRange hi5) (by simp [s1_post])
    · obtain ⟨rfl, hstart1⟩ := ho
      simp only [WP.spec_ok]
      exact hg
  · exact ⟨hend, hstart, ha⟩

theorem int_to_NTT_mid_spec (N L : ℕ) (iter : core.ops.range.Range Usize) (a : Slice U16)
    (t m ht j0 : Usize) (hN : N ≤ L) (hend : iter.end = m) (hstart : iter.start.val ≤ m.val)
    (hm : m.val ≤ 512) (hht : ht.val * 2 = t.val) (hmt : m.val * t.val = N)
    (hj0 : j0.val = iter.start.val * t.val) (ha : Good N L a) :
    mqpoly_int_to_NTT_loop0_loop0 iter a t m ht j0 ⦃ r => Good N L r ⦄ := by
  unfold mqpoly_int_to_NTT_loop0_loop0
  apply loop.spec_decr_nat
    (measure := fun (x : core.ops.range.Range Usize × Slice U16 × Usize) =>
      m.val - x.1.start.val)
    (inv := fun (x : core.ops.range.Range Usize × Slice U16 × Usize) =>
      x.1.end = m ∧ x.1.start.val ≤ m.val ∧ x.2.2.val = x.1.start.val * t.val ∧ Good N L x.2.1)
  · rintro ⟨it, a, j0⟩ ⟨he, hst, hj, hg⟩
    unfold mqpoly_int_to_NTT_loop0_loop0.body
    simp only at he hst hj hg ⊢
    let* ⟨ o, it1, ho, hend1 ⟩ ← core.iter.range.IteratorRange.next_Usize_spec
    split_ifs at ho with hlt
    · obtain ⟨rfl, hstart1⟩ := ho
      simp only
      generalize it.start = i at *
      have hlt' : i.val < m.val := by rw [← he]; exact hlt
      have hL : a.length = L := hg.1
      have hnext : (i.val + 1) * t.val ≤ N := by
        rw [← hmt]; exact Nat.mul_le_mul_right _ (by omega)
      have hnext' : (i.val + 1) * t.val = i.val * t.val + t.val := by ring
      step as ⟨i1, i1_post⟩
      have hi1 : i1.val < GM.length := by simp; omega
      step as ⟨i2, i2_post⟩
      step as ⟨s, s_post⟩
      have hs : s.val ≤ 65535 := by
        have : s.val = i2.val := by simp [s_post]
        have := i2.hBounds
        scalar_tac
      have hjj : j0.val + 2 * ht.val ≤ N := by omega
      let* ⟨a1, hg1⟩ ← int_to_NTT_inner_spec N L
      have hlen : a1.length = L := hg1.1
      have : a.length ≤ Usize.max := by scalar_tac
      step as ⟨j01, j01_post⟩
      refine ⟨by rw [hend1, he], by omega, ?_, hg1, by omega⟩
      rw [hstart1, j01_post, hj]; ring
    · obtain ⟨rfl, hstart1⟩ := ho
      simp only [WP.spec_ok]
      exact hg
  · exact ⟨hend, hstart, hj0, ha⟩

theorem int_to_NTT_outer_spec (N L : ℕ) (logn : U32) (iter : core.ops.range.Range U32)
    (a : Slice U16) (t : Usize) (hN : N ≤ L) (hlogn : logn.val ≤ 10) (hNn : N = 2 ^ logn.val)
    (hend : iter.end = logn) (hstart : iter.start.val ≤ logn.val)
    (ht0 : t.val = 2 ^ (logn.val - iter.start.val)) (ha : Good N L a) :
    mqpoly_int_to_NTT_loop0 iter a t ⦃ r => Good N L r ⦄ := by
  unfold mqpoly_int_to_NTT_loop0
  apply loop.spec_decr_nat
    (measure := fun (x : core.ops.range.Range U32 × Slice U16 × Usize) =>
      logn.val - x.1.start.val)
    (inv := fun (x : core.ops.range.Range U32 × Slice U16 × Usize) =>
      x.1.end = logn ∧ x.1.start.val ≤ logn.val ∧
      x.2.2.val = 2 ^ (logn.val - x.1.start.val) ∧ Good N L x.2.1)
  · rintro ⟨it, a, t⟩ ⟨he, hst, htv, hg⟩
    unfold mqpoly_int_to_NTT_loop0.body
    simp only at he hst htv hg ⊢
    let* ⟨ o, it1, ho, hend1 ⟩ ← core.iter.range.IteratorRange.next_U32_spec
    split_ifs at ho with hlt
    · obtain ⟨rfl, hstart1⟩ := ho
      simp only
      generalize it.start = lm at *
      have hlt' : lm.val < logn.val := by rw [← he]; exact hlt
      have hlm : lm.val ≤ 10 := by omega
      step as ⟨m, m_post⟩
      step as ⟨ht, ht_post⟩
      case hy => cases System.Platform.numBits_eq <;> simp [*]
      have hsplit : logn.val - lm.val = (logn.val - (lm.val + 1)) + 1 := by omega
      have htv' : t.val = 2 ^ (logn.val - (lm.val + 1)) * 2 := by
        rw [htv, hsplit, pow_succ]
      have hhalf : ht.val = 2 ^ (logn.val - (lm.val + 1)) := by
        rw [ht_post, htv', Nat.shiftRight_eq_div_pow]; simp
      have hm512 : m.val ≤ 512 := by
        rw [m_post]; exact le_trans (Nat.pow_le_pow_right (by norm_num) (by omega : lm.val ≤ 9))
          (by norm_num)
      have hmt : m.val * t.val = N := by
        rw [m_post, htv, ← pow_add, hNn]; congr 1; omega
      have hht : ht.val * 2 = t.val := by rw [hhalf, htv']
      let* ⟨a1, hg1⟩ ← int_to_NTT_mid_spec N L
      exact ⟨by rw [hend1, he], by omega, by rw [hstart1]; exact hhalf, hg1, by omega⟩
    · obtain ⟨rfl, hstart1⟩ := ho
      simp only [WP.spec_ok]
      exact hg
  · exact ⟨hend, hstart, ht0, ha⟩

theorem mqpoly_int_to_NTT_spec (logn : U32) (a : Slice U16) (hlogn : logn.val ≤ 10)
    (hlen : 2 ^ logn.val ≤ a.length) (ha : ∀ j < 2 ^ logn.val, InRange16 a.val[j]!) :
    mqpoly_int_to_NTT logn a ⦃ r =>
      r.length = a.length ∧ ∀ j < 2 ^ logn.val, InRange16 r.val[j]! ⦄ := by
  unfold mqpoly_int_to_NTT
  split_ifs with h0
  · rw [WP.spec_ok]; exact ⟨rfl, ha⟩
  · step as ⟨t, ht⟩
    have hg : Good (2 ^ logn.val) a.length a := ⟨rfl, ha⟩
    exact int_to_NTT_outer_spec (2 ^ logn.val) a.length logn ⟨0#u32, logn⟩ a t hlen hlogn rfl
      rfl (by simp) (by simpa using ht) hg

/-! ## `mqpoly_NTT_to_int` -/

theorem NTT_to_int_inner_spec (hneg : WrappingNegSpec) (N L : ℕ)
    (iter : core.ops.range.Range Usize) (a : Slice U16) (t j0 : Usize) (s : U32) (hN : N ≤ L)
    (hend : iter.end = t) (hstart : iter.start.val ≤ t.val) (hj0 : j0.val + 2 * t.val ≤ N)
    (hs : s.val ≤ 65535) (ha : Good N L a) :
    mqpoly_NTT_to_int_loop0_loop0_loop0 iter a t j0 s ⦃ r => Good N L r ⦄ := by
  unfold mqpoly_NTT_to_int_loop0_loop0_loop0
  apply loop.spec_decr_nat
    (measure := fun (x : core.ops.range.Range Usize × Slice U16) => t.val - x.1.start.val)
    (inv := fun (x : core.ops.range.Range Usize × Slice U16) =>
      x.1.end = t ∧ x.1.start.val ≤ t.val ∧ Good N L x.2)
  · rintro ⟨it, a⟩ ⟨he, hst, hg⟩
    unfold mqpoly_NTT_to_int_loop0_loop0_loop0.body
    simp only at he hst hg ⊢
    let* ⟨ o, it1, ho, hend1 ⟩ ← core.iter.range.IteratorRange.next_Usize_spec
    split_ifs at ho with hlt
    · obtain ⟨rfl, hstart1⟩ := ho
      simp only
      generalize it.start = j at *
      have hlt' : j.val < t.val := by rw [← he]; exact hlt
      have hL : a.length = L := hg.1
      step as ⟨j1, j1_post⟩
      step as ⟨j2, j2_post⟩
      have hj1 : j1.val < a.length := by omega
      have hj2 : j2.val < a.length := by omega
      step as ⟨i, i_post⟩
      step as ⟨x1, x1_post⟩
      step as ⟨i1, i1_post⟩
      step as ⟨x2, x2_post⟩
      have hx1 : InRange x1 := by
        rw [x1_post, i_post]; exact cast32_inRange (hg.get (by omega) hj1)
      have hx2 : InRange x2 := by
        rw [x2_post, i1_post]; exact cast32_inRange (hg.get (by omega) hj2)
      step as ⟨i2, hi2⟩
      let* ⟨i3, hi3⟩ ← mq_half_spec hneg
      step as ⟨i4, i4_post⟩
      step as ⟨a1, a1_post⟩
      step as ⟨i5, hi5⟩
      have hmul : i5.val * s.val ≤ 4294967295 :=
        le_trans (Nat.mul_le_mul hi5.2 hs) (by norm_num)
      step as ⟨i6, hi6⟩
      step as ⟨i7, i7_post⟩
      have hg1 : Good N L a1 :=
        hg.set (v := i4) hj1 (by rw [i4_post]; exact cast16_inRange hi3) (by simp [a1_post])
      have hj2' : j2.val < a1.length := by rw [hg1.1, ← hL]; exact hj2
      step as ⟨s1, s1_post⟩
      refine ⟨by rw [hend1, he], by omega, ?_, by omega⟩
      exact hg1.set (v := i7) hj2' (by rw [i7_post]; exact cast16_inRange hi6) (by simp [s1_post])
    · obtain ⟨rfl, hstart1⟩ := ho
      simp only [WP.spec_ok]
      exact hg
  · exact ⟨hend, hstart, ha⟩

theorem NTT_to_int_mid_spec (hneg : WrappingNegSpec) (N L : ℕ)
    (iter : core.ops.range.Range Usize) (a : Slice U16) (t hm dt j0 : Usize) (hN : N ≤ L)
    (hend : iter.end = hm) (hstart : iter.start.val ≤ hm.val) (hhm : hm.val ≤ 512)
    (hdt : dt.val = 2 * t.val) (hmt : hm.val * dt.val = N)
    (hj0 : j0.val = iter.start.val * dt.val) (ha : Good N L a) :
    mqpoly_NTT_to_int_loop0_loop0 iter a t hm dt j0 ⦃ r => Good N L r ⦄ := by
  unfold mqpoly_NTT_to_int_loop0_loop0
  apply loop.spec_decr_nat
    (measure := fun (x : core.ops.range.Range Usize × Slice U16 × Usize) =>
      hm.val - x.1.start.val)
    (inv := fun (x : core.ops.range.Range Usize × Slice U16 × Usize) =>
      x.1.end = hm ∧ x.1.start.val ≤ hm.val ∧ x.2.2.val = x.1.start.val * dt.val ∧
      Good N L x.2.1)
  · rintro ⟨it, a, j0⟩ ⟨he, hst, hj, hg⟩
    unfold mqpoly_NTT_to_int_loop0_loop0.body
    simp only at he hst hj hg ⊢
    let* ⟨ o, it1, ho, hend1 ⟩ ← core.iter.range.IteratorRange.next_Usize_spec
    split_ifs at ho with hlt
    · obtain ⟨rfl, hstart1⟩ := ho
      simp only
      generalize it.start = i at *
      have hlt' : i.val < hm.val := by rw [← he]; exact hlt
      have hL : a.length = L := hg.1
      have hnext : (i.val + 1) * dt.val ≤ N := by
        rw [← hmt]; exact Nat.mul_le_mul_right _ (by omega)
      have hnext' : (i.val + 1) * dt.val = i.val * dt.val + dt.val := by ring
      step as ⟨i1, i1_post⟩
      have hi1 : i1.val < iGM.length := by simp; omega
      step as ⟨i2, i2_post⟩
      step as ⟨s, s_post⟩
      have hs : s.val ≤ 65535 := by
        have : s.val = i2.val := by simp [s_post]
        have := i2.hBounds
        scalar_tac
      have hjj : j0.val + 2 * t.val ≤ N := by omega
      let* ⟨a1, hg1⟩ ← NTT_to_int_inner_spec hneg N L
      have hlen : a1.length = L := hg1.1
      have : a.length ≤ Usize.max := by scalar_tac
      step as ⟨j01, j01_post⟩
      refine ⟨by rw [hend1, he], by omega, ?_, hg1, by omega⟩
      rw [hstart1, j01_post, hj]; ring
    · obtain ⟨rfl, hstart1⟩ := ho
      simp only [WP.spec_ok]
      exact hg
  · exact ⟨hend, hstart, hj0, ha⟩

theorem NTT_to_int_outer_spec (hneg : WrappingNegSpec) (N L : ℕ) (logn : U32)
    (iter : core.ops.range.Range U32) (a : Slice U16) (t : Usize) (hN : N ≤ L)
    (hlogn : logn.val ≤ 10) (hNn : N = 2 ^ logn.val) (hend : iter.end = logn)
    (hstart : iter.start.val ≤ logn.val) (ht0 : t.val = 2 ^ iter.start.val) (ha : Good N L a) :
    mqpoly_NTT_to_int_loop0 iter logn a t ⦃ r => Good N L r ⦄ := by
  unfold mqpoly_NTT_to_int_loop0
  apply loop.spec_decr_nat
    (measure := fun (x : core.ops.range.Range U32 × Slice U16 × Usize) =>
      logn.val - x.1.start.val)
    (inv := fun (x : core.ops.range.Range U32 × Slice U16 × Usize) =>
      x.1.end = logn ∧ x.1.start.val ≤ logn.val ∧ x.2.2.val = 2 ^ x.1.start.val ∧
      Good N L x.2.1)
  · rintro ⟨it, a, t⟩ ⟨he, hst, htv, hg⟩
    unfold mqpoly_NTT_to_int_loop0.body
    simp only at he hst htv hg ⊢
    let* ⟨ o, it1, ho, hend1 ⟩ ← core.iter.range.IteratorRange.next_U32_spec
    split_ifs at ho with hlt
    · obtain ⟨rfl, hstart1⟩ := ho
      simp only
      generalize it.start = lm at *
      have hlt' : lm.val < logn.val := by rw [← he]; exact hlt
      step as ⟨i, i_post⟩
      step as ⟨i1, i1_post⟩
      have hi1 : i1.val ≤ 10 := by omega
      step as ⟨hm, hm_post⟩
      have ht512 : t.val ≤ 512 := by
        rw [htv]; exact le_trans (Nat.pow_le_pow_right (by norm_num) (by omega : lm.val ≤ 9))
          (by norm_num)
      step as ⟨dt, dt_post⟩
      case hy => cases System.Platform.numBits_eq <;> simp [*]
      have hdt : dt.val = 2 * t.val := by
        have : Usize.size ≥ 4294967296 := by
          simp only [Usize.size, Usize.numBits]; cases System.Platform.numBits_eq <;> simp [*]
        rw [dt_post, Nat.shiftLeft_eq, Nat.mod_eq_of_lt (by omega)]; omega
      have hhm512 : hm.val ≤ 512 := by
        rw [hm_post]; exact le_trans (Nat.pow_le_pow_right (by norm_num) (by omega : i1.val ≤ 9))
          (by norm_num)
      have hmt : hm.val * dt.val = N := by
        rw [hm_post, hdt, htv, ← pow_succ', ← pow_add, hNn]; congr 1; omega
      let* ⟨a1, hg1⟩ ← NTT_to_int_mid_spec hneg N L
      refine ⟨by rw [hend1, he], by omega, ?_, hg1, by omega⟩
      rw [hstart1, hdt, htv, pow_succ']
    · obtain ⟨rfl, hstart1⟩ := ho
      simp only [WP.spec_ok]
      exact hg
  · exact ⟨hend, hstart, ht0, ha⟩

theorem mqpoly_NTT_to_int_spec (hneg : WrappingNegSpec) (logn : U32) (a : Slice U16)
    (hlogn : logn.val ≤ 10) (hlen : 2 ^ logn.val ≤ a.length)
    (ha : ∀ j < 2 ^ logn.val, InRange16 a.val[j]!) :
    mqpoly_NTT_to_int logn a ⦃ r =>
      r.length = a.length ∧ ∀ j < 2 ^ logn.val, InRange16 r.val[j]! ⦄ := by
  unfold mqpoly_NTT_to_int
  split_ifs with h0
  · rw [WP.spec_ok]; exact ⟨rfl, ha⟩
  · have hg : Good (2 ^ logn.val) a.length a := ⟨rfl, ha⟩
    exact NTT_to_int_outer_spec hneg (2 ^ logn.val) a.length logn ⟨0#u32, logn⟩ a 1#usize hlen
      hlogn rfl rfl (by simp) (by simp) hg

end FNDSA512VerifyProofs

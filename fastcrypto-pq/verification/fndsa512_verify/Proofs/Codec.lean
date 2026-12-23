-- THIS FILE IS AI-ONLY
import fndsa512_verify.Proofs.Poly

/-!
`fn_dsa_comm::codec::modq_decode` does not panic, and the coefficients it accepts are below `q`.
-/

open Aeneas Aeneas.Std Result
open fastcrypto_pq fastcrypto_pq.fn_dsa_comm.codec

namespace FNDSA512VerifyProofs

/-- The check of `modq_decode` on four coefficients of 14 bits: bit 15 of the accumulator stays
set only if it was set and the four coefficients are below `q`. -/
private theorem ov_bv (ov x0 x1 x2 x3 : BitVec 32)
    (h : ((((ov &&& ((x0 &&& 16383#32) - 12289#32)) &&& ((x1 &&& 16383#32) - 12289#32)) &&&
      ((x2 &&& 16383#32) - 12289#32)) &&& ((x3 &&& 16383#32) - 12289#32)) &&& 32768#32 ≠ 0#32) :
    ov &&& 32768#32 ≠ 0#32 ∧ (x0 &&& 16383#32) ≤ 12288#32 ∧ (x1 &&& 16383#32) ≤ 12288#32 ∧
    (x2 &&& 16383#32) ≤ 12288#32 ∧ (x3 &&& 16383#32) ≤ 12288#32 := by
  bv_decide

/-- The conversion of a slice of `N` elements to an array of `N` elements returns `Ok`. -/
theorem try_from_shared_spec {T : Type} (N : Usize) (s : Slice T) (h : s.length = N.val) :
    core.array.TryFromSharedArraySlice.try_from N s ⦃ r => ∃ a, r = core.result.Result.Ok a ⦄ := by
  have h' : s.len = N := by scalar_tac
  simp [core.array.TryFromSharedArraySlice.try_from, h']

/-- The coefficients below `k` are below `q`. -/
def Below (k : ℕ) (h : Slice U16) : Prop := ∀ j < k, h.val[j]!.val ≤ 12288

theorem Below.set4 {k : ℕ} {h s : Slice U16} {v0 v1 v2 v3 : U16} (hb : Below k h)
    (hk : k + 4 ≤ h.length) (h0 : v0.val ≤ 12288) (h1 : v1.val ≤ 12288) (h2 : v2.val ≤ 12288)
    (h3 : v3.val ≤ 12288)
    (hs : s.val = (((h.val.set k v0).set (k + 1) v1).set (k + 2) v2).set (k + 3) v3) :
    Below (k + 4) s := by
  have hk' : k + 4 ≤ h.val.length := hk
  intro j hj
  rw [hs]
  by_cases e3 : j = k + 3
  · subst e3; rw [getElem!_set_eq _ _ _ (by simp; omega)]; exact h3
  rw [getElem!_set_ne _ _ _ _ (Ne.symm e3)]
  by_cases e2 : j = k + 2
  · subst e2; rw [getElem!_set_eq _ _ _ (by simp; omega)]; exact h2
  rw [getElem!_set_ne _ _ _ _ (Ne.symm e2)]
  by_cases e1 : j = k + 1
  · subst e1; rw [getElem!_set_eq _ _ _ (by simp; omega)]; exact h1
  rw [getElem!_set_ne _ _ _ _ (Ne.symm e1)]
  by_cases e0 : j = k
  · subst e0; rw [getElem!_set_eq _ _ _ (by omega)]; exact h0
  rw [getElem!_set_ne _ _ _ _ (Ne.symm e0)]
  exact hb j (by omega)

theorem ov_step {ov ov4 h0 h1 h2 h3 x0 x1 x2 x3 : U32}
    (e0 : h0.bv = x0.bv &&& 16383#32) (e1 : h1.bv = x1.bv &&& 16383#32)
    (e2 : h2.bv = x2.bv &&& 16383#32) (e3 : h3.bv = x3.bv &&& 16383#32)
    (e : ov4.bv = (((ov.bv &&& (h0.bv - 12289#32)) &&& (h1.bv - 12289#32)) &&&
      (h2.bv - 12289#32)) &&& (h3.bv - 12289#32))
    (hnz : ov4.bv &&& 32768#32 ≠ 0#32) :
    ov.bv &&& 32768#32 ≠ 0#32 ∧ (UScalar.cast .U16 h0).val ≤ 12288 ∧
    (UScalar.cast .U16 h1).val ≤ 12288 ∧ (UScalar.cast .U16 h2).val ≤ 12288 ∧
    (UScalar.cast .U16 h3).val ≤ 12288 := by
  rw [e, e0, e1, e2, e3] at hnz
  obtain ⟨a, b0, b1, b2, b3⟩ := ov_bv _ _ _ _ _ hnz
  rw [← e0] at b0; rw [← e1] at b1; rw [← e2] at b2; rw [← e3] at b3
  have c0 := val_le_of_bv_le b0
  have c1 := val_le_of_bv_le b1
  have c2 := val_le_of_bv_le b2
  have c3 := val_le_of_bv_le b3
  simp at c0 c1 c2 c3
  refine ⟨a, ?_, ?_, ?_, ?_⟩ <;> rwa [cast16_val _ (by omega)]

theorem modq_decode_loop_spec (d : Slice U8) (iter : core.ops.range.Range Usize) (h : Slice U16)
    (ov : U32) (n : ℕ) (hn : h.length = n) (hn' : n ≤ 1024)
    (hend : 4 * iter.end.val + 4 ≤ n) (hd : 7 * iter.end.val + 7 ≤ d.length)
    (hstart : iter.start.val ≤ iter.end.val)
    (hinv : ov.bv &&& 32768#32 ≠ 0#32 → Below (4 * iter.start.val) h) :
    modq_decode_loop iter d h ov ⦃ r =>
      r.1.length = n ∧ (r.2.bv &&& 32768#32 ≠ 0#32 → Below (4 * iter.end.val) r.1) ⦄ := by
  unfold modq_decode_loop
  apply loop.spec_decr_nat
    (measure := fun (x : core.ops.range.Range Usize × Slice U16 × U32) =>
      iter.end.val - x.1.start.val)
    (inv := fun (x : core.ops.range.Range Usize × Slice U16 × U32) =>
      x.1.end = iter.end ∧ x.1.start.val ≤ iter.end.val ∧ x.2.1.length = n ∧
      (x.2.2.bv &&& 32768#32 ≠ 0#32 → Below (4 * x.1.start.val) x.2.1))
  · rintro ⟨it, h, ov⟩ ⟨he, hst, hl, hb⟩
    unfold modq_decode_loop.body
    simp only at he hst hl hb ⊢
    let* ⟨ o, it1, ho, hend1 ⟩ ← core.iter.range.IteratorRange.next_Usize_spec
    split_ifs at ho with hlt
    · obtain ⟨rfl, hstart1⟩ := ho
      simp only
      generalize it.start = i at *
      have hlt' : i.val < iter.end.val := by rw [← he]; exact hlt
      step as ⟨i1, i1_post⟩
      step as ⟨i2, i2_post⟩
      step as ⟨s, s_post⟩
      have hsl : s.length = (8#usize).val := by scalar_tac
      let* ⟨r, r_post⟩ ← try_from_shared_spec
      step as ⟨a, a_post⟩
      step*
      all_goals try (simp [*]; scalar_tac)
      have hl4 : h.length = n := hl
      refine ⟨by rw [hend1, he], by omega, by simp [*], ?_, by omega⟩
      intro hnz
      obtain ⟨a0, b0, b1, b2, b3⟩ := ov_step (ov := ov) (by simpa using h0_post1)
        (by simpa using h1_post1) (by simpa using h2_post1) (by simpa using h3_post1)
        (by simp [ov4_post1, ov3_post1, ov2_post1, ov1_post1, i10_post, i11_post, i12_post,
          i13_post]) hnz
      have hk : 4 * it1.start.val = 4 * i.val + 4 := by omega
      rw [hk]
      refine (hb a0).set4 (by omega) b0 b1 b2 b3 ?_
      simp [s1_post, h6_post, h5_post, h4_post, i15_post, i17_post, i19_post, i21_post, i14_post,
        i16_post, i18_post, i20_post, i22_post]
    · obtain ⟨rfl, hstart1⟩ := ho
      simp only [WP.spec_ok]
      have : it.start.val = iter.end.val := by scalar_tac
      rw [← this]; exact ⟨hl, hb⟩
  · exact ⟨rfl, hstart, hn, hinv⟩

set_option maxHeartbeats 4000000 in
set_option maxRecDepth 100000 in
theorem modq_decode_spec (d : Slice U8) (h : Slice U16) (hlen : h.length ≤ 1024)
    (hmod : h.length % 4 = 0) :
    modq_decode d h ⦃ r =>
      r.2.length = h.length ∧ ∀ v, r.1 = some v → Below h.length r.2 ⦄ := by
  unfold modq_decode
  simp only
  step as ⟨i, i_post, i_bv⟩
  have hi : i = 0#usize := by
    have : i.val = h.len.val % 4 := by
      rw [i_post]; simp only [UScalar.val_and]
      exact Nat.and_two_pow_sub_one_eq_mod _ 2
    have : h.len.val = h.length := by simp
    scalar_tac
  subst hi
  have hlen' : h.len.val = h.length := by simp
  let* ⟨⟩ ← massert_spec
  split
  · rw [WP.spec_ok]; exact ⟨rfl, fun v _ j hj => by scalar_tac⟩
  rename_i hz
  have hbits : ((2#i32).val : ℤ) < System.Platform.numBits := by
    cases System.Platform.numBits_eq <;> simp [*]
  step as ⟨i1, i1_post⟩
  have hi1 : i1.val = h.length / 4 := by
    rw [i1_post, Nat.shiftRight_eq_div_pow, hlen']
  step as ⟨needed, needed_post⟩
  split
  · rw [WP.spec_ok]; exact ⟨rfl, fun v hv => by simp at hv⟩
  rename_i hneed
  have hdlen : d.length = 7 * (h.length / 4) := by
    have : d.length = needed.val := by simpa using hneed
    scalar_tac
  have hpos : 4 ≤ h.length := by scalar_tac
  split
  · step as ⟨i3, i3_post⟩
    have e1 : 4 * i3.val + 4 ≤ h.length := by scalar_tac
    have e2 : 7 * i3.val + 7 ≤ d.length := by scalar_tac
    let* ⟨h1, ov, hl1, hb1⟩ ← modq_decode_loop_spec d ⟨0#usize, i3⟩ h 65535#u32 h.length rfl hlen
      e1 e2 (by simp) (fun _ j hj => by simp at hj)
    step*
    case hbound => simp [h4_post]; scalar_tac
    case hbound => simp [h5_post, h4_post]; scalar_tac
    case hbound => simp [h6_post, h5_post, h4_post]; scalar_tac
    case h1 =>
      refine ⟨?_, fun v hv => by simp at hv⟩
      simp [index_mut_back_post, h6_post, h5_post, h4_post]
      exact hl1
    case h2 =>
      rename_i hne
      refine ⟨?_, fun v _ => ?_⟩
      · simp [index_mut_back_post, h6_post, h5_post, h4_post]
        exact hl1
      have hnz : ov4.bv &&& 32768#32 ≠ 0#32 := by
        intro hc
        apply hne
        rw [U32.eq_equiv_bv_eq]
        exact i56_post1.trans (by simpa using hc)
      obtain ⟨a0, b0, b1, b2, b3⟩ := ov_step (ov := ov) (by simpa using h0_post1)
        (by simpa using h11_post1) (by simpa using h2_post1) (by simpa using h3_post1)
        (by simp [ov4_post1, ov3_post1, ov2_post1, ov1_post1, i44_post, i45_post,
          i46_post, i47_post]) hnz
      have hk : h.length = (h.length - 4) + 4 := by omega
      rw [hk]
      have hbase : Below (h.length - 4) h1 := by
        have := hb1 a0
        have e : 4 * i3.val = h.length - 4 := by omega
        rwa [e] at this
      refine hbase.set4 (by omega) b0 b1 b2 b3 ?_
      have q0 : i48.val = h.length - 4 := by omega
      have q1 : i50.val = h.length - 4 + 1 := by omega
      have q2 : i52.val = h.length - 4 + 2 := by omega
      have q3 : i54.val = h.length - 4 + 3 := by omega
      simp [index_mut_back_post, h6_post, h5_post, h4_post, q0, q1, q2, q3, i49_post, i51_post,
        i53_post, i55_post]
  · rename_i hnlt
    have hlt8 : h.length < 8 := by scalar_tac
    step*
    case hbound => simp [h4_post]; scalar_tac
    case hbound => simp [h5_post, h4_post]; scalar_tac
    case hbound => simp [h6_post, h5_post, h4_post]; scalar_tac
    case h1 =>
      refine ⟨by simp [*], fun v hv => by simp at hv⟩
    case h2 =>
      rename_i hne
      refine ⟨by simp [*], fun v _ => ?_⟩
      have hnz : ov3.bv &&& 32768#32 ≠ 0#32 := by
        intro hc
        apply hne
        rw [U32.eq_equiv_bv_eq]
        exact i55_post1.trans (by simpa using hc)
      obtain ⟨a0, b0, b1, b2, b3⟩ := ov_step (ov := 65535#u32) (by simpa using h0_post1)
        (by simpa using h1_post1) (by simpa using h2_post1) (by simpa using h3_post1)
        (by simp [ov3_post1, ov2_post1, ov1_post1, ov_post1, i43_post, i44_post,
          i45_post, i46_post]) hnz
      have hk : h.length = (h.length - 4) + 4 := by omega
      rw [hk]
      have hbase : Below (h.length - 4) h := by intro j hj; omega
      refine hbase.set4 (by omega) b0 b1 b2 b3 ?_
      have q0 : i47.val = h.length - 4 := by omega
      have q1 : i49.val = h.length - 4 + 1 := by omega
      have q2 : i51.val = h.length - 4 + 2 := by omega
      have q3 : i53.val = h.length - 4 + 3 := by omega
      simp [index_mut_back_post, h6_post, h5_post, h4_post, q0, q1, q2, q3, i48_post, i50_post,
        i52_post, i54_post]

end FNDSA512VerifyProofs

-- THIS FILE IS AI-ONLY
import fndsa512_verify.Proofs.Poly

/-!
The squared norms of `fn_dsa_comm::mq` and `mqpoly_signed_to_ext` do not panic.
-/

open Aeneas Aeneas.Std Result
open fastcrypto_pq fastcrypto_pq.fn_dsa_comm.mq

namespace FNDSA512VerifyProofs

/-- A coefficient of a decoded signature: at most 840 in absolute value. -/
def Small (x : I16) : Prop := -840 ≤ x.val ∧ x.val ≤ 840

/-! ## `signed_poly_sqnorm` -/

theorem signed_poly_sqnorm_loop_spec (a : Slice I16) (iter : core.ops.range.Range Usize) (s : U32)
    (hend : iter.end.val ≤ a.length) (hend' : iter.end.val ≤ 1024)
    (hstart : iter.start.val ≤ iter.end.val)
    (ha : ∀ j < iter.end.val, Small a.val[j]!) (hs : s.val ≤ iter.start.val * 705600) :
    signed_poly_sqnorm_loop iter a s ⦃ r => r.val ≤ iter.end.val * 705600 ⦄ := by
  unfold signed_poly_sqnorm_loop
  apply loop.spec_decr_nat
    (measure := fun (x : core.ops.range.Range Usize × U32) => iter.end.val - x.1.start.val)
    (inv := fun (x : core.ops.range.Range Usize × U32) =>
      x.1.end = iter.end ∧ x.1.start.val ≤ iter.end.val ∧ x.2.val ≤ x.1.start.val * 705600)
  · rintro ⟨it, s⟩ ⟨he, hst, hsv⟩
    unfold signed_poly_sqnorm_loop.body
    simp only at he hst hsv ⊢
    let* ⟨ o, it1, ho, hend1 ⟩ ← core.iter.range.IteratorRange.next_Usize_spec
    split_ifs at ho with hlt
    · obtain ⟨rfl, hstart1⟩ := ho
      simp only
      generalize it.start = i at *
      have hlt' : i.val < iter.end.val := by rw [← he]; exact hlt
      have hi : i.val < a.length := by omega
      step as ⟨i1, i1_post⟩
      step as ⟨x, x_post⟩
      have h1 : Small i1 := by rw [i1_post, ← getElem!_pos a.val i.val hi]; exact ha _ hlt'
      simp only [Small] at h1
      have hx : x.val = i1.val := by simp [x_post]
      have hsq : 0 ≤ x.val * x.val ∧ x.val * x.val ≤ 705600 := by
        rw [hx]; constructor <;> nlinarith
      step as ⟨i2, i2_post⟩
      step as ⟨i3, i3_post⟩
      have h3 : i3.val ≤ 705600 := by
        obtain ⟨h0, h1⟩ := hsq
        rw [← i2_post] at h0 h1
        simp [i3_post, IScalar.hcast_val_eq]; omega
      step as ⟨s1, s1_post⟩
      refine ⟨by rw [hend1, he], by omega, ?_, by omega⟩
      rw [hstart1, s1_post]; omega
    · obtain ⟨rfl, hstart1⟩ := ho
      simp only [WP.spec_ok]
      have : it.start.val = iter.end.val := by scalar_tac
      rw [← this]; exact hsv
  · exact ⟨rfl, hstart, hs⟩

theorem signed_poly_sqnorm_spec (logn : U32) (a : Slice I16) (hlogn : logn.val ≤ 10)
    (hlen : 2 ^ logn.val ≤ a.length) (ha : ∀ j < 2 ^ logn.val, Small a.val[j]!) :
    signed_poly_sqnorm logn a ⦃ r => r.val ≤ 2 ^ logn.val * 705600 ⦄ := by
  unfold signed_poly_sqnorm
  step as ⟨n, hn⟩
  have h1 : 2 ^ logn.val ≤ 2 ^ 10 := Nat.pow_le_pow_right (by norm_num) hlogn
  have h := signed_poly_sqnorm_loop_spec a ⟨0#usize, n⟩ 0#u32 (by scalar_tac) (by scalar_tac)
    (by scalar_tac) (by simpa [hn] using ha) (by simp)
  simp only [hn] at h
  exact h

/-! ## `mqpoly_signed_to_ext` -/

private theorem signed_to_ext_bv (v : BitVec 16) (h1 : BitVec.sle (-840#16) v = true)
    (h2 : BitVec.sle v 840#16 = true) :
    ((v.signExtend 32 + ((v.signExtend 32 >>> 16) &&& 12289#32)).setWidth 16) ≤ 12288#16 := by
  bv_decide

theorem mqpoly_signed_to_ext_loop_spec (v : Slice I16) (d0 : Slice U16)
    (iter : core.ops.range.Range Usize) (d : Slice U16)
    (hend : iter.end.val ≤ d0.length) (hendv : iter.end.val ≤ v.length)
    (hstart : iter.start.val ≤ iter.end.val) (hv : ∀ j < iter.end.val, Small v.val[j]!)
    (hinv : MapInv d0 d iter.start.val fun _ r => r.val ≤ 12288) :
    mqpoly_signed_to_ext_loop iter v d ⦃ r =>
      MapInv d0 r iter.end.val fun _ r => r.val ≤ 12288 ⦄ := by
  unfold mqpoly_signed_to_ext_loop
  apply loop.spec_decr_nat
    (measure := fun (x : core.ops.range.Range Usize × Slice U16) => iter.end.val - x.1.start.val)
    (inv := fun (x : core.ops.range.Range Usize × Slice U16) =>
      x.1.end = iter.end ∧ x.1.start.val ≤ iter.end.val ∧
      MapInv d0 x.2 x.1.start.val fun _ r => r.val ≤ 12288)
  · rintro ⟨it, s⟩ ⟨he, hs, hm⟩
    unfold mqpoly_signed_to_ext_loop.body
    simp only at he hs hm ⊢
    let* ⟨ o, it1, ho, hend1 ⟩ ← core.iter.range.IteratorRange.next_Usize_spec
    split_ifs at ho with hlt
    · obtain ⟨rfl, hstart1⟩ := ho
      simp only
      generalize it.start = i at *
      have hlt' : i.val < iter.end.val := by rw [← he]; exact hlt
      have hi : i.val < s.length := by have := hm.1; scalar_tac
      have hiv : i.val < v.length := by omega
      step as ⟨i1, i1_post⟩
      step as ⟨i2, i2_post⟩
      step as ⟨x, x_post⟩
      step as ⟨i3, i3_post, i3_bv⟩
      step as ⟨i4, i4_post, i4_bv⟩
      step as ⟨i5, i5_post⟩
      step as ⟨i6, i6_post⟩
      step as ⟨s', s'_post⟩
      refine ⟨by rw [hend1, he], by omega, ?_, by omega⟩
      rw [hstart1]
      refine hm.step (v := i6) hi ?_ (by simp [s'_post])
      have h1 : Small i1 := by rw [i1_post, ← getElem!_pos v.val i.val hiv]; exact hv _ hlt'
      simp only [Small] at h1
      have hx : x.bv = i1.bv.signExtend 32 := by simp [x_post, i2_post]
      have h6 : i6.bv = (i1.bv.signExtend 32 + ((i1.bv.signExtend 32 >>> 16) &&& 12289#32)).setWidth 16 := by
        simp [i6_post, i5_post, i4_bv, i3_bv, hx]
      have ha : BitVec.sle (-840#16) i1.bv = true := by
        rw [BitVec.sle_iff_toInt_le]; simp; omega
      have hb : BitVec.sle i1.bv 840#16 = true := by
        rw [BitVec.sle_iff_toInt_le]; simp; omega
      have h := signed_to_ext_bv i1.bv ha hb
      rw [← h6] at h
      simpa [BitVec.le_def] using h
    · obtain ⟨rfl, hstart1⟩ := ho
      simp only [WP.spec_ok]
      have : it.start.val = iter.end.val := by scalar_tac
      rw [← this]; exact hm
  · exact ⟨rfl, hstart, hinv⟩

theorem mqpoly_signed_to_ext_spec (logn : U32) (v : Slice I16) (d : Slice U16)
    (hlogn : logn.val ≤ 10) (hlen : 2 ^ logn.val ≤ d.length) (hlenv : 2 ^ logn.val ≤ v.length)
    (hv : ∀ j < 2 ^ logn.val, Small v.val[j]!) :
    mqpoly_signed_to_ext logn v d ⦃ r => MapInv d r (2 ^ logn.val) fun _ r => r.val ≤ 12288 ⦄ := by
  unfold mqpoly_signed_to_ext
  step as ⟨n, hn⟩
  have h := mqpoly_signed_to_ext_loop_spec v d ⟨0#usize, n⟩ d (by scalar_tac) (by scalar_tac)
    (by scalar_tac) (by simpa [hn] using hv) (MapInv.init d _)
  simp only [hn] at h
  exact h

/-! ## `mqpoly_sqnorm_binf` -/

@[simp] theorem B_INF_val : fn_dsa_comm.codec.B_INF.val = 840 := by simp [fn_dsa_comm.codec.B_INF]

private theorem sqnorm_bv (x : BitVec 32) (hx : x ≤ 12288#32) :
    BitVec.sle (-6144#32) (x - (((6144#32 - x) >>> 16) &&& 12289#32)) = true ∧
    BitVec.sle (x - (((6144#32 - x) >>> 16) &&& 12289#32)) 6144#32 = true := by
  bv_decide

theorem mqpoly_sqnorm_binf_loop_spec (a : Slice U16) (iter : core.ops.range.Range Usize)
    (s sat : U32) (hend : iter.end.val ≤ a.length) (hstart : iter.start.val ≤ iter.end.val)
    (ha : ∀ j < iter.end.val, a.val[j]!.val ≤ 12288) :
    mqpoly_sqnorm_binf_loop iter a s sat ⦃ _ => True ⦄ := by
  unfold mqpoly_sqnorm_binf_loop
  apply loop.spec_decr_nat
    (measure := fun (x : core.ops.range.Range Usize × U32 × U32) =>
      iter.end.val - x.1.start.val)
    (inv := fun (x : core.ops.range.Range Usize × U32 × U32) =>
      x.1.end = iter.end ∧ x.1.start.val ≤ iter.end.val)
  · rintro ⟨it, s, sat⟩ ⟨he, hst⟩
    unfold mqpoly_sqnorm_binf_loop.body
    simp only at he hst ⊢
    let* ⟨ o, it1, ho, hend1 ⟩ ← core.iter.range.IteratorRange.next_Usize_spec
    split_ifs at ho with hlt
    · obtain ⟨rfl, hstart1⟩ := ho
      simp only
      generalize it.start = i at *
      have hlt' : i.val < iter.end.val := by rw [← he]; exact hlt
      have hi : i.val < a.length := by omega
      step as ⟨i1, i1_post⟩
      step as ⟨x, x_post⟩
      have h1 : i1.val ≤ 12288 := by rw [i1_post, ← getElem!_pos a.val i.val hi]; exact ha _ hlt'
      have hxv : x.val = i1.val := by simp [x_post]
      have hQ : 1 ≤ Q.val := by simp
      step as ⟨i2, i2_post⟩
      step as ⟨i3, i3_post, i3_bv⟩
      step as ⟨i4, i4_post⟩
      step as ⟨m, m_post, m_bv⟩
      step as ⟨i5, i5_post, i5_bv⟩
      step as ⟨i6, i6_post⟩
      step as ⟨y, y_post⟩
      have hy : -6144 ≤ y.val ∧ y.val ≤ 6144 := by
        have hi2 : i2.bv = 12288#32 := by apply BitVec.eq_of_toNat_eq; simp [i2_post]
        have hi3 : i3.bv = 6144#32 := i3_bv.trans (by rw [hi2]; decide)
        have hybv : y.bv = x.bv - (((6144#32 - x.bv) >>> 16) &&& 12289#32) := by
          simp [y_post, i6_post, i5_bv, m_bv, i4_post, hi3]
        have hxle : x.bv ≤ 12288#32 := by
          simp only [BitVec.le_def, U32.bv_toNat, BitVec.toNat_ofNat]; omega
        obtain ⟨ha', hb'⟩ := sqnorm_bv x.bv hxle
        rw [← hybv, BitVec.sle_iff_toInt_le] at ha' hb'
        simp at ha' hb'
        omega
      have hsq : -2147483648 ≤ y.val * y.val ∧ y.val * y.val ≤ 2147483647 := by
        constructor <;> nlinarith
      step*
      all_goals
        have hB := B_INF_val
        have h1 : I32.min = -2147483648 := by scalar_tac
        have h2 : I32.max = 2147483647 := by scalar_tac
        omega
    · obtain ⟨rfl, hstart1⟩ := ho
      simp [WP.spec_ok]
  · exact ⟨rfl, hstart⟩

theorem mqpoly_sqnorm_binf_spec (hneg : WrappingNegSpec) (logn : U32) (a : Slice U16)
    (hlogn : logn.val ≤ 10) (hlen : 2 ^ logn.val ≤ a.length)
    (ha : ∀ j < 2 ^ logn.val, a.val[j]!.val ≤ 12288) :
    mqpoly_sqnorm_binf logn a ⦃ _ => True ⦄ := by
  unfold mqpoly_sqnorm_binf
  step as ⟨n, hn⟩
  have h := mqpoly_sqnorm_binf_loop_spec a ⟨0#usize, n⟩ 0#u32 0#u32 (by scalar_tac)
    (by scalar_tac) (by simpa [hn] using ha)
  apply WP.spec_bind h
  rintro ⟨s, sat⟩ -
  step as ⟨i1, i1_post⟩
  obtain ⟨i2, hi2, -⟩ := hneg i1
  simp [hi2]

end FNDSA512VerifyProofs

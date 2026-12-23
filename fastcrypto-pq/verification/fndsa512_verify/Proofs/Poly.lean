-- THIS FILE IS AI-ONLY
import fndsa512_verify.Proofs.Mq

/-!
The functions of `fn_dsa_comm::mq` on polynomials do not panic.
-/

open Aeneas Aeneas.Std Result
open fastcrypto_pq fastcrypto_pq.fn_dsa_comm.mq

namespace FNDSA512VerifyProofs

theorem getElem!_set_eq {α : Type _} [Inhabited α] (l : List α) (i : ℕ) (v : α)
    (h : i < l.length) : (l.set i v)[i]! = v := by
  simp [h]

theorem getElem!_set_ne {α : Type _} [Inhabited α] (l : List α) (i j : ℕ) (v : α) (h : i ≠ j) :
    (l.set i v)[j]! = l[j]! := by
  simp [List.getElem?_set_ne h]

/-- The value that `mqpoly_ext_to_int` gives a coefficient: `q` stands for zero. -/
def extToInt (x : ℕ) : ℕ := if x = 0 then 12289 else x

private theorem ext_to_int_bv (x : BitVec 32) (hx : x ≤ 65535#32) :
    (12289#32 &&& ((x - 1#32) >>> 16)) ≤ 12289#32 ∧
    (x = 0#32 → x + (12289#32 &&& ((x - 1#32) >>> 16)) = 12289#32) ∧
    (x ≠ 0#32 → x + (12289#32 &&& ((x - 1#32) >>> 16)) = x) := by
  bv_decide

theorem mqpoly_ext_to_int_loop_spec (a0 : Slice U16) (iter : core.ops.range.Range Usize)
    (a : Slice U16) (hend : iter.end.val ≤ a0.length) (hstart : iter.start.val ≤ iter.end.val)
    (hlen : a.length = a0.length)
    (hdone : ∀ j < iter.start.val, a.val[j]!.val = extToInt a0.val[j]!.val)
    (htodo : ∀ j, iter.start.val ≤ j → a.val[j]! = a0.val[j]!) :
    mqpoly_ext_to_int_loop iter a ⦃ r =>
      r.length = a0.length ∧
      (∀ j < iter.end.val, r.val[j]!.val = extToInt a0.val[j]!.val) ∧
      ∀ j, iter.end.val ≤ j → r.val[j]! = a0.val[j]! ⦄ := by
  unfold mqpoly_ext_to_int_loop
  apply loop.spec_decr_nat
    (measure := fun (x : core.ops.range.Range Usize × Slice U16) => iter.end.val - x.1.start.val)
    (inv := fun (x : core.ops.range.Range Usize × Slice U16) =>
      x.1.end = iter.end ∧ x.1.start.val ≤ iter.end.val ∧ x.2.length = a0.length ∧
      (∀ j < x.1.start.val, x.2.val[j]!.val = extToInt a0.val[j]!.val) ∧
      ∀ j, x.1.start.val ≤ j → x.2.val[j]! = a0.val[j]!)
  · rintro ⟨it, s⟩ ⟨he, hs, hl, hd, ht⟩
    unfold mqpoly_ext_to_int_loop.body
    simp only at he hs hl hd ht ⊢
    let* ⟨ o, it1, ho, hend1 ⟩ ← core.iter.range.IteratorRange.next_Usize_spec
    split_ifs at ho with hlt
    · obtain ⟨rfl, hstart1⟩ := ho
      simp only
      generalize it.start = i at *
      have hi : i.val < s.length := by scalar_tac
      step as ⟨i1, i1_post⟩
      step as ⟨x, x_post⟩
      step as ⟨i2, i2_post⟩
      step as ⟨i3, i3_post, i3_bv⟩
      step as ⟨i4, i4_post, i4_bv⟩
      have hi1 : i1 = a0.val[i.val]! := by
        rw [i1_post, ← ht i.val (le_refl _), getElem!_pos]
      have hxv : x.val = i1.val := by simp [x_post]
      have hxle : x.bv ≤ 65535#32 := by
        have := i1.hBounds
        simp only [BitVec.le_def, U32.bv_toNat, BitVec.toNat_ofNat]; scalar_tac
      obtain ⟨h4le, h0, h1⟩ := ext_to_int_bv x.bv hxle
      have h4 : i4.bv = 12289#32 &&& ((x.bv - 1#32) >>> 16) := by
        simp [i4_bv, i3_bv, i2_post]
      have h4v : i4.val ≤ 12289 := val_le_of_bv_le (h4 ▸ h4le)
      have hmax : x.val + i4.val ≤ U32.max := by scalar_tac
      step as ⟨i5, i5_post⟩
      have h5bv : i5.bv = x.bv + (12289#32 &&& ((x.bv - 1#32) >>> 16)) := by
        apply BitVec.eq_of_toNat_eq
        rw [BitVec.toNat_add, ← h4]; simp [i5_post]; scalar_tac
      have h5 : i5.val = extToInt i1.val := by
        unfold extToInt
        split
        · rename_i hz
          have hx0 : x.bv = 0#32 := by apply BitVec.eq_of_toNat_eq; simp [hxv, hz]
          have := congrArg BitVec.toNat (h5bv.trans (h0 hx0))
          simpa using this
        · rename_i hz
          have hx0 : x.bv ≠ 0#32 := by
            intro h; apply hz; have := congrArg BitVec.toNat h; simpa [hxv] using this
          have := congrArg BitVec.toNat (h5bv.trans (h1 hx0))
          simpa [hxv] using this
      step as ⟨i6, i6_post⟩
      have h6 : i6.val = extToInt i1.val := by
        have : i5.val < 65536 := by
          have := i1.hBounds
          rw [h5]; unfold extToInt; split <;> scalar_tac
        rw [← h5]; simp [i6_post]; exact this
      step as ⟨s', s'_post⟩
      have hs' : s'.val = s.val.set i.val i6 := by simp [s'_post]
      have hi' : i.val < s.val.length := by scalar_tac
      refine ⟨by rw [hend1, he], by scalar_tac, by simp [s'_post, hl], ?_, ?_, by scalar_tac⟩
      · intro j hj
        by_cases hji : j = i.val
        · subst hji; rw [hs', getElem!_set_eq _ _ _ hi', h6, hi1]
        · rw [hs', getElem!_set_ne _ _ _ _ (Ne.symm hji)]; exact hd j (by scalar_tac)
      · intro j hj
        rw [hs', getElem!_set_ne _ _ _ _ (by scalar_tac)]; exact ht j (by scalar_tac)
    · obtain ⟨rfl, hstart1⟩ := ho
      simp only [WP.spec_ok]
      have : it.start.val = iter.end.val := by scalar_tac
      exact ⟨hl, fun j hj => hd j (by omega), fun j hj => ht j (by omega)⟩
  · exact ⟨rfl, hstart, hlen, hdone, htodo⟩

/-- `1 << logn` is `2^logn`, for `logn ≤ 10`. -/
@[step]
theorem shl_logn_spec (logn : U32) (hlogn : logn.val ≤ 10) :
    (1#usize <<< logn) ⦃ n => n.val = 2 ^ logn.val ⦄ := by
  have hbits : logn.val < System.Platform.numBits := by
    cases System.Platform.numBits_eq <;> omega
  step as ⟨n, n_post⟩
  have h1 : 2 ^ logn.val ≤ 2 ^ 10 := Nat.pow_le_pow_right (by norm_num) hlogn
  rw [n_post, Nat.one_shiftLeft, Nat.mod_eq_of_lt (by scalar_tac)]

theorem mqpoly_ext_to_int_spec (logn : U32) (a : Slice U16) (hlogn : logn.val ≤ 10)
    (hlen : 2 ^ logn.val ≤ a.length) :
    mqpoly_ext_to_int logn a ⦃ r =>
      r.length = a.length ∧
      (∀ j < 2 ^ logn.val, r.val[j]!.val = extToInt a.val[j]!.val) ∧
      ∀ j, 2 ^ logn.val ≤ j → r.val[j]! = a.val[j]! ⦄ := by
  unfold mqpoly_ext_to_int
  step as ⟨n, hn⟩
  have h := mqpoly_ext_to_int_loop_spec a ⟨0#usize, n⟩ a (by scalar_tac) (by scalar_tac)
    rfl (by simp) (by simp)
  simp only [hn] at h
  exact h

/-! ## Loops that write one coefficient per iteration -/

@[simp] theorem R2_val : R2.val = 5664 := by simp [R2]

theorem cast16_val (x : U32) (h : x.val < 65536) : (UScalar.cast .U16 x).val = x.val := by
  simp; exact h

/-- A coefficient in the range `1..=q`. -/
def InRange16 (x : U16) : Prop := 1 ≤ x.val ∧ x.val ≤ 12289

/-- The state of a loop that has written the coefficients below `k` of `s`, each satisfying `rel`,
and has left the others as in `a0`. -/
def MapInv (a0 s : Slice U16) (k : ℕ) (rel : ℕ → U16 → Prop) : Prop :=
  s.length = a0.length ∧ (∀ j < k, rel j s.val[j]!) ∧ ∀ j, k ≤ j → s.val[j]! = a0.val[j]!

theorem MapInv.init (a0 : Slice U16) (rel : ℕ → U16 → Prop) : MapInv a0 a0 0 rel :=
  ⟨rfl, by simp, by simp⟩

theorem MapInv.get {a0 s : Slice U16} {k : ℕ} {rel : ℕ → U16 → Prop} (h : MapInv a0 s k rel)
    (hk : k < s.length) : s.val[k] = a0.val[k]! := by
  rw [← h.2.2 k (le_refl _), getElem!_pos]

theorem MapInv.step {a0 s s' : Slice U16} {k : ℕ} {rel : ℕ → U16 → Prop} {v : U16}
    (h : MapInv a0 s k rel) (hk : k < s.length) (hv : rel k v) (hs' : s'.val = s.val.set k v) :
    MapInv a0 s' (k + 1) rel := by
  obtain ⟨hl, hd, ht⟩ := h
  have hk' : k < s.val.length := hk
  refine ⟨?_, ?_, ?_⟩
  · simp only [Slice.length] at hl ⊢; rw [hs']; simpa using hl
  · intro j hj
    by_cases hjk : j = k
    · subst hjk; rw [hs', getElem!_set_eq _ _ _ hk']; exact hv
    · rw [hs', getElem!_set_ne _ _ _ _ (Ne.symm hjk)]; exact hd j (by omega)
  · intro j hj
    rw [hs', getElem!_set_ne _ _ _ _ (by omega)]; exact ht j (by omega)

/-! ## `mqpoly_int_to_ext` -/

private theorem int_to_ext_bv (x : BitVec 32) (hx : 1#32 ≤ x ∧ x ≤ 12289#32) :
    (x - 12289#32) + (12289#32 &&& ((x - 12289#32) >>> 16)) ≤ 12288#32 := by
  bv_decide

theorem mqpoly_int_to_ext_loop_spec (a0 : Slice U16) (iter : core.ops.range.Range Usize)
    (a : Slice U16) (hend : iter.end.val ≤ a0.length) (hstart : iter.start.val ≤ iter.end.val)
    (hinv : MapInv a0 a iter.start.val fun j r => InRange16 a0.val[j]! → r.val ≤ 12288) :
    mqpoly_int_to_ext_loop iter a ⦃ r =>
      MapInv a0 r iter.end.val fun j r => InRange16 a0.val[j]! → r.val ≤ 12288 ⦄ := by
  unfold mqpoly_int_to_ext_loop
  apply loop.spec_decr_nat
    (measure := fun (x : core.ops.range.Range Usize × Slice U16) => iter.end.val - x.1.start.val)
    (inv := fun (x : core.ops.range.Range Usize × Slice U16) =>
      x.1.end = iter.end ∧ x.1.start.val ≤ iter.end.val ∧
      MapInv a0 x.2 x.1.start.val fun j r => InRange16 a0.val[j]! → r.val ≤ 12288)
  · rintro ⟨it, s⟩ ⟨he, hs, hm⟩
    unfold mqpoly_int_to_ext_loop.body
    simp only at he hs hm ⊢
    let* ⟨ o, it1, ho, hend1 ⟩ ← core.iter.range.IteratorRange.next_Usize_spec
    split_ifs at ho with hlt
    · obtain ⟨rfl, hstart1⟩ := ho
      simp only
      generalize it.start = i at *
      have hi : i.val < s.length := by have := hm.1; scalar_tac
      step as ⟨i1, i1_post⟩
      step as ⟨i2, i2_post⟩
      step as ⟨x, x_post⟩
      step as ⟨i3, i3_post, i3_bv⟩
      step as ⟨i4, i4_post, i4_bv⟩
      step as ⟨i5, i5_post⟩
      step as ⟨i6, i6_post⟩
      step as ⟨s', s'_post⟩
      refine ⟨by rw [hend1, he], by scalar_tac, ?_, by scalar_tac⟩
      rw [hstart1]
      refine hm.step (v := i6) hi ?_ (by simp [s'_post])
      intro hr
      rw [← hm.get hi, ← i1_post] at hr
      have h2 : 1#32 ≤ i2.bv ∧ i2.bv ≤ 12289#32 := by
        simp only [BitVec.le_def, U32.bv_toNat, BitVec.toNat_ofNat]
        have : i2.val = i1.val := by simp [i2_post]
        simp only [InRange16] at hr; omega
      have h5 : i5.bv = (i2.bv - 12289#32) + (12289#32 &&& ((i2.bv - 12289#32) >>> 16)) := by
        simp [i5_post, i4_bv, i3_bv, x_post]
      have h := val_le_of_bv_le (h5 ▸ int_to_ext_bv i2.bv h2)
      have : i6.val = i5.val := by
        simp [i6_post]; simp at h; omega
      rw [this]; simpa using h
    · obtain ⟨rfl, hstart1⟩ := ho
      simp only [WP.spec_ok]
      have : it.start.val = iter.end.val := by scalar_tac
      rw [← this]; exact hm
  · exact ⟨rfl, hstart, hinv⟩

theorem mqpoly_int_to_ext_spec (logn : U32) (a : Slice U16) (hlogn : logn.val ≤ 10)
    (hlen : 2 ^ logn.val ≤ a.length) :
    mqpoly_int_to_ext logn a ⦃ r =>
      MapInv a r (2 ^ logn.val) fun j r => InRange16 a.val[j]! → r.val ≤ 12288 ⦄ := by
  unfold mqpoly_int_to_ext
  step as ⟨n, hn⟩
  have h := mqpoly_int_to_ext_loop_spec a ⟨0#usize, n⟩ a (by scalar_tac) (by scalar_tac)
    (MapInv.init a _)
  simp only [hn] at h
  exact h

/-! ## `mqpoly_mul_ntt` -/

theorem mqpoly_mul_ntt_loop_spec (a0 b : Slice U16) (iter : core.ops.range.Range Usize)
    (a : Slice U16) (hend : iter.end.val ≤ a0.length) (hendb : iter.end.val ≤ b.length)
    (hstart : iter.start.val ≤ iter.end.val)
    (ha0 : ∀ j < iter.end.val, InRange16 a0.val[j]!)
    (hinv : MapInv a0 a iter.start.val fun _ r => InRange16 r) :
    mqpoly_mul_ntt_loop iter a b ⦃ r => MapInv a0 r iter.end.val fun _ r => InRange16 r ⦄ := by
  unfold mqpoly_mul_ntt_loop
  apply loop.spec_decr_nat
    (measure := fun (x : core.ops.range.Range Usize × Slice U16) => iter.end.val - x.1.start.val)
    (inv := fun (x : core.ops.range.Range Usize × Slice U16) =>
      x.1.end = iter.end ∧ x.1.start.val ≤ iter.end.val ∧
      MapInv a0 x.2 x.1.start.val fun _ r => InRange16 r)
  · rintro ⟨it, s⟩ ⟨he, hs, hm⟩
    unfold mqpoly_mul_ntt_loop.body
    simp only at he hs hm ⊢
    let* ⟨ o, it1, ho, hend1 ⟩ ← core.iter.range.IteratorRange.next_Usize_spec
    split_ifs at ho with hlt
    · obtain ⟨rfl, hstart1⟩ := ho
      simp only
      generalize it.start = i at *
      have hlt' : i.val < iter.end.val := by rw [← he]; exact hlt
      have hi : i.val < s.length := by have := hm.1; scalar_tac
      have hib : i.val < b.length := by scalar_tac
      step as ⟨i1, i1_post⟩
      step as ⟨i2, i2_post⟩
      step as ⟨i3, i3_post⟩
      step as ⟨i4, i4_post⟩
      have h1 : InRange16 i1 := by rw [i1_post, hm.get hi]; exact ha0 _ hlt'
      have h2 : i2.val = i1.val := by simp [i2_post]
      have h4 : i4.val = i3.val := by simp [i4_post]
      simp only [InRange16] at h1
      have hb := i3.hBounds
      have hmul : i2.val * i4.val ≤ 4294967295 := by
        rw [h2, h4]; exact le_trans (Nat.mul_le_mul h1.2 (by scalar_tac : i3.val ≤ 65535)) (by norm_num)
      step as ⟨i5, i5_post⟩
      have hmul2 : i5.val * R2.val ≤ 4294967295 := by
        simp only [InRange] at i5_post; simp only [R2_val]; omega
      step as ⟨i6, hr⟩
      step as ⟨i7, i7_post⟩
      simp only [InRange] at hr
      have hlast : i7.val = i6.val := by rw [i7_post]; exact cast16_val _ (by omega)
      step as ⟨s', s'_post⟩
      refine ⟨by rw [hend1, he], by omega, ?_, by omega⟩
      rw [hstart1]
      refine hm.step (v := i7) hi ?_ (by simp [s'_post])
      simp only [InRange16, hlast]; exact hr
    · obtain ⟨rfl, hstart1⟩ := ho
      simp only [WP.spec_ok]
      have : it.start.val = iter.end.val := by scalar_tac
      rw [← this]; exact hm
  · exact ⟨rfl, hstart, hinv⟩

theorem mqpoly_mul_ntt_spec (logn : U32) (a b : Slice U16) (hlogn : logn.val ≤ 10)
    (hlen : 2 ^ logn.val ≤ a.length) (hlenb : 2 ^ logn.val ≤ b.length)
    (ha : ∀ j < 2 ^ logn.val, InRange16 a.val[j]!) :
    mqpoly_mul_ntt logn a b ⦃ r => MapInv a r (2 ^ logn.val) fun _ r => InRange16 r ⦄ := by
  unfold mqpoly_mul_ntt
  step as ⟨n, hn⟩
  have h := mqpoly_mul_ntt_loop_spec a b ⟨0#usize, n⟩ a (by scalar_tac) (by scalar_tac)
    (by scalar_tac) (by simpa [hn] using ha) (MapInv.init a _)
  simp only [hn] at h
  exact h

/-! ## `mqpoly_sub_int` -/

theorem mqpoly_sub_int_loop_spec (a0 b : Slice U16) (iter : core.ops.range.Range Usize)
    (a : Slice U16) (hend : iter.end.val ≤ a0.length) (hendb : iter.end.val ≤ b.length)
    (hstart : iter.start.val ≤ iter.end.val)
    (ha0 : ∀ j < iter.end.val, InRange16 a0.val[j]!)
    (hb0 : ∀ j < iter.end.val, InRange16 b.val[j]!)
    (hinv : MapInv a0 a iter.start.val fun _ r => InRange16 r) :
    mqpoly_sub_int_loop iter a b ⦃ r => MapInv a0 r iter.end.val fun _ r => InRange16 r ⦄ := by
  unfold mqpoly_sub_int_loop
  apply loop.spec_decr_nat
    (measure := fun (x : core.ops.range.Range Usize × Slice U16) => iter.end.val - x.1.start.val)
    (inv := fun (x : core.ops.range.Range Usize × Slice U16) =>
      x.1.end = iter.end ∧ x.1.start.val ≤ iter.end.val ∧
      MapInv a0 x.2 x.1.start.val fun _ r => InRange16 r)
  · rintro ⟨it, s⟩ ⟨he, hs, hm⟩
    unfold mqpoly_sub_int_loop.body
    simp only at he hs hm ⊢
    let* ⟨ o, it1, ho, hend1 ⟩ ← core.iter.range.IteratorRange.next_Usize_spec
    split_ifs at ho with hlt
    · obtain ⟨rfl, hstart1⟩ := ho
      simp only
      generalize it.start = i at *
      have hlt' : i.val < iter.end.val := by rw [← he]; exact hlt
      have hi : i.val < s.length := by have := hm.1; scalar_tac
      have hib : i.val < b.length := by scalar_tac
      step as ⟨i1, i1_post⟩
      step as ⟨i2, i2_post⟩
      step as ⟨i3, i3_post⟩
      step as ⟨i4, i4_post⟩
      have h1 : InRange16 i1 := by rw [i1_post, hm.get hi]; exact ha0 _ hlt'
      have h2 : i2.val = i1.val := by simp [i2_post]
      have h4 : i4.val = i3.val := by simp [i4_post]
      simp only [InRange16] at h1
      have h3 : InRange16 i3 := by
        rw [i3_post, ← getElem!_pos b.val i.val hib]; exact hb0 _ hlt'
      simp only [InRange16] at h3
      have hx : InRange i2 := by simp only [InRange]; omega
      have hy : InRange i4 := by simp only [InRange]; omega
      step as ⟨i5, hr⟩
      step as ⟨i6, i6_post⟩
      simp only [InRange] at hr
      have hlast : i6.val = i5.val := by rw [i6_post]; exact cast16_val _ (by omega)
      step as ⟨s', s'_post⟩
      refine ⟨by rw [hend1, he], by omega, ?_, by omega⟩
      rw [hstart1]
      refine hm.step (v := i6) hi ?_ (by simp [s'_post])
      simp only [InRange16, hlast]; exact hr
    · obtain ⟨rfl, hstart1⟩ := ho
      simp only [WP.spec_ok]
      have : it.start.val = iter.end.val := by scalar_tac
      rw [← this]; exact hm
  · exact ⟨rfl, hstart, hinv⟩

theorem mqpoly_sub_int_spec (logn : U32) (a b : Slice U16) (hlogn : logn.val ≤ 10)
    (hlen : 2 ^ logn.val ≤ a.length) (hlenb : 2 ^ logn.val ≤ b.length)
    (ha : ∀ j < 2 ^ logn.val, InRange16 a.val[j]!)
    (hb : ∀ j < 2 ^ logn.val, InRange16 b.val[j]!) :
    mqpoly_sub_int logn a b ⦃ r => MapInv a r (2 ^ logn.val) fun _ r => InRange16 r ⦄ := by
  unfold mqpoly_sub_int
  step as ⟨n, hn⟩
  have h := mqpoly_sub_int_loop_spec a b ⟨0#usize, n⟩ a (by scalar_tac) (by scalar_tac)
    (by scalar_tac) (by simpa [hn] using ha) (by simpa [hn] using hb) (MapInv.init a _)
  simp only [hn] at h
  exact h

end FNDSA512VerifyProofs

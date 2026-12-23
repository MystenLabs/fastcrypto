-- THIS FILE IS AI-ONLY
import fndsa512_verify.Proofs.Poly
import fndsa512_verify.Proofs.Tactics

/-!
SHAKE256 of `fn_dsa_comm::shake` does not panic. The rate of SHAKE256 is 136 bytes. A context
that takes input keeps its position in the block below 136, and a context that gives output keeps
it at most 136.
-/

open Aeneas Aeneas.Std Result
open fastcrypto_pq fastcrypto_pq.fn_dsa_comm.shake

namespace FNDSA512VerifyProofs

set_option maxHeartbeats 40000000 in
set_option maxRecDepth 100000 in
theorem process_loop_spec (iter : core.ops.range.Range Usize) (A : Std.Array U64 25#usize)
    (hend : iter.end.val ≤ 12) (hstart : iter.start.val ≤ iter.end.val) :
    KeccakState.process_loop iter A ⦃ _ => True ⦄ := by
  unfold KeccakState.process_loop
  apply loop.spec_decr_nat
    (measure := fun (x : core.ops.range.Range Usize × Std.Array U64 25#usize) =>
      iter.end.val - x.1.start.val)
    (inv := fun (x : core.ops.range.Range Usize × Std.Array U64 25#usize) =>
      x.1.end = iter.end ∧ x.1.start.val ≤ iter.end.val)
  · rintro ⟨it, A⟩ ⟨he, hst⟩
    unfold KeccakState.process_loop.body
    simp only at he hst ⊢
    let* ⟨ o, it1, ho, hend1 ⟩ ← core.iter.range.IteratorRange.next_Usize_spec
    split_ifs at ho with hlt
    · obtain ⟨rfl, hstart1⟩ := ho
      simp only
      generalize it.start = i at *
      have hlt' : i.val < iter.end.val := by rw [← he]; exact hlt
      -- The body has about 860 steps. Without the clearing, each `step` gets slower.
      repeat (step; clear_props_keep 12 8)
      exact ⟨by rw [hend1, he], by omega, by omega⟩
    · obtain ⟨rfl, hstart1⟩ := ho
      simp [WP.spec_ok]
  · exact ⟨rfl, hstart⟩

theorem process_spec (s : KeccakState) : KeccakState.process s ⦃ _ => True ⦄ := by
  unfold KeccakState.process
  step*
  let* ⟨A5⟩ ← process_loop_spec
  step*

theorem usize_size_ge : Usize.size ≥ 4294967296 := by
  simp only [Usize.size, Usize.numBits]; cases System.Platform.numBits_eq <;> simp [*]

@[step]
theorem rate_spec : SHAKE.RATE 256#usize ⦃ r => r.val = 136 ⦄ := by
  unfold SHAKE.RATE
  step as ⟨i, i_post⟩
  case hy => cases System.Platform.numBits_eq <;> simp [*]
  have : i.val = 64 := by rw [i_post]; rfl
  step as ⟨r, r_post⟩
  omega

theorem inject_inner_spec (src : Slice U8) (iter : core.ops.range.Range Usize) (ks : KeccakState)
    (ptr i : Usize) (hstart : iter.start.val ≤ iter.end.val)
    (hi : i.val + (iter.end.val - iter.start.val) ≤ src.length)
    (hp : ptr.val + (iter.end.val - iter.start.val) ≤ 136) :
    SHAKE.inject_loop0_loop0 iter ks src ptr i ⦃ r =>
      r.2.1.val = ptr.val + (iter.end.val - iter.start.val) ∧
      r.2.2.val = i.val + (iter.end.val - iter.start.val) ⦄ := by
  unfold SHAKE.inject_loop0_loop0
  apply loop.spec_decr_nat
    (measure := fun (x : core.ops.range.Range Usize × KeccakState × Usize × Usize) =>
      iter.end.val - x.1.start.val)
    (inv := fun (x : core.ops.range.Range Usize × KeccakState × Usize × Usize) =>
      x.1.end = iter.end ∧ x.1.start.val ≤ iter.end.val ∧ iter.start.val ≤ x.1.start.val ∧
      x.2.2.1.val = ptr.val + (x.1.start.val - iter.start.val) ∧
      x.2.2.2.val = i.val + (x.1.start.val - iter.start.val))
  · rintro ⟨it, ks, p, k⟩ ⟨he, hst, hst', hpv, hkv⟩
    unfold SHAKE.inject_loop0_loop0.body
    simp only at he hst hst' hpv hkv ⊢
    let* ⟨ o, it1, ho, hend1 ⟩ ← core.iter.range.IteratorRange.next_Usize_spec
    split_ifs at ho with hlt
    · obtain ⟨rfl, hstart1⟩ := ho
      simp only
      generalize it.start = j at *
      have hlt' : j.val < iter.end.val := by rw [← he]; exact hlt
      have hsz := usize_size_ge
      step as ⟨i1, i1_post⟩
      step as ⟨i2, i2_post⟩
      step as ⟨i3, i3_post⟩
      have hi3 : i3.val ≤ 7 := by
        rw [i3_post]; simp only [UScalar.val_and]; exact Nat.and_le_right
      step as ⟨i4, i4_post⟩
      case hy => cases System.Platform.numBits_eq <;> simp [*]
      have hi4 : i4.val = i3.val * 8 := by
        rw [i4_post, Nat.shiftLeft_eq, Nat.mod_eq_of_lt (by omega)]
      step as ⟨i5, i5_post⟩
      step as ⟨i6, i6_post⟩
      case hy => cases System.Platform.numBits_eq <;> simp [*]
      have hi6 : i6.val < 25 := by
        rw [i6_post, Nat.shiftRight_eq_div_pow]; omega
      step as ⟨i7, i7_post⟩
      step as ⟨i8, i8_post⟩
      step as ⟨a, a_post⟩
      step as ⟨i9, i9_post⟩
      step as ⟨ptr1, ptr1_post⟩
      refine ⟨by rw [hend1, he], by omega, by omega, by omega, by omega, by omega⟩
    · obtain ⟨rfl, hstart1⟩ := ho
      simp only [WP.spec_ok]
      have : it.start.val = iter.end.val := by scalar_tac
      rw [← this]; exact ⟨hpv, hkv⟩
  · simp; exact hstart

@[step]
theorem min_usize_spec (x y : Usize) :
    core.cmp.min core.cmp.OrdUsize x y ⦃ r => r.val = min x.val y.val ⦄ := by
  simp [core.cmp.min, liftFun2, WP.spec_ok]

theorem inject_outer_spec (src : Slice U8) (ks : KeccakState) (ptr i : Usize)
    (hi : i.val ≤ src.length) (hp : ptr.val < 136) :
    SHAKE.inject_loop0 256#usize ks src ptr i ⦃ r => r.2.val < 136 ⦄ := by
  unfold SHAKE.inject_loop0
  apply loop.spec_decr_nat
    (measure := fun (x : KeccakState × Usize × Usize) => src.length - x.2.2.val)
    (inv := fun (x : KeccakState × Usize × Usize) => x.2.2.val ≤ src.length ∧ x.2.1.val < 136)
  · rintro ⟨ks, p, k⟩ ⟨hk, hpv⟩
    unfold SHAKE.inject_loop0.body
    simp only at hk hpv ⊢
    split
    · rename_i hlt
      have hlt' : k.val < src.length := by scalar_tac
      step as ⟨i3, i3_post⟩
      step as ⟨i4, i4_post⟩
      step as ⟨i5, i5_post⟩
      step as ⟨count, count_post⟩
      let* ⟨ks1, ptr1, i6, hptr1, hi6⟩ ← inject_inner_spec
      have hlen : src.len.val = src.length := by simp
      split
      · let* ⟨ks2⟩ ← process_spec
        refine ⟨?_, ?_, ?_⟩ <;> scalar_tac
      · rename_i hne
        have : ptr1.val ≠ i4.val := by scalar_tac
        rw [WP.spec_ok]
        refine ⟨?_, ?_, ?_⟩ <;> simp only <;> scalar_tac
    · rw [WP.spec_ok]; exact hpv
  · exact ⟨hi, hp⟩

/-- A SHAKE256 context that takes input: the position in the block is below the rate. -/
def Absorbing (sh : SHAKE 256#usize) : Prop := sh.flipped = false ∧ sh.ptr.val < 136

/-- A SHAKE256 context that gives output: the position in the block is at most the rate. -/
def Squeezing (sh : SHAKE 256#usize) : Prop := sh.flipped = true ∧ sh.ptr.val ≤ 136

theorem shake_new_spec : SHAKE.new 256#usize ⦃ r => Absorbing r ⦄ := by
  unfold SHAKE.new KeccakState.new
  simp [Absorbing]

theorem shake_inject_spec (sh : SHAKE 256#usize) (src : Slice U8) (h : Absorbing sh) :
    SHAKE.inject sh src ⦃ r => Absorbing r ⦄ := by
  unfold SHAKE.inject
  obtain ⟨hf, hp⟩ := h
  simp only [hf, Bool.false_eq_true, not_false_eq_true, massert_True]
  let* ⟨ks, ptr, hptr⟩ ← inject_outer_spec
  refine ⟨?_, hptr⟩
  rfl

theorem shake_flip_spec (sh : SHAKE 256#usize) (h : Absorbing sh) :
    SHAKE.flip sh ⦃ r => Squeezing r ⦄ := by
  unfold SHAKE.flip
  obtain ⟨hf, hp⟩ := h
  simp only [hf, Bool.false_eq_true, not_false_eq_true, massert_True]
  have hsz := usize_size_ge
  step as ⟨i, i_post⟩
  have hi : i.val ≤ 7 := by
    rw [i_post]; simp only [UScalar.val_and]; exact Nat.and_le_right
  step as ⟨i1, i1_post⟩
  case hy => cases System.Platform.numBits_eq <;> simp [*]
  have hi1 : i1.val = i.val * 8 := by
    rw [i1_post, Nat.shiftLeft_eq, Nat.mod_eq_of_lt (by omega)]
  step as ⟨i2, i2_post⟩
  step as ⟨i3, i3_post⟩
  case hy => cases System.Platform.numBits_eq <;> simp [*]
  have hi3 : i3.val < 25 := by
    rw [i3_post, Nat.shiftRight_eq_div_pow]; omega
  step as ⟨i4, i4_post⟩
  step as ⟨i5, i5_post⟩
  step as ⟨a1, a1_post⟩
  step as ⟨i6, i6_post⟩
  step as ⟨i7, i7_post⟩
  step as ⟨i8, i8_post⟩
  have hi8 : i8.val ≤ 7 := by
    rw [i8_post]; simp only [UScalar.val_and]; exact Nat.and_le_right
  step as ⟨i9, i9_post⟩
  case hy => cases System.Platform.numBits_eq <;> simp [*]
  have hi9 : i9.val = i8.val * 8 := by
    rw [i9_post, Nat.shiftLeft_eq, Nat.mod_eq_of_lt (by omega)]
  step as ⟨i10, i10_post⟩
  step as ⟨i11, i11_post⟩
  case hy => cases System.Platform.numBits_eq <;> simp [*]
  have hi11 : i11.val < 25 := by
    rw [i11_post, Nat.shiftRight_eq_div_pow]; omega
  step as ⟨i12, i12_post⟩
  step as ⟨i13, i13_post⟩
  step as ⟨a2, a2_post⟩
  exact ⟨rfl, by simp only; omega⟩

theorem extract_inner_spec (iter : core.ops.range.Range Usize) (ks : KeccakState)
    (dst : Slice U8) (ptr i : Usize) (hstart : iter.start.val ≤ iter.end.val)
    (hi : i.val + (iter.end.val - iter.start.val) ≤ dst.length)
    (hp : ptr.val + (iter.end.val - iter.start.val) ≤ 136) :
    SHAKE.extract_loop0_loop0 iter ks dst ptr i ⦃ r =>
      r.2.1.length = dst.length ∧
      r.2.2.1.val = ptr.val + (iter.end.val - iter.start.val) ∧
      r.2.2.2.val = i.val + (iter.end.val - iter.start.val) ⦄ := by
  unfold SHAKE.extract_loop0_loop0
  apply loop.spec_decr_nat
    (measure := fun (x : core.ops.range.Range Usize × KeccakState × Slice U8 × Usize × Usize) =>
      iter.end.val - x.1.start.val)
    (inv := fun (x : core.ops.range.Range Usize × KeccakState × Slice U8 × Usize × Usize) =>
      x.1.end = iter.end ∧ x.1.start.val ≤ iter.end.val ∧ iter.start.val ≤ x.1.start.val ∧
      x.2.2.1.length = dst.length ∧
      x.2.2.2.1.val = ptr.val + (x.1.start.val - iter.start.val) ∧
      x.2.2.2.2.val = i.val + (x.1.start.val - iter.start.val))
  · rintro ⟨it, ks, d, p, k⟩ ⟨he, hst, hst', hdl, hpv, hkv⟩
    unfold SHAKE.extract_loop0_loop0.body
    simp only at he hst hst' hdl hpv hkv ⊢
    let* ⟨ o, it1, ho, hend1 ⟩ ← core.iter.range.IteratorRange.next_Usize_spec
    split_ifs at ho with hlt
    · obtain ⟨rfl, hstart1⟩ := ho
      simp only
      generalize it.start = j at *
      have hlt' : j.val < iter.end.val := by rw [← he]; exact hlt
      have hsz := usize_size_ge
      step as ⟨i1, i1_post⟩
      case hy => cases System.Platform.numBits_eq <;> simp [*]
      have hi1 : i1.val < 25 := by
        rw [i1_post, Nat.shiftRight_eq_div_pow]; omega
      step as ⟨i2, i2_post⟩
      step as ⟨i3, i3_post⟩
      have hi3 : i3.val ≤ 7 := by
        rw [i3_post]; simp only [UScalar.val_and]; exact Nat.and_le_right
      step as ⟨i4, i4_post⟩
      case hy => cases System.Platform.numBits_eq <;> simp [*]
      have hi4 : i4.val = i3.val * 8 := by
        rw [i4_post, Nat.shiftLeft_eq, Nat.mod_eq_of_lt (by omega)]
      step as ⟨i5, i5_post⟩
      step as ⟨i6, i6_post⟩
      have hk : k.val < d.length := by omega
      step as ⟨s, s_post⟩
      step as ⟨i7, i7_post⟩
      step as ⟨ptr1, ptr1_post⟩
      refine ⟨by rw [hend1, he], by omega, by omega, ?_, by omega, by omega, by omega⟩
      rw [← hdl]; simp [s_post]
    · obtain ⟨rfl, hstart1⟩ := ho
      simp only [WP.spec_ok]
      have : it.start.val = iter.end.val := by scalar_tac
      rw [← this]; exact ⟨hdl, hpv, hkv⟩
  · simp; exact hstart

theorem extract_outer_spec (ks : KeccakState) (dst : Slice U8) (ptr i : Usize) (L : ℕ)
    (hL : dst.length = L) (hi : i.val ≤ L) (hp : ptr.val ≤ 136) :
    SHAKE.extract_loop0 256#usize ks dst ptr i ⦃ r => r.2.1.length = L ∧ r.2.2.val ≤ 136 ⦄ := by
  unfold SHAKE.extract_loop0
  apply loop.spec_decr_nat
    (measure := fun (x : KeccakState × Slice U8 × Usize × Usize) => L - x.2.2.2.val)
    (inv := fun (x : KeccakState × Slice U8 × Usize × Usize) =>
      x.2.1.length = L ∧ x.2.2.2.val ≤ L ∧ x.2.2.1.val ≤ 136)
  · rintro ⟨ks, d, p, k⟩ ⟨hdl, hk, hpv⟩
    unfold SHAKE.extract_loop0.body
    simp only at hdl hk hpv ⊢
    have hlen : d.len.val = d.length := by simp
    split
    · rename_i hlt
      have hlt' : k.val < L := by scalar_tac
      step as ⟨i2, i2_post⟩
      split
      · let* ⟨ks2⟩ ← process_spec
        step as ⟨i4, i4_post⟩
        step as ⟨i5, i5_post⟩
        step as ⟨count, count_post⟩
        let* ⟨ks3, dst1, ptr2, i6, hd1, hptr2, hi6⟩ ← extract_inner_spec
        refine ⟨?_, ?_, ?_, ?_⟩ <;> scalar_tac
      · rename_i hne
        have : p.val ≠ i2.val := by scalar_tac
        step as ⟨i4, i4_post⟩
        step as ⟨i5, i5_post⟩
        step as ⟨count, count_post⟩
        let* ⟨ks3, dst1, ptr2, i6, hd1, hptr2, hi6⟩ ← extract_inner_spec
        refine ⟨?_, ?_, ?_, ?_⟩ <;> scalar_tac
    · rw [WP.spec_ok]; exact ⟨hdl, hpv⟩
  · exact ⟨hL, hi, hp⟩

theorem shake_extract_spec (sh : SHAKE 256#usize) (dst : Slice U8) (h : Squeezing sh) :
    SHAKE.extract sh dst ⦃ r => Squeezing r.1 ∧ r.2.length = dst.length ⦄ := by
  unfold SHAKE.extract
  obtain ⟨hf, hp⟩ := h
  simp only [hf, massert_True]
  let* ⟨ks, dst1, ptr, hd, hptr⟩ ← extract_outer_spec sh.state dst sh.ptr 0#usize dst.length rfl
  refine ⟨⟨?_, hptr⟩, hd⟩
  rfl

end FNDSA512VerifyProofs

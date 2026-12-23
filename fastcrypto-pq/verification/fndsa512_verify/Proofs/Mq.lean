-- THIS FILE IS AI-ONLY
import fndsa512_verify.Assumptions

/-!
The arithmetic modulo `q = 12289` of `fn_dsa_comm::mq` does not panic. The functions keep values
in the range `1..=q`, where `q` stands for zero.
-/

open Aeneas Aeneas.Std Result
open fastcrypto_pq fastcrypto_pq.fn_dsa_comm.mq

namespace FNDSA512VerifyProofs

@[simp] theorem Q_val : Q.val = 12289 := by simp [Q]
@[simp] theorem Q_bv : Q.bv = 12289#32 := by simp [Q]

/-- `x` is a value modulo `q` in the range that `fn_dsa_comm::mq` uses. -/
def InRange (x : U32) : Prop := 1 ≤ x.val ∧ x.val ≤ 12289

theorem InRange.bv {x : U32} (h : InRange x) : 1#32 ≤ x.bv ∧ x.bv ≤ 12289#32 := by
  simp only [BitVec.le_def, U32.bv_toNat]; exact h

theorem val_le_of_bv_le {x : U32} {c : BitVec 32} (h : x.bv ≤ c) : x.val ≤ c.toNat := by
  simpa [BitVec.le_def] using h

theorem le_val_of_le_bv {x : U32} {c : BitVec 32} (h : c ≤ x.bv) : c.toNat ≤ x.val := by
  simpa [BitVec.le_def] using h

theorem shr16_le (b : U32) : b.val >>> 16 ≤ 65535 := by
  have := b.hBounds
  rw [Nat.shiftRight_eq_div_pow]; scalar_tac

@[step]
theorem mq_mred_spec (x : U32) : mq_mred x ⦃ r => InRange r ⦄ := by
  unfold mq_mred
  step*
  · have := shr16_le b
    simp only [Q_val]; scalar_tac
  · have := shr16_le b
    have hc : c.val ≤ 65535 * 12289 := by simp only [c_post, Q_val]; scalar_tac
    have : c.val >>> 16 ≤ 12288 := by
      rw [Nat.shiftRight_eq_div_pow]; omega
    simp only [InRange]; scalar_tac

@[step]
theorem mq_mmul_spec (x y : U32) (h : x.val * y.val ≤ 4294967295) :
    mq_mmul x y ⦃ r => InRange r ⦄ := by
  unfold mq_mmul
  step*

private theorem add_bv (x y : BitVec 32) (hx : 1#32 ≤ x ∧ x ≤ 12289#32)
    (hy : 1#32 ≤ y ∧ y ≤ 12289#32) :
    (12289#32 - (x + y)) + (12289#32 &&& ((12289#32 - (x + y)) >>> 16)) ≤ 12288#32 := by
  bv_decide

private theorem sub_bv (x y : BitVec 32) (hx : 1#32 ≤ x ∧ x ≤ 12289#32)
    (hy : 1#32 ≤ y ∧ y ≤ 12289#32) :
    (y - x) + (12289#32 &&& ((y - x) >>> 16)) ≤ 12288#32 := by
  bv_decide

@[step]
theorem mq_add_spec (x y : U32) (hx : InRange x) (hy : InRange y) :
    mq_add x y ⦃ r => InRange r ⦄ := by
  unfold mq_add
  have hx' := hx; have hy' := hy
  simp only [InRange] at hx' hy'
  have key : ∀ (i a i1 i2 b : U32), i.val = x.val + y.val → a = core.num.U32.wrapping_sub Q i →
      i1.bv = a.bv >>> 16 → i2.bv = Q.bv &&& i1.bv → b = core.num.U32.wrapping_add a i2 →
      b.val ≤ 12288 := by
    intro i a i1 i2 b hi ha hi1 hi2 hb
    have hibv : i.bv = x.bv + y.bv := by
      apply BitVec.eq_of_toNat_eq; simp [hi]; omega
    have : b.bv = (12289#32 - (x.bv + y.bv)) +
        (12289#32 &&& ((12289#32 - (x.bv + y.bv)) >>> 16)) := by
      simp [hb, ha, hi2, hi1, hibv]
    have h := add_bv x.bv y.bv hx.bv hy.bv
    rw [← this] at h
    exact val_le_of_bv_le h
  step*
  · have := key i a i1 i2 b i_post a_post i1_post1 i2_post1 b_post
    simp only [Q_val]; omega
  · have := key i a i1 i2 b i_post a_post i1_post1 i2_post1 b_post
    simp only [InRange, r_post, Q_val]; omega

@[step]
theorem mq_sub_spec (x y : U32) (hx : InRange x) (hy : InRange y) :
    mq_sub x y ⦃ r => InRange r ⦄ := by
  unfold mq_sub
  have key : ∀ (a i i1 b : U32), a = core.num.U32.wrapping_sub y x →
      i.bv = a.bv >>> 16 → i1.bv = Q.bv &&& i.bv → b = core.num.U32.wrapping_add a i1 →
      b.val ≤ 12288 := by
    intro a i i1 b ha hi hi1 hb
    have : b.bv = (y.bv - x.bv) + (12289#32 &&& ((y.bv - x.bv) >>> 16)) := by
      simp [hb, ha, hi1, hi]
    have h := sub_bv x.bv y.bv hx.bv hy.bv
    rw [← this] at h
    exact val_le_of_bv_le h
  step*
  · have := key a i i1 b a_post i_post1 i1_post1 b_post
    simp only [Q_val]; omega
  · have := key a i i1 b a_post i_post1 i1_post1 b_post
    simp only [InRange, r_post, Q_val]; omega

private theorem half_bv (x : BitVec 32) (hx : 1#32 ≤ x ∧ x ≤ 12289#32) :
    1#32 ≤ (x + (-(x &&& 1#32) &&& 12289#32)) >>> 1 ∧
    (x + (-(x &&& 1#32) &&& 12289#32)) >>> 1 ≤ 12289#32 := by
  bv_decide

theorem mq_half_spec (hneg : WrappingNegSpec) (x : U32) (hx : InRange x) :
    mq_half x ⦃ r => InRange r ⦄ := by
  unfold mq_half
  step as ⟨i, i_post, i_bv⟩
  obtain ⟨n, hn, n_bv⟩ := hneg i
  simp only [hn]
  step as ⟨i2, i2_post, i2_bv⟩
  have hi2 : i2.bv = -(x.bv &&& 1#32) &&& 12289#32 := by simp [i2_bv, n_bv, i_bv]
  have hi2le : i2.val ≤ 12289 := by
    have : i2.bv ≤ 12289#32 := by rw [hi2]; bv_decide
    exact val_le_of_bv_le this
  have hx' := hx
  simp only [InRange] at hx'
  have hmax : x.val + i2.val ≤ U32.max := by scalar_tac
  step as ⟨i3, i3_post⟩
  step as ⟨r, r_post, r_bv⟩
  have hi3 : i3.bv = x.bv + (-(x.bv &&& 1#32) &&& 12289#32) := by
    apply BitVec.eq_of_toNat_eq
    rw [BitVec.toNat_add, ← hi2]; simp [i3_post]; omega
  have h := half_bv x.bv hx.bv
  rw [← hi3, ← r_bv] at h
  exact ⟨le_val_of_le_bv h.1, val_le_of_bv_le h.2⟩

end FNDSA512VerifyProofs

-- THIS FILE IS AI-ONLY
import fndsa512_verify.Proofs.Codec

/-!
`fn_dsa_vrfy::decode_inner` does not panic, and the public key it accepts has coefficients in the
range `1..=q`.
-/

open Aeneas Aeneas.Std Result
open fastcrypto_pq fastcrypto_pq.fn_dsa_comm fastcrypto_pq.fn_dsa_comm.codec
open fastcrypto_pq.fn_dsa_comm.mq fastcrypto_pq.fn_dsa_vrfy

namespace FNDSA512VerifyProofs

theorem setSlice_get (l s : List U16) (j : ℕ) (hj : j < s.length) (hl : s.length ≤ l.length) :
    (l.setSlice! 0 s)[j]! = s[j]! := by
  simp_lists

@[step]
theorem vrfy_key_size_spec (logn : U32) (h : 2 ≤ logn.val ∧ logn.val ≤ 10) :
    vrfy_key_size logn ⦃ r => r.val = 1 + 7 * 2 ^ (logn.val - 2) ⦄ := by
  unfold vrfy_key_size
  step as ⟨i, i_post⟩
  have hbits : i.val < System.Platform.numBits := by
    cases System.Platform.numBits_eq <;> omega
  step as ⟨i1, i1_post⟩
  have hp : 2 ^ i.val ≤ 2 ^ 8 := Nat.pow_le_pow_right (by norm_num) (by omega)
  have hsz : Usize.size ≥ 4294967296 := by
    simp only [Usize.size, Usize.numBits]; cases System.Platform.numBits_eq <;> simp [*]
  have hi1 : i1.val = 7 * 2 ^ i.val := by
    rw [i1_post, Nat.shiftLeft_eq, Nat.mod_eq_of_lt (by omega)]
  have : (1#usize).val + i1.val ≤ Usize.max := by scalar_tac
  step as ⟨r, r_post⟩
  rw [r_post, hi1, i_post]

/-- What `decode_inner` gives: the slice keeps its length, and if a degree `logn` is returned, it
is between the bounds and the first `2^logn` coefficients are in the range `1..=q`. -/
def DecodedKey (logn_min logn_max : U32) (h : Slice U16) (r : Option U32 × Slice U16) : Prop :=
  r.2.length = h.length ∧
  ∀ l, r.1 = some l → logn_min.val ≤ l.val ∧ l.val ≤ logn_max.val ∧
    ∀ j < 2 ^ l.val, InRange16 r.2.val[j]!

theorem decode_inner_spec (htry : OptionTrySpec) (logn_min logn_max : U32) (h : Slice U16)
    (src : Slice U8) (hmin : 2 ≤ logn_min.val) (hmax : logn_max.val ≤ 10)
    (hlen : 2 ^ logn_max.val ≤ h.length) :
    decode_inner logn_min logn_max h src ⦃ r => DecodedKey logn_min logn_max h r ⦄ := by
  have hnone : ∀ h', h'.length = h.length → DecodedKey logn_min logn_max h (none, h') :=
    fun h' e => ⟨e, fun l hl => by simp at hl⟩
  unfold decode_inner
  simp only
  split
  · rw [WP.spec_ok]; exact hnone h rfl
  rename_i hne
  have hsrc : 0 < src.length := by scalar_tac
  step as ⟨head, head_post⟩
  step as ⟨i1, i1_post⟩
  split
  · rw [WP.spec_ok]; exact hnone h rfl
  step as ⟨i2, i2_post, i2_bv⟩
  step as ⟨logn, logn_post⟩
  split
  · rw [WP.spec_ok]; exact hnone h rfl
  rename_i hnlt
  split
  · rw [WP.spec_ok]; exact hnone h rfl
  rename_i hle
  have hl1 : logn_min.val ≤ logn.val := by scalar_tac
  have hl2 : logn.val ≤ logn_max.val := by scalar_tac
  step as ⟨i4, i4_post⟩
  split
  · rw [WP.spec_ok]; exact hnone h rfl
  step as ⟨n, n_post⟩
  have hpow : 2 ^ logn.val ≤ 2 ^ logn_max.val := Nat.pow_le_pow_right (by norm_num) hl2
  have hpow' : 2 ^ logn_max.val ≤ 2 ^ 10 := Nat.pow_le_pow_right (by norm_num) hmax
  step as ⟨s, s_post, s_len⟩
  step as ⟨s1, back, s1_post, s1_len, back_post⟩
  have hmod : s1.length % 4 = 0 := by
    rw [s1_len, n_post]
    obtain ⟨k, hk⟩ : ∃ k, logn.val = k + 2 := ⟨logn.val - 2, by omega⟩
    rw [hk, pow_add]; omega
  let* ⟨o, s2, hs2, hbelow⟩ ← modq_decode_spec
  have hback : (back s2).length = h.length := by
    simp only [Slice.length, back_post, List.length_setSlice!]
  cases o with
  | none =>
    rw [htry.2.1]
    simp [htry.2.2]
    exact hnone _ hback
  | some v =>
    rw [htry.1]
    simp
    let* ⟨h2, h2_len, h2_val, h2_rest⟩ ← mqpoly_ext_to_int_spec
    refine ⟨by rw [h2_len, hback], fun l hl => ?_⟩
    obtain rfl : logn = l := by simpa using hl
    refine ⟨hl1, hl2, fun j hj => ?_⟩
    have hjs : j < s2.length := by rw [hs2, s1_len, n_post]; exact hj
    have hb := hbelow v rfl j (by rw [← hs2]; exact hjs)
    have hget : (back s2).val[j]! = s2.val[j]! := by
      rw [back_post]; exact setSlice_get _ _ _ hjs (by have := hs2; scalar_tac)
    have hv := h2_val j hj
    rw [hget] at hv
    simp only [InRange16, hv, extToInt]
    split_ifs <;> omega

end FNDSA512VerifyProofs

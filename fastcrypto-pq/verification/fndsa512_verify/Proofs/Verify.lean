-- THIS FILE IS AI-ONLY
import fndsa512_verify.Proofs.Hash
import fndsa512_verify.Proofs.Ntt
import fndsa512_verify.Proofs.Norm

/-!
`verify_inner` does not panic, given `CompDecodeSpec`.
-/

open Aeneas Aeneas.Std Result
open fastcrypto_pq fastcrypto_pq.fn_dsa_comm fastcrypto_pq.fn_dsa_comm.mq

namespace FNDSA512VerifyProofs

theorem shr_le_spec (c : Usize) (i : U32) (hi : i.val ≤ 10) :
    (c >>> i) ⦃ r => r.val ≤ c.val ∧ r.val = c.val >>> i.val ⦄ := by
  step as ⟨r, hr1, hr⟩
  · cases System.Platform.numBits_eq <;> simp [*] <;> omega
  · exact ⟨by rw [hr1]; exact Nat.shiftRight_le _ _, hr1⟩
theorem sigsize_nat (i : ℕ) (hi : i ≤ 10) :
    44 ≤ 44 + 3 * (256 >>> i) + 2 * (128 >>> i) + 3 * (64 >>> i) + 2 * (16 >>> i)
      - 2 * (2 >>> i) - 8 * (1 >>> i) := by
  have : i = 0 ∨ i = 1 ∨ i = 2 ∨ i = 3 ∨ i = 4 ∨ i = 5 ∨ i = 6 ∨ i = 7 ∨ i = 8 ∨ i = 9 ∨ i = 10 := by
    omega
  rcases this with h | h | h | h | h | h | h | h | h | h | h <;> subst h <;> decide
theorem signature_size_spec (logn : U32) (h : logn.val ≤ 10) : signature_size logn ⦃ r => 44 ≤ r.val ⦄ := by
  unfold signature_size
  have hsz := usize_size_ge
  step as ⟨i, hi⟩
  let* ⟨i1, h1, e1⟩ ← shr_le_spec
  step as ⟨i2, h2⟩
  step as ⟨i3, h3⟩
  let* ⟨i4, h4', e4⟩ ← shr_le_spec
  step as ⟨i5, h5⟩
  step as ⟨i6, h6⟩
  let* ⟨i7, h7, e7⟩ ← shr_le_spec
  step as ⟨i8, h8⟩
  step as ⟨i9, h9⟩
  let* ⟨i10, h10, e10⟩ ← shr_le_spec
  step as ⟨i11, h11⟩
  step as ⟨i12, h12⟩
  let* ⟨i13, h13, e13⟩ ← shr_le_spec
  step as ⟨i14, h14⟩
  step as ⟨i15, h15⟩
  let* ⟨i16, h16, e16⟩ ← shr_le_spec
  step as ⟨i17, h17⟩
  step as ⟨i18, h18⟩
  have := sigsize_nat i.val (by omega)
  rw [e1, e4, e7, e10, e13, e16] at *
  scalar_tac
theorem extToInt_range (x : ℕ) (hx : x ≤ 12288) : 1 ≤ extToInt x ∧ extToInt x ≤ 12289 := by
  unfold extToInt; split <;> omega

theorem verify_inner_spec (hneg : WrappingNegSpec) (hcomp : CompDecodeSpec) (logn : U32)
    (h : Slice U16) (sig mu : Slice U8) (tmp_i16 : Slice I16) (tmp_u16 : Slice U16)
    (hlogn : logn.val ≤ 10) (hh : 2 ^ logn.val ≤ h.length) (hmu : mu.length = 64)
    (hti : 2 ^ logn.val ≤ tmp_i16.length) (htu : 2 * 2 ^ logn.val ≤ tmp_u16.length) :
    fn_dsa_vrfy.verify_inner logn h sig mu tmp_i16 tmp_u16 ⦃ _ => True ⦄div := by
  unfold fn_dsa_vrfy.verify_inner
  step as ⟨n, hn⟩
  step as ⟨s2i, back, hs2i, hs2il, hback⟩
  step as ⟨t1, u1, sb, ht1, hu1, _, _, _⟩
  step as ⟨t2, u2, sb1, ht2, hu2, _, _, _⟩
  let* ⟨i1, hi1⟩ ← signature_size_spec
  split
  · rw [WP.dspec_ok]; trivial
  rename_i hsz
  have hsl : sig.length = i1.val := by scalar_tac
  step as ⟨head, hhead⟩
  step as ⟨i2, hi2⟩
  step as ⟨i3, hi3⟩
  split
  · rw [WP.dspec_ok]; trivial
  step as ⟨s1, hs1⟩
  obtain ⟨b, v, hcd, hvl, hvs⟩ := hcomp s1 s2i
  rw [hcd]
  simp only [Std.bind_ok]
  show (if b = true then _ else _) ⦃ _ => True ⦄div
  split
  swap
  · rw [WP.dspec_ok]; trivial
  rename_i hb
  have hv := hvs hb
  have hvn : v.length = 2 ^ logn.val := by rw [hvl, hs2il, hn]
  have ht1n : t1.length = 2 ^ logn.val := by scalar_tac
  have ht2n : t2.length = 2 ^ logn.val := by scalar_tac
  have hvsm : ∀ j < 2 ^ logn.val, Small v.val[j]! := fun j hj => hv j (by omega)
  refine WP.dspec_bind (WP.spec_dspec _ _ _
    (signed_poly_sqnorm_spec logn v hlogn (by omega) hvsm)) ?_
  intro norm2 hnorm2
  step as ⟨s2, hs2, hs2l⟩
  refine WP.dspec_bind (hash_to_point_spec s2 mu t1 (by scalar_tac) hmu) ?_
  rintro t11 ⟨l11, b11⟩
  refine WP.dspec_bind (WP.spec_dspec _ _ _
    (mqpoly_ext_to_int_spec logn t11 hlogn (by omega))) ?_
  rintro t12 ⟨l12, e12, _⟩
  have g12 : ∀ j < 2 ^ logn.val, InRange16 t12.val[j]! := fun j hj => by
    have := extToInt_range _ (b11 j (by omega)); unfold InRange16; rw [e12 j hj]; exact this
  refine WP.dspec_bind (WP.spec_dspec _ _ _
    (mqpoly_signed_to_ext_spec logn v t2 hlogn (by omega) (by omega) hvsm)) ?_
  rintro t21 ⟨l21, b21, _⟩
  refine WP.dspec_bind (WP.spec_dspec _ _ _
    (mqpoly_ext_to_int_spec logn t21 hlogn (by omega))) ?_
  rintro t22 ⟨l22, e22, _⟩
  have g22 : ∀ j < 2 ^ logn.val, InRange16 t22.val[j]! := fun j hj => by
    have := extToInt_range _ (b21 j hj); unfold InRange16; rw [e22 j hj]; exact this
  refine WP.dspec_bind (WP.spec_dspec _ _ _
    (mqpoly_int_to_NTT_spec logn t22 hlogn (by omega) g22)) ?_
  rintro t23 ⟨l23, g23⟩
  refine WP.dspec_bind (WP.spec_dspec _ _ _
    (mqpoly_mul_ntt_spec logn t23 h hlogn (by omega) hh g23)) ?_
  rintro t24 ⟨l24, g24, _⟩
  refine WP.dspec_bind (WP.spec_dspec _ _ _
    (mqpoly_NTT_to_int_spec hneg logn t24 hlogn (by omega) g24)) ?_
  rintro t25 ⟨l25, g25⟩
  refine WP.dspec_bind (WP.spec_dspec _ _ _
    (mqpoly_sub_int_spec logn t12 t25 hlogn (by omega) (by omega) g12 g25)) ?_
  rintro t13 ⟨l13, g13, _⟩
  refine WP.dspec_bind (WP.spec_dspec _ _ _
    (mqpoly_int_to_ext_spec logn t13 hlogn (by omega))) ?_
  rintro t14 ⟨l14, g14, _⟩
  refine WP.dspec_bind (WP.spec_dspec _ _ _
    (mqpoly_sqnorm_binf_spec hneg logn t14 hlogn (by omega)
      (fun j hj => g14 j hj (g13 j hj)))) ?_
  intro norm1 _
  obtain ⟨i4, hi4, hi4bv⟩ := hneg norm2
  rw [hi4]
  simp only [Std.bind_ok]
  split
  swap
  · rw [WP.dspec_ok]; trivial
  rename_i hlt
  have hi4v : i4.val = (4294967296 - norm2.val) % 4294967296 := by
    have := congrArg BitVec.toNat hi4bv
    simpa [BitVec.toNat_neg] using this
  have hlt' : norm1.val < i4.val := by scalar_tac
  have hn2 : norm2.val < 4294967296 := by scalar_tac
  step as ⟨i5, hi5⟩
  step as ⟨i6, hi6⟩
  step as ⟨i7, hi7⟩
  rw [WP.dspec_ok]; trivial

/-- `compute_mu` followed by `verify_inner` on its result does not panic. -/
theorem verify_spec (hneg : WrappingNegSpec) (hcomp : CompDecodeSpec)
    (hk : Slice U8) (ctx : DomainContext) (id : HashIdentifier) (hv : Slice U8)
    (logn : U32) (h : Slice U16) (sig : Slice U8) (tmp_i16 : Slice I16) (tmp_u16 : Slice U16)
    (hhk : hk.length = 64) (hctx : ctx.length ≤ 255) (hid : id.length = 1 → id.val[0]!.val ≠ 254)
    (hlogn : logn.val ≤ 10) (hh : 2 ^ logn.val ≤ h.length)
    (hti : 2 ^ logn.val ≤ tmp_i16.length) (htu : 2 * 2 ^ logn.val ≤ tmp_u16.length) :
    (do
      let mu ← compute_mu hk ctx id hv
      fn_dsa_vrfy.verify_inner logn h sig mu.to_slice tmp_i16 tmp_u16) ⦃ _ => True ⦄div := by
  refine WP.dspec_bind (WP.spec_dspec _ _ _ (compute_mu_spec hk ctx id hv hhk hctx hid)) ?_
  intro mu _
  exact verify_inner_spec hneg hcomp logn h sig mu.to_slice tmp_i16 tmp_u16 hlogn hh
    (by scalar_tac) hti htu

end FNDSA512VerifyProofs

-- THIS FILE IS AI-ONLY
import fndsa512_verify.Proofs.Shake
import fndsa512_verify.Proofs.Decode

/-!
Public key decoding does not panic: `hashed_vrfykey_from_vrfykey`, `decode` of `VerifyingKey512`
and `FNDSA512PublicKey::from_bytes`.
-/

open Aeneas Aeneas.Std Result
open fastcrypto_pq fastcrypto_pq.fn_dsa_comm fastcrypto_pq.fn_dsa_comm.shake
open fastcrypto_pq.fn_dsa_vrfy

namespace FNDSA512VerifyProofs

theorem hashed_vrfykey_spec (vk : Slice U8) : hashed_vrfykey_from_vrfykey vk ⦃ _ => True ⦄ := by
  unfold hashed_vrfykey_from_vrfykey
  simp only
  let* ⟨sh, hsh⟩ ← shake_new_spec
  let* ⟨sh1, hsh1⟩ ← shake_inject_spec
  let* ⟨sh2, hsh2⟩ ← shake_flip_spec
  step as ⟨s, back⟩
  let* ⟨sh3, s1, hsh3, hs1⟩ ← shake_extract_spec

/-- A decoded public key: the degree is 9 and the coefficients are in the range `1..=q`. -/
def ValidKey (k : VerifyingKey512) : Prop :=
  k.logn.val = 9 ∧ ∀ j < 512, InRange16 k.h.val[j]!

theorem decode_spec (htry : OptionTrySpec) (src : Slice U8) :
    VerifyingKey512.Insts.Fn_dsa_vrfyVerifyingKey.decode src ⦃ r =>
      ∀ k, r = some k → ValidKey k ⦄ := by
  unfold VerifyingKey512.Insts.Fn_dsa_vrfyVerifyingKey.decode
  simp only
  let* ⟨hk⟩ ← hashed_vrfykey_spec
  simp [core.array.Array.index_mut, core.ops.index.IndexMutSlice, core.slice.index.Slice.index_mut]
  have hlen0 : (Array.repeat 512#usize 0#u16).to_slice.length = 512 := by scalar_tac
  let* ⟨o, s1, hdk⟩ ← decode_inner_spec htry 9#u32 9#u32 _ src (by simp) (by simp)
    (by rw [hlen0]; norm_num)
  obtain ⟨hs1len, hs1⟩ := hdk
  cases o with
  | none =>
    rw [htry.2.1]
    simp [htry.2.2]
  | some l =>
    rw [htry.1]
    obtain ⟨h1, h2, h3⟩ := hs1 l rfl
    simp
    have hl : l.val = 9 := by scalar_tac
    refine ⟨hl, fun j hj => ?_⟩
    simp only
    have e : s1.val.length = (512#usize).val := hs1len.trans hlen0
    rw [Array.from_slice_val _ _ e]
    exact h3 j (by rw [hl]; omega)

/-- `FNDSA512PublicKey::from_bytes` returns, and the key it accepts is valid. -/
theorem from_bytes_spec (htry : OptionTrySpec) (bytes : Slice U8) :
    fndsa512.FNDSA512PublicKey.Insts.FastcryptoTraitsToFromBytes.from_bytes bytes ⦃ r =>
      ∀ pk, r = core.result.Result.Ok pk → ValidKey pk.key ⦄ := by
  unfold fndsa512.FNDSA512PublicKey.Insts.FastcryptoTraitsToFromBytes.from_bytes
  step as ⟨r, r_post⟩
  cases r with
  | Err e =>
    simp [core.result.Result.map_err, core.result.Result.Insts.CoreOpsTry.branch,
      core.result.Result.Insts.CoreOpsTry_traitFromResidualResult.from_residual,
      fndsa512.ToFromBytesFNDSA512PublicKey.from_bytes.closure.Insts.CoreOpsFunctionFnOnceTupleTryFromSliceErrorFastCryptoError.call_once]
  | Ok val =>
    simp [core.result.Result.map_err, core.result.Result.Insts.CoreOpsTry.branch]
    step as ⟨s, s_post⟩
    let* ⟨o, ho⟩ ← decode_spec htry
    cases o with
    | none =>
      simp [core.option.Option.ok_or,
        core.result.Result.Insts.CoreOpsTry_traitFromResidualResult.from_residual]
    | some k =>
      simp [core.option.Option.ok_or]
      exact ho k rfl

end FNDSA512VerifyProofs

import fndsa512_verify.Assumptions
import fndsa512_verify.Proofs.Norm
import fndsa512_verify.Proofs.Ntt
import fndsa512_verify.Proofs.Key
import fndsa512_verify.Proofs.Hash
import fndsa512_verify.Proofs.Verify

/-!
The theorems about public key decoding and signature verification of FN-DSA-512. This file and
`Assumptions.lean`, which states the assumptions they take, are the claim of the proofs, so a
reviewer reads both in full. The files in `Proofs/` are lemmas, which Lean checks.

The theorems are about the Lean translation of the Rust code in `Generated/`. There, `f x ⦃ r => P r ⦄`
states that `f x` returns a value `r`, so it does not panic, and that `P r` holds. Arithmetic that
overflows counts as a panic, as in a Rust build with overflow checks. `f x ⦃ r => P r ⦄div` states
that `f x` does not panic, and that `P r` holds if it returns `r`; it allows `f x` to run forever.

The first theorem covers the whole of public key decoding. The second covers signature
verification from `compute_mu` on, given `CompDecodeSpec`. `README.md` lists what is left.
-/

open Aeneas Aeneas.Std Result
open fastcrypto_pq fastcrypto_pq.fn_dsa_comm.mq fastcrypto_pq.fn_dsa_comm.shake

namespace FNDSA512VerifyProofs

/-- Public key decoding does not panic. For every byte string, `FNDSA512PublicKey::from_bytes`
returns. If it returns a key, the degree of the key is `2^9` and its 512 coefficients are between
1 and `q`, which is the form that the functions on polynomials below take. The proof covers what
`from_bytes` calls: `decode` of `VerifyingKey512`, `decode_inner`, `modq_decode`,
`mqpoly_ext_to_int` and the SHAKE256 hash of the key. -/
theorem public_key_decoding_does_not_panic (htry : OptionTrySpec) (bytes : Slice U8) :
    fndsa512.FNDSA512PublicKey.Insts.FastcryptoTraitsToFromBytes.from_bytes bytes ⦃ r =>
      ∀ pk, r = core.result.Result.Ok pk →
        pk.key.logn.val = 9 ∧
        ∀ j < 512, 1 ≤ pk.key.h.val[j]!.val ∧ pk.key.h.val[j]!.val ≤ 12289 ⦄ :=
  from_bytes_spec htry bytes

/-- Signature verification does not panic. `VerifyingKey512::verify` computes `mu` with
`compute_mu` and calls `verify_inner` with it. For every signature `sig` and every message `hv`,
that computation does not panic, when the hashed key has 64 bytes, the context has at most 255
bytes, the hash identifier is not the single byte `0xFE`, `logn` is at most 10, and the slices
have at least `2^logn` coefficients (`h`, `tmp_i16`) and `2 · 2^logn` coefficients (`tmp_u16`).
The theorem does not state that the computation returns, because of the loop of `hash_to_point`. -/
theorem signature_verification_does_not_panic (hneg : WrappingNegSpec) (hcomp : CompDecodeSpec)
    (hk : Slice U8) (ctx : fn_dsa_comm.DomainContext) (id : fn_dsa_comm.HashIdentifier)
    (hv : Slice U8) (logn : U32) (h : Slice U16) (sig : Slice U8) (tmp_i16 : Slice I16)
    (tmp_u16 : Slice U16) (hhk : hk.length = 64) (hctx : ctx.length ≤ 255)
    (hid : id.length = 1 → id.val[0]!.val ≠ 254) (hlogn : logn.val ≤ 10)
    (hh : 2 ^ logn.val ≤ h.length) (hti : 2 ^ logn.val ≤ tmp_i16.length)
    (htu : 2 * 2 ^ logn.val ≤ tmp_u16.length) :
    (do
      let mu ← fn_dsa_comm.compute_mu hk ctx id hv
      fn_dsa_vrfy.verify_inner logn h sig mu.to_slice tmp_i16 tmp_u16) ⦃ _ => True ⦄div :=
  verify_spec hneg hcomp hk ctx id hv logn h sig tmp_i16 tmp_u16 hhk hctx hid hlogn hh hti htu

/-- SHAKE256 does not panic. The rate of SHAKE256 is 136 bytes. A context that takes input has
`flipped = false` and a position `ptr` below 136, and a context that gives output has
`flipped = true` and `ptr` at most 136. `new` gives a context that takes input, `inject` keeps
one, `flip` turns it into a context that gives output, and `extract` keeps one and leaves the
length of the output slice unchanged. -/
theorem shake256_does_not_panic :
    SHAKE.new 256#usize ⦃ r => r.flipped = false ∧ r.ptr.val < 136 ⦄ ∧
    (∀ (sh : SHAKE 256#usize) (src : Slice U8), sh.flipped = false ∧ sh.ptr.val < 136 →
      SHAKE.inject sh src ⦃ r => r.flipped = false ∧ r.ptr.val < 136 ⦄) ∧
    (∀ (sh : SHAKE 256#usize), sh.flipped = false ∧ sh.ptr.val < 136 →
      SHAKE.flip sh ⦃ r => r.flipped = true ∧ r.ptr.val ≤ 136 ⦄) ∧
    (∀ (sh : SHAKE 256#usize) (dst : Slice U8), sh.flipped = true ∧ sh.ptr.val ≤ 136 →
      SHAKE.extract sh dst ⦃ r =>
        (r.1.flipped = true ∧ r.1.ptr.val ≤ 136) ∧ r.2.length = dst.length ⦄) :=
  ⟨shake_new_spec, shake_inject_spec, shake_flip_spec, shake_extract_spec⟩

/-- `compute_mu` does not panic. It returns when the hashed key has 64 bytes, the context has at
most 255 bytes, and the hash identifier is not the single byte `0xFE`. `FNDSA512PublicKey::verify`
calls it with the 64 bytes of the hashed key, its domain separation tag and the identifier `[0]`. -/
theorem compute_mu_does_not_panic (hk : Slice U8) (ctx : fn_dsa_comm.DomainContext)
    (id : fn_dsa_comm.HashIdentifier) (hv : Slice U8) (hhk : hk.length = 64)
    (hctx : ctx.length ≤ 255) (hid : id.length = 1 → id.val[0]!.val ≠ 254) :
    fn_dsa_comm.compute_mu hk ctx id hv ⦃ _ => True ⦄ :=
  compute_mu_spec hk ctx id hv hhk hctx hid

/-- `hash_to_point` does not panic, for a nonce of 40 bytes and a `mu` of 64 bytes. If it returns,
the slice has kept its length and its coefficients are below `q`. The theorem does not state that
it returns: its loop takes values from SHAKE256 until enough of them are below 61445. -/
theorem hash_to_point_does_not_panic (nonce mu : Slice U8) (c : Slice U16)
    (hn : nonce.length = 40) (hmu : mu.length = 64) :
    fn_dsa_comm.hash_to_point nonce mu c ⦃ r =>
      r.length = c.length ∧ ∀ j < c.length, r.val[j]!.val ≤ 12288 ⦄div :=
  hash_to_point_spec nonce mu c hn hmu

/-- `modq_decode` does not panic. For a slice `h` of at most 1024 coefficients whose length is a
multiple of 4, and every byte string `d`, `modq_decode(d, h)` returns and leaves the length of `h`
unchanged. If it returns `Some`, every coefficient of the result is below `q`. -/
theorem modq_decode_does_not_panic (d : Slice U8) (h : Slice U16) (hlen : h.length ≤ 1024)
    (hmod : h.length % 4 = 0) :
    fn_dsa_comm.codec.modq_decode d h ⦃ r =>
      r.2.length = h.length ∧ ∀ v, r.1 = some v → ∀ j < h.length, r.2.val[j]!.val ≤ 12288 ⦄ :=
  modq_decode_spec d h hlen hmod

/-- The arithmetic modulo `q = 12289` does not panic. `fn_dsa_comm::mq` keeps a value modulo `q`
as a `u32` between 1 and `q`, where `q` stands for zero. On such `x` and `y`, the functions
`mq_add`, `mq_sub`, `mq_mmul` and `mq_half` return a value between 1 and `q`. `mq_mred` does so
on every `u32`. -/
theorem mq_arithmetic_does_not_panic (hneg : WrappingNegSpec) (x y z : U32)
    (hx : 1 ≤ x.val ∧ x.val ≤ 12289) (hy : 1 ≤ y.val ∧ y.val ≤ 12289) :
    mq_add x y ⦃ r => 1 ≤ r.val ∧ r.val ≤ 12289 ⦄ ∧
    mq_sub x y ⦃ r => 1 ≤ r.val ∧ r.val ≤ 12289 ⦄ ∧
    mq_mmul x y ⦃ r => 1 ≤ r.val ∧ r.val ≤ 12289 ⦄ ∧
    mq_half x ⦃ r => 1 ≤ r.val ∧ r.val ≤ 12289 ⦄ ∧
    mq_mred z ⦃ r => 1 ≤ r.val ∧ r.val ≤ 12289 ⦄ :=
  ⟨mq_add_spec x y hx hy, mq_sub_spec x y hx hy,
    mq_mmul_spec x y (le_trans (Nat.mul_le_mul hx.2 hy.2) (by norm_num)),
    mq_half_spec hneg x hx, mq_mred_spec z⟩

/-- `mqpoly_ext_to_int` does not panic. For `logn ≤ 10` and a slice `a` of at least `n = 2^logn`
coefficients, `mqpoly_ext_to_int(logn, a)` returns. It leaves the length of `a` and the
coefficients from `n` on unchanged, and replaces each zero among the first `n` coefficients
with `q`. -/
theorem mqpoly_ext_to_int_does_not_panic (logn : U32) (a : Slice U16) (hlogn : logn.val ≤ 10)
    (hlen : 2 ^ logn.val ≤ a.length) :
    mqpoly_ext_to_int logn a ⦃ r =>
      r.length = a.length ∧
      (∀ j < 2 ^ logn.val, r.val[j]!.val = if a.val[j]!.val = 0 then 12289 else a.val[j]!.val) ∧
      ∀ j, 2 ^ logn.val ≤ j → r.val[j]! = a.val[j]! ⦄ :=
  mqpoly_ext_to_int_spec logn a hlogn hlen

/-- `mqpoly_int_to_ext` does not panic. For `logn ≤ 10` and a slice `a` of at least `n = 2^logn`
coefficients, `mqpoly_int_to_ext(logn, a)` returns. It leaves the length of `a` and the
coefficients from `n` on unchanged. Each of the first `n` coefficients that was between 1 and `q`
is at most `q - 1` in the result. -/
theorem mqpoly_int_to_ext_does_not_panic (logn : U32) (a : Slice U16) (hlogn : logn.val ≤ 10)
    (hlen : 2 ^ logn.val ≤ a.length) :
    mqpoly_int_to_ext logn a ⦃ r =>
      r.length = a.length ∧
      (∀ j < 2 ^ logn.val, 1 ≤ a.val[j]!.val ∧ a.val[j]!.val ≤ 12289 → r.val[j]!.val ≤ 12288) ∧
      ∀ j, 2 ^ logn.val ≤ j → r.val[j]! = a.val[j]! ⦄ :=
  mqpoly_int_to_ext_spec logn a hlogn hlen

/-- `mqpoly_signed_to_ext` does not panic. For `logn ≤ 10`, slices `v` and `d` of at least
`n = 2^logn` coefficients, and the first `n` coefficients of `v` at most 840 in absolute value,
`mqpoly_signed_to_ext(logn, v, d)` returns. It leaves the length of `d` and the coefficients from
`n` on unchanged, and the first `n` coefficients of the result are at most `q - 1`. The decoding
of a signature gives coefficients that are at most 840 in absolute value. -/
theorem mqpoly_signed_to_ext_does_not_panic (logn : U32) (v : Slice I16) (d : Slice U16)
    (hlogn : logn.val ≤ 10) (hlen : 2 ^ logn.val ≤ d.length) (hlenv : 2 ^ logn.val ≤ v.length)
    (hv : ∀ j < 2 ^ logn.val, -840 ≤ v.val[j]!.val ∧ v.val[j]!.val ≤ 840) :
    mqpoly_signed_to_ext logn v d ⦃ r =>
      r.length = d.length ∧
      (∀ j < 2 ^ logn.val, r.val[j]!.val ≤ 12288) ∧
      ∀ j, 2 ^ logn.val ≤ j → r.val[j]! = d.val[j]! ⦄ :=
  mqpoly_signed_to_ext_spec logn v d hlogn hlen hlenv hv

/-- The NTT and its inverse do not panic. For `logn ≤ 10` and a slice `a` of at least
`n = 2^logn` coefficients, of which the first `n` are between 1 and `q`, `mqpoly_int_to_NTT(logn, a)`
and `mqpoly_NTT_to_int(logn, a)` return a slice of the same length whose first `n` coefficients
are between 1 and `q`. -/
theorem mqpoly_NTT_does_not_panic (hneg : WrappingNegSpec) (logn : U32) (a : Slice U16)
    (hlogn : logn.val ≤ 10) (hlen : 2 ^ logn.val ≤ a.length)
    (ha : ∀ j < 2 ^ logn.val, 1 ≤ a.val[j]!.val ∧ a.val[j]!.val ≤ 12289) :
    mqpoly_int_to_NTT logn a ⦃ r =>
      r.length = a.length ∧ ∀ j < 2 ^ logn.val, 1 ≤ r.val[j]!.val ∧ r.val[j]!.val ≤ 12289 ⦄ ∧
    mqpoly_NTT_to_int logn a ⦃ r =>
      r.length = a.length ∧ ∀ j < 2 ^ logn.val, 1 ≤ r.val[j]!.val ∧ r.val[j]!.val ≤ 12289 ⦄ :=
  ⟨mqpoly_int_to_NTT_spec logn a hlogn hlen ha, mqpoly_NTT_to_int_spec hneg logn a hlogn hlen ha⟩

/-- `mqpoly_mul_ntt` does not panic. For `logn ≤ 10` and slices `a` and `b` of at least
`n = 2^logn` coefficients, of which the first `n` of `a` are between 1 and `q`,
`mqpoly_mul_ntt(logn, a, b)` returns. It leaves the length of `a` and the coefficients from `n`
on unchanged, and the first `n` coefficients of the result are between 1 and `q`. There is no
condition on the coefficients of `b`. -/
theorem mqpoly_mul_ntt_does_not_panic (logn : U32) (a b : Slice U16) (hlogn : logn.val ≤ 10)
    (hlen : 2 ^ logn.val ≤ a.length) (hlenb : 2 ^ logn.val ≤ b.length)
    (ha : ∀ j < 2 ^ logn.val, 1 ≤ a.val[j]!.val ∧ a.val[j]!.val ≤ 12289) :
    mqpoly_mul_ntt logn a b ⦃ r =>
      r.length = a.length ∧
      (∀ j < 2 ^ logn.val, 1 ≤ r.val[j]!.val ∧ r.val[j]!.val ≤ 12289) ∧
      ∀ j, 2 ^ logn.val ≤ j → r.val[j]! = a.val[j]! ⦄ :=
  mqpoly_mul_ntt_spec logn a b hlogn hlen hlenb ha

/-- `mqpoly_sub_int` does not panic. For `logn ≤ 10` and slices `a` and `b` of at least
`n = 2^logn` coefficients, of which the first `n` of each are between 1 and `q`,
`mqpoly_sub_int(logn, a, b)` returns. It leaves the length of `a` and the coefficients from `n`
on unchanged, and the first `n` coefficients of the result are between 1 and `q`. -/
theorem mqpoly_sub_int_does_not_panic (logn : U32) (a b : Slice U16) (hlogn : logn.val ≤ 10)
    (hlen : 2 ^ logn.val ≤ a.length) (hlenb : 2 ^ logn.val ≤ b.length)
    (ha : ∀ j < 2 ^ logn.val, 1 ≤ a.val[j]!.val ∧ a.val[j]!.val ≤ 12289)
    (hb : ∀ j < 2 ^ logn.val, 1 ≤ b.val[j]!.val ∧ b.val[j]!.val ≤ 12289) :
    mqpoly_sub_int logn a b ⦃ r =>
      r.length = a.length ∧
      (∀ j < 2 ^ logn.val, 1 ≤ r.val[j]!.val ∧ r.val[j]!.val ≤ 12289) ∧
      ∀ j, 2 ^ logn.val ≤ j → r.val[j]! = a.val[j]! ⦄ :=
  mqpoly_sub_int_spec logn a b hlogn hlen hlenb ha hb

/-- The squared norms do not panic. For `logn ≤ 10` and `n = 2^logn`:

* `signed_poly_sqnorm(logn, a)` returns a value of at most `n · 840²` when `a` has at least `n`
  coefficients and the first `n` are at most 840 in absolute value.
* `mqpoly_sqnorm_binf(logn, b)` returns when `b` has at least `n` coefficients and the first `n`
  are at most `q - 1`. -/
theorem sqnorm_does_not_panic (hneg : WrappingNegSpec) (logn : U32) (a : Slice I16)
    (b : Slice U16) (hlogn : logn.val ≤ 10) (hlena : 2 ^ logn.val ≤ a.length)
    (hlenb : 2 ^ logn.val ≤ b.length)
    (ha : ∀ j < 2 ^ logn.val, -840 ≤ a.val[j]!.val ∧ a.val[j]!.val ≤ 840)
    (hb : ∀ j < 2 ^ logn.val, b.val[j]!.val ≤ 12288) :
    signed_poly_sqnorm logn a ⦃ r => r.val ≤ 2 ^ logn.val * 705600 ⦄ ∧
    mqpoly_sqnorm_binf logn b ⦃ _ => True ⦄ :=
  ⟨signed_poly_sqnorm_spec logn a hlogn hlena ha, mqpoly_sqnorm_binf_spec hneg logn b hlogn hlenb hb⟩

end FNDSA512VerifyProofs

#print axioms FNDSA512VerifyProofs.public_key_decoding_does_not_panic
#print axioms FNDSA512VerifyProofs.signature_verification_does_not_panic
#print axioms FNDSA512VerifyProofs.shake256_does_not_panic
#print axioms FNDSA512VerifyProofs.compute_mu_does_not_panic
#print axioms FNDSA512VerifyProofs.hash_to_point_does_not_panic
#print axioms FNDSA512VerifyProofs.modq_decode_does_not_panic
#print axioms FNDSA512VerifyProofs.mq_arithmetic_does_not_panic
#print axioms FNDSA512VerifyProofs.mqpoly_ext_to_int_does_not_panic
#print axioms FNDSA512VerifyProofs.mqpoly_int_to_ext_does_not_panic
#print axioms FNDSA512VerifyProofs.mqpoly_signed_to_ext_does_not_panic
#print axioms FNDSA512VerifyProofs.mqpoly_NTT_does_not_panic
#print axioms FNDSA512VerifyProofs.mqpoly_mul_ntt_does_not_panic
#print axioms FNDSA512VerifyProofs.mqpoly_sub_int_does_not_panic
#print axioms FNDSA512VerifyProofs.sqnorm_does_not_panic

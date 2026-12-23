<!-- THIS FILE IS AI-ONLY -->
# FN-DSA-512 public key decoding and signature verification

Proofs that public key decoding and signature verification of `fastcrypto_pq::fndsa512` do not
panic, against a Lean translation of the Rust code made by
[Charon and Aeneas](https://github.com/AeneasVerif/aeneas). The Rust code carries no annotations.

The translation starts at `FNDSA512PublicKey::from_bytes` and at the `verify` of `fn-dsa-vrfy`
that `FNDSA512PublicKey::verify` calls, and follows the calls into the `fn-dsa-vrfy` and
`fn-dsa-comm` crates, at the versions in `Cargo.lock`. Aeneas does not translate
`FNDSA512PublicKey::verify` itself, because it takes references to constants. Its output also
lacks the `verify` of `fn-dsa-vrfy`, without a reported error, so on the verification side the
translation has `verify_inner`, `compute_mu` and what they call.

In the translation, arithmetic that overflows counts as a panic, as in a Rust build with overflow
checks. So a function that is proved not to panic does not panic with or without those checks.

The theorems are in `Theorems.lean` and their assumptions in `Assumptions.lean`, whose Lean docs
are the precise statements. `Proofs/` has the lemmas and `Generated/` the translation.

## Theorems

In `Theorems.lean`. `q` is 12289.

1. **`public_key_decoding_does_not_panic`.** For every byte string,
   `FNDSA512PublicKey::from_bytes` returns. A key that it returns has degree `2^9` and 512
   coefficients between 1 and `q`. This covers all the code that `from_bytes` runs.
2. **`signature_verification_does_not_panic`.** For every signature and every message,
   `compute_mu` followed by `verify_inner` on its result does not panic, with arguments of the
   sizes that `VerifyingKey512::verify` passes. It takes `CompDecodeSpec`. It does not state that
   the computation returns, because of the loop of `hash_to_point`.
3. **`shake256_does_not_panic`.** `new`, `inject`, `flip` and `extract` of SHAKE256 return, on a
   context whose position in the block is within the rate of 136 bytes, and give such a context.
4. **`modq_decode_does_not_panic`.** `modq_decode` returns for every byte string and every slice
   of at most 1024 coefficients whose length is a multiple of 4. If it accepts, every coefficient
   is below `q`.
5. **`mq_arithmetic_does_not_panic`.** `mq_add`, `mq_sub`, `mq_mmul` and `mq_half` return a value
   between 1 and `q` when their arguments are between 1 and `q`. `mq_mred` does so on every
   `u32`.

The theorems 6 to 12 are about a slice of at least `n = 2^logn` coefficients with `logn ≤ 10`.
Each function returns and leaves the length of the slice it writes unchanged.

6. **`mqpoly_ext_to_int_does_not_panic`.** `mqpoly_ext_to_int` replaces each zero among the first
   `n` coefficients with `q`.
7. **`mqpoly_int_to_ext_does_not_panic`.** `mqpoly_int_to_ext` maps each coefficient between 1
   and `q` to a value of at most `q - 1`.
8. **`mqpoly_signed_to_ext_does_not_panic`.** `mqpoly_signed_to_ext` gives coefficients of at most
   `q - 1` when its input coefficients are at most 840 in absolute value.
9. **`mqpoly_NTT_does_not_panic`.** `mqpoly_int_to_NTT` and `mqpoly_NTT_to_int` give coefficients
   between 1 and `q` when the input coefficients are between 1 and `q`.
10. **`mqpoly_mul_ntt_does_not_panic`.** `mqpoly_mul_ntt(logn, a, b)` gives coefficients between 1
   and `q` when the coefficients of `a` are between 1 and `q`. There is no condition on `b`.
11. **`mqpoly_sub_int_does_not_panic`.** `mqpoly_sub_int` gives coefficients between 1 and `q`
    when the coefficients of both arguments are between 1 and `q`.
12. **`sqnorm_does_not_panic`.** `signed_poly_sqnorm` returns at most `n · 840²` when the
    coefficients are at most 840 in absolute value. `mqpoly_sqnorm_binf` returns when the
    coefficients are at most `q - 1`.

13. **`compute_mu_does_not_panic`.** `compute_mu` returns when the hashed key has 64 bytes, the
    context has at most 255 bytes and the hash identifier is not the byte `0xFE`.
14. **`hash_to_point_does_not_panic`.** `hash_to_point` does not panic, and coefficients that it
    returns are below `q`. The theorem does not state that it returns: its loop ends only when
    SHAKE256 has given enough values below 61445.

The theorems 3 to 14 are the lemmas of the first two, stated for a reader who wants the
conditions on each function.

## What is assumed

In `Assumptions.lean`. The first two are about functions of the Rust standard library that the
Aeneas library does not model.

* **`WrappingNegSpec`**, for `mq_half` and `mqpoly_sqnorm_binf`: `u32::wrapping_neg` returns `-x`
  modulo `2^32`, as Rust documents.
* **`OptionTrySpec`**, for public key decoding: the `?` operator on an `Option` continues with
  `x` on `Some(x)` and returns `None` on `None`, as Rust documents.
* **`CompDecodeSpec`**, for signature verification: `comp_decode`, which decodes the signature,
  returns and leaves the length of its output slice unchanged, and when it accepts, every
  coefficient is at most 840 in absolute value. Aeneas does not translate `comp_decode`, because
  it returns from inside a loop, so no proof here checks this against the Rust code.

The lemmas about 32-bit words are proved with Lean's `bv_decide`. It checks the certificate of a
SAT solver with compiled Lean code, so these proofs also trust the Lean compiler. Each such lemma
shows up in the axiom reports as an axiom whose name contains `_native.bv_decide`.

## What is not proved

* `fn_dsa_comm::codec::comp_decode` is assumed, as `CompDecodeSpec` states.
* The translation lacks the `verify` of `fn-dsa-vrfy` and `FNDSA512PublicKey::verify`. The first
  makes two buffers of 512 and 1024 coefficients, calls `compute_mu` and calls `verify_inner`
  with slices of the key and the buffers. The second calls the first and maps `false` to an
  error. No theorem covers these lines.
* That signature verification returns. The loop of `hash_to_point` ends only when SHAKE256 has
  given enough values below 61445.
* The translation is of the code that `fastcrypto-pq` builds, which sets the `no_avx2` feature
  of the `fn-dsa` crates. The AVX2 code of those crates is not translated.

## Files

| File | Contents |
|---|---|
| `Theorems.lean` | The theorems, and their axiom reports. |
| `Assumptions.lean` | The assumptions. |
| `Proofs/` | The lemmas: the arithmetic modulo `q` (`Mq.lean`), the functions that map each coefficient (`Poly.lean`), the squared norms and `mqpoly_signed_to_ext` (`Norm.lean`), the NTT and its inverse (`Ntt.lean`), `modq_decode` (`Codec.lean`), SHAKE256 (`Shake.lean`, which takes a few minutes to check), `decode_inner` (`Decode.lean`), the decoding of a key (`Key.lean`), `compute_mu` and `hash_to_point` (`Hash.lean`), and `verify_inner` (`Verify.lean`). `Tactics.lean` has a tactic that `Shake.lean` uses. |
| `Generated/` | The translation. |
| `extract.sh` | Regenerates `Generated/`: get `charon` and `aeneas` from the Aeneas release it names and run `CHARON=... AENEAS=... ./extract.sh`. Aeneas takes about five minutes. |

The workflow `FN-DSA-512 Verify Lean Proof` (with `lean-proof.yml`) runs `extract.sh`, fails if
`Generated/` is out of date, builds the proofs, and fails if an axiom report is absent or lists an
axiom other than Lean's three, the undefined functions that the assumptions are about, and
those of `bv_decide` (a `sorry`
shows up as the axiom `sorryAx`).

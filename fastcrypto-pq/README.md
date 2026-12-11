# fastcrypto-pq

Post-quantum signature schemes behind fastcrypto's traits: ML-DSA (FIPS 204) at the
ML-DSA-44 and ML-DSA-65 parameter sets, where ML-DSA-65 is the scheme Sui is integrating
for quantum-safe accounts, and the SLH-DSA (FIPS 205) building blocks for hash-based
signatures. ML-DSA-44 is behind the `mldsa44` feature, which is off by default. FN-DSA-512
(draft FIPS 206) is behind the `experimental` feature, also off by default.

> [!WARNING]
> This crate has not been audited and is not ready for production use.

## How it fits together

```mermaid
flowchart LR
    A["mldsa-native<br/>(verified C)"] --> B["mysten-mldsa-native-rs<br/>(Rust wrapper)"] --> C["fastcrypto-pq<br/>(this crate)"] --> D["Sui"]
```

The wrapper is a separate crate because it needs a C toolchain; consumers who only want
fastcrypto's classical schemes do not pay that cost. On
the ML-DSA side this crate adds no cryptography of its own, only the trait
implementations, serialization, and the key-management contract the rest of Sui
relies on. The SLH-DSA side is implemented here directly, in pure Rust. FN-DSA-512 is
pure Rust too, through Thomas Pornin's `fn-dsa` crate; as with ML-DSA, this crate adds
only the trait layer and the key-management contract.

## The trait layer's contract

- `MLDSA44KeyPair`, `MLDSA44PrivateKey`, `MLDSA44PublicKey`, and `MLDSA44Signature`,
  and their `MLDSA65*` counterparts, implement the same fastcrypto traits as the
  classical schemes (`KeyPair`, `Signer`, `VerifyingKey`, `ToFromBytes`), so call sites
  treat ML-DSA like Ed25519 with larger byte arrays.
- The private key's serialized form is the 32-byte FIPS 204 seed, so wallets store and
  back up exactly what they do today. Deserializing a key pair re-derives the public
  key from the seed; a mismatched pair cannot be constructed. The seed has the same
  form at both parameter sets and does not record which one it belongs to, so callers
  track the scheme, as they already do for the classical schemes' 32-byte keys.
- Signing is hedged, the FIPS 204 default: fresh OS randomness for every signature, so
  signatures are neither reproducible nor unique for a given key and message. The FIPS 204
  context string is frozen to the empty string.
- Serialization is the raw encoding: bincode, BCS, and `as_ref()` produce identical
  bytes, and the human-readable serde form is base64.
- Sizes: ML-DSA-44 public key 1,312 B, signature 2,420 B; ML-DSA-65 public key 1,952 B,
  signature 3,309 B; the private key is 32 B at both.

## SLH-DSA (FIPS 205)

`src/sphincs/` is a hand-written Rust implementation of the SLH-DSA building blocks:
WOTS+ one-time signatures, FORS, XMSS, and the hypertree. The top-level FIPS 205
sign/verify API is in progress on the `feat/slh-dsa-toplevel` branch and lands here
next.

At the parameter set Sui plans for vaults, SLH-DSA-SHA2-128s: public key 32 B,
signature 7,856 B. The full FIPS 205 and draft SP 800-230 parameter tables are in
[src/sphincs/README.md](src/sphincs/README.md).

Measured through this implementation on an Apple M2 Max (pure Rust; treat timings as
an upper bound): key generation 105.5 ms, sign 805 ms, verify 761 µs. Slow signing
and a signature that caching cannot shrink are why this scheme targets Move
smart-contract vaults rather than the native transaction path.

## FN-DSA-512 (draft FIPS 206)

`src/fndsa512/` puts FN-DSA-512 (formerly Falcon) behind the same traits, on top of
[`fn-dsa`](https://github.com/pornin/rust-fn-dsa) 0.4.0. FIPS 206 has not been
published: `fn-dsa` implements its author's best guess at the draft and promises no
compatibility before its 1.0, so it is pinned exactly and keys and signatures made now
may not be accepted by the final standard.

Where its contract differs from ML-DSA's:

- The private key is the 1,345-byte encoded signing key (f, g, F and a 64-byte hash of
  the public key), not a seed: the draft does not fix how a seed expands into a key pair,
  so a seed would tie the key to one implementation of key generation. Decoding
  re-derives the public key and rejects a key whose stored hash does not match, or whose
  recomputed G is out of range.
- A public key is decoded when it is parsed, so malformed keys fail at deserialization
  rather than at verification.
- The domain-separation context is empty and messages are signed raw, without
  pre-hashing. Signing is hedged.
- Sizes: public key 897 B, signature 666 B (always padded to this length, with one valid
  encoding), private key 1,345 B.

Two open issues in `fn-dsa` 0.4.0 affect x86-64:

- Its AVX2 signing-key decoder does not check that G is in range
  ([pornin/rust-fn-dsa#13](https://github.com/pornin/rust-fn-dsa/issues/13)), so this
  crate turns on `fn-dsa-sign`'s `no_avx2` feature: private-key decoding and signing run
  without AVX2 on x86-64. Verification still uses AVX2.
- Key generation is not constant time when compiled for x86-64 by current compilers
  ([pornin/rust-fn-dsa#14](https://github.com/pornin/rust-fn-dsa/issues/14)).

Measured through this crate on an Apple M1 Pro: sign 229 µs, verify 17 µs, key
generation 3.8 ms. Signing decodes the private key each time, about a quarter of
its cost.

## Testing

```bash
# everything: all schemes and parameter sets
cargo test -p fastcrypto-pq --features native,mldsa44,experimental

# only the SLH-DSA building blocks
cargo test -p fastcrypto-pq sphincs
```

Beyond trait mechanics, CI pins the wire format itself. At both parameter sets,
Wycheproof's verify and sign-from-seed vectors run through the trait layer, and the
public key derived from each seed must match byte for byte. For ML-DSA-65, interop
vectors produced by `@noble/post-quantum`, an independent TypeScript implementation of
FIPS 204, must also reproduce byte for byte through this crate and the wrapper, and its
signatures must verify here. The ML-DSA known-answer tests live in the wrapper
repository; the sphincs module's tests live inline with the module. For FN-DSA-512,
vectors produced by c-fn-dsa, Pornin's C implementation of the same draft, must decode to
the same public keys and verify here.

## Benchmarks

```bash
# ML-DSA-65: sign, verify, key generation, serde
cargo bench -p fastcrypto-pq --features native --bench mldsa65

# ML-DSA-44: the same
cargo bench -p fastcrypto-pq --features native,mldsa44 --bench mldsa44

# FN-DSA-512: the same
cargo bench -p fastcrypto-pq --features experimental --bench fndsa512

# WOTS+ one-time signatures across parameter sets
cargo bench -p fastcrypto-pq --bench winternitz_ots
```

Measured through this crate on an Apple M2 Max, medians:

|                | Ed25519 | ML-DSA-65 (`native`) | ML-DSA-65 (portable C) |
| -------------- | ------- | -------------------- | ---------------------- |
| Sign           | 13 µs   | 66 µs                | 189 µs                 |
| Verify         | 28 µs   | 24 µs                | 57 µs                  |
| Key generation | 11 µs   | 27 µs                | 73 µs                  |

Verification, the cost validators pay per transaction, is at parity with Ed25519. The
`native` feature forwards to the wrapper's formally verified NEON (aarch64) and AVX2
(x86_64) backends behind a runtime CPU probe; outputs are byte-identical across
backends, which the tests check.

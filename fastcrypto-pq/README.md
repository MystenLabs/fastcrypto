# fastcrypto-pq

Post-quantum signature schemes behind fastcrypto's traits: ML-DSA (FIPS 204) at the
ML-DSA-44 and ML-DSA-65 parameter sets, where ML-DSA-65 is the scheme Sui is integrating
for quantum-safe accounts, a custom scheme based on FN-DSA-512 (the unpublished FIPS 206),
and the SLH-DSA (FIPS 205) building blocks for hash-based signatures. ML-DSA-44 is behind
the `mldsa44` feature and the FN-DSA-512 scheme behind the `fndsa512` feature. Both are off
by default.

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
pure Rust too, through Thomas Pornin's `fn-dsa` crates; this crate adds the trait layer,
the key-management contract, a domain separation tag and a check of the public key hash.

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
- `slip10::derive_mldsa65_keypair` derives an ML-DSA-65 key pair from a BIP-39 seed
  along a hardened SLIP-0010 path, per
  [satoshilabs/slips#1968](https://github.com/satoshilabs/slips/pull/1968): the node
  secret is the FIPS 204 seed.

## SLH-DSA (FIPS 205)

`src/sphincs/` is a hand-written Rust implementation of the SLH-DSA building blocks:
WOTS+ one-time signatures, FORS, XMSS, and the hypertree. The top-level FIPS 205
sign/verify API is not here yet: a draft is on the `feat/slh-dsa-toplevel` branch,
written against the module's earlier location in the `fastcrypto` crate.

At the parameter set Sui plans for vaults, SLH-DSA-SHA2-128s: public key 32 B,
signature 7,856 B. The full FIPS 205 and draft SP 800-230 parameter tables are in
[src/sphincs/README.md](src/sphincs/README.md).

Measured through that branch's top-level API on an Apple M2 Max (pure Rust; treat
timings as an upper bound): key generation 105.5 ms, sign 805 ms, verify 761 µs. Slow
signing and a signature that caching cannot shrink are why this scheme targets Move
smart-contract vaults rather than the native transaction path.

## FN-DSA-512 (custom scheme)

`src/fndsa512/` wraps version 0.4.0 of the
[`fn-dsa`](https://github.com/pornin/rust-fn-dsa) crates, which implement FN-DSA-512
(formerly Falcon), behind the same traits.

- This is a custom scheme, defined by `fn-dsa` 0.4.0 and the domain separation tag
  `SUI_FNDSA512_V1`. It is not compatible with any other FN-DSA or Falcon scheme, or with the
  final standard. `fn-dsa` promises no compatibility between versions, so a version that
  changes keys or signatures is another scheme and needs another tag.
- Private keys are trusted. Only use keys that come from key generation: signing with a
  crafted one may panic or never return.
- A private key is stored as the encoded signing key, not as a seed. A key pair is stored as
  its private key, and the public key is derived from it.
- A malformed public key is rejected when it is decoded, and a malformed signature when it
  is verified.
- Signing is not deterministic, so two signatures of the same message differ.
- Signing and private key decoding each use about 190 kB of stack in a release build, and up
  to 510 kB in a debug build.

Sizes:

|             | FN-DSA-512 |
| ----------- | ---------- |
| Public key  | 897 B      |
| Private key | 1,345 B    |
| Signature   | 666 B      |

Benchmarks, measured on an Apple M1 Pro:

|                      | FN-DSA-512 |
| -------------------- | ---------- |
| Sign                 | 210 µs     |
| Verify               | 16 µs      |
| Key generation       | 3.6 ms     |
| Private key decoding | 57 µs      |

## Testing

```bash
# everything: all schemes and parameter sets
cargo test -p fastcrypto-pq --features native,mldsa44,fndsa512

# only the SLH-DSA building blocks
cargo test -p fastcrypto-pq sphincs
```

Beyond trait mechanics, CI pins the wire format itself. At both parameter sets,
Wycheproof's verify and sign-from-seed vectors run through the trait layer, and the
public key derived from each seed must match byte for byte. For ML-DSA-65, interop
vectors produced by `@noble/post-quantum`, an independent TypeScript implementation of
FIPS 204, must also reproduce byte for byte through this crate and the wrapper, and its
signatures must verify here. The ML-DSA known-answer tests live in the wrapper
repository; the sphincs module's tests live inline with the module. For FN-DSA-512, the
seeds in vectors produced by c-fn-dsa, Pornin's C implementation of the same scheme, must
give the same keys and signatures byte for byte, and signatures exactly at and just past
each limit that verification checks must be accepted and rejected.

## Benchmarks

```bash
# ML-DSA-65: sign, verify, key generation, serde
cargo bench -p fastcrypto-pq --features native --bench mldsa65

# ML-DSA-44: the same
cargo bench -p fastcrypto-pq --features native,mldsa44 --bench mldsa44

# FN-DSA-512: the same
cargo bench -p fastcrypto-pq --features fndsa512 --bench fndsa512

# WOTS+ one-time signatures across parameter sets
cargo bench -p fastcrypto-pq --bench winternitz_ots

# Ed25519, for comparison: it lives in the fastcrypto crate
cargo bench -p fastcrypto --features experimental --bench crypto -- 'Ed25519$'
```

Measured on an Apple M1 Pro, medians. ML-DSA uses the `native` backend except in the
portable C column:

|                | Ed25519 | ML-DSA-44 | ML-DSA-65 | ML-DSA-65 (portable C) | FN-DSA-512 |
| -------------- | ------- | --------- | --------- | ---------------------- | ---------- |
| Sign           | 13 µs   | 60 µs     | 73 µs     | 215 µs                 | 210 µs     |
| Verify         | 33 µs   | 17 µs     | 26 µs     | 63 µs                  | 16 µs      |
| Key generation | 12 µs   | 17 µs     | 29 µs     | 76 µs                  | 3.6 ms     |

Verification, the cost validators pay per transaction, is no slower than Ed25519's for
any of the post-quantum schemes, with ML-DSA on the `native` backend. FN-DSA-512
verifies as fast as ML-DSA-44 with a signature under a third the size, but signs over
three times slower and takes milliseconds to generate a key. The `native` feature
forwards to the wrapper's formally verified NEON (aarch64) and AVX2 (x86_64) backends
behind a runtime CPU probe; outputs are byte-identical across backends, which the tests
check.

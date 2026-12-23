// Copyright (c) 2022, Mysten Labs, Inc.
// SPDX-License-Identifier: Apache-2.0

/// FIPS 205 Section 11.2.1 — SHA2-based tweakable hash functions for security category 1 (n=16).
///
/// F, H, T_l, and PRF all share the same core:
///   Trunc_n(SHA-256(PK.seed ‖ toByte(0, 64-n) ‖ ADRSc ‖ M))
///
/// TODO: this only covers the n=16 SHA2 instantiation. Extend to cover:
///   - n ≥ 24 (SHA2-192/256): H and T_l switch to SHA-512 with 128-byte block
///     pad (toByte(0, 128-n)); F and PRF stay on SHA-256. See FIPS 205 §11.2.1.
///   - SLH-DSA-SHAKE-*: the SHAKE256-based construction from §11.2.2, which
///     replaces the whole family with a single XOF — no SHA-256/SHA-512 split,
///     no 64-n padding.
use digest::Digest;
use sha2::Sha256;

use super::Adrs;

const SHA256_BLOCK: usize = 64;
const SHA256_DIGEST_LEN: usize = 32;
const ZERO_PAD: [u8; SHA256_BLOCK] = [0u8; SHA256_BLOCK];

/// Precomputes the first 64-byte SHA-256 block (`PK.seed ‖ toByte(0, 64-n)`)
/// once per `pk_seed`, avoiding redundant compression of the fixed prefix on
/// every tweakable hash call.
#[derive(Clone)]
pub struct TweakableHasher {
    base: Sha256,
    n: usize,
}

impl TweakableHasher {
    pub fn new(pk_seed: &[u8]) -> Self {
        let n = pk_seed.len();
        assert!(n <= SHA256_DIGEST_LEN, "pk_seed length must be <= 32");
        let mut base = Sha256::new();
        base.update(pk_seed);
        base.update(&ZERO_PAD[..SHA256_BLOCK - n]);
        Self { base, n }
    }

    pub fn n(&self) -> usize {
        self.n
    }

    /// Start a tweakable hash with the precomputed `pk_seed` midstate and `ADRSc`.
    #[inline]
    pub fn start_hash(&self, adrs: Adrs) -> Sha256 {
        let mut hasher = self.base.clone();
        hasher.update(adrs.compress());
        hasher
    }

    /// Finalize `hasher` and copy the truncated `n`-byte digest into `out`.
    #[inline]
    pub fn finalize_into(&self, hasher: Sha256, out: &mut [u8]) {
        out[..self.n].copy_from_slice(&hasher.finalize()[..self.n]);
    }

    /// Compute `Trunc_n(SHA-256(PK.seed ‖ toByte(0, 64-n) ‖ ADRSc ‖ m))` into `out`.
    #[inline]
    pub fn hash_into(&self, adrs: Adrs, m: &[u8], out: &mut [u8]) {
        let mut hasher = self.start_hash(adrs);
        hasher.update(m);
        self.finalize_into(hasher, out);
    }

    /// Compute `Trunc_n(SHA-256(PK.seed ‖ toByte(0, 64-n) ‖ ADRSc ‖ m))` into a new `Vec<u8>`.
    #[inline]
    pub fn hash(&self, adrs: Adrs, m: &[u8]) -> Vec<u8> {
        let mut out = vec![0u8; self.n];
        self.hash_into(adrs, m, &mut out);
        out
    }

    /// Compute `Trunc_n(SHA-256(PK.seed ‖ toByte(0, 64-n) ‖ ADRSc ‖ left ‖ right))`
    /// without concatenating `left` and `right` into a temporary buffer.
    #[inline]
    pub fn hash_pair(&self, adrs: Adrs, left: &[u8], right: &[u8]) -> Vec<u8> {
        let mut hasher = self.start_hash(adrs);
        hasher.update(left);
        hasher.update(right);
        hasher.finalize()[..self.n].to_vec()
    }
}

/// Core shared by F, H, T_l, and PRF:
///   Trunc_n(SHA-256(PK.seed ‖ toByte(0, 64-n) ‖ ADRSc ‖ M))
pub fn tweakable_hash(pk_seed: &[u8], adrs: Adrs, m: &[u8]) -> Vec<u8> {
    TweakableHasher::new(pk_seed).hash(adrs, m)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_tweakable_hasher_matches_reference() {
        for n in [16usize, 24, 32] {
            let pk_seed: Vec<u8> = (0..n).map(|i| 0xA0u8.wrapping_add(i as u8)).collect();
            let adrs = Adrs::new().with_xmss_height(3u32).with_xmss_index(42);
            let left: Vec<u8> = (0..n).map(|i| 0x10u8.wrapping_add(i as u8)).collect();
            let right: Vec<u8> = (0..n).map(|i| 0x20u8.wrapping_add(i as u8)).collect();
            let combined = [left.as_slice(), right.as_slice()].concat();

            let mut ref_hasher = Sha256::new();
            ref_hasher.update(&pk_seed);
            ref_hasher.update(&ZERO_PAD[..SHA256_BLOCK - n]);
            ref_hasher.update(adrs.compress());
            ref_hasher.update(&combined);
            let expected = ref_hasher.finalize()[..n].to_vec();

            let hasher = TweakableHasher::new(&pk_seed);
            assert_eq!(tweakable_hash(&pk_seed, adrs, &combined), expected);
            assert_eq!(hasher.hash(adrs, &combined), expected);
            assert_eq!(hasher.hash_pair(adrs, &left, &right), expected);
        }
    }
}

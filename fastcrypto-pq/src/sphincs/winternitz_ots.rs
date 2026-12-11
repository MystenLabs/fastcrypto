// Copyright (c) 2022, Mysten Labs, Inc.
// SPDX-License-Identifier: Apache-2.0

//! WOTS+ implementation from FIPS-205.
//!
//! Most functions in this file take an Address as input. Callers must ensure it encodes:
//!     (i) the XMSS tree's address (layer & tree), and
//!     (ii) the WOTS+ keypair address within the XMSS tree.

use digest::Digest;

use crate::sphincs::hash::TweakableHasher;
use crate::sphincs::utils::{bits_to_base, bytes_to_bits};
use crate::sphincs::{Adrs, AdrsType};

// ------------------------------------------------------------------
//                            Parameters
// ------------------------------------------------------------------

#[derive(Debug, Clone, Copy)]
pub struct WotsParams {
    pub n: u16,    // hash output length in bytes (spec: {16, 24, 32})
    pub lg_w: u16, // bits per winternitz digit (spec: 1..=8)
    w: u16,        // hash chain length = 2^lg_w
}

pub struct WotsSignature(Vec<Vec<u8>>);

impl WotsSignature {
    pub fn as_slice(&self) -> &[Vec<u8>] {
        &self.0
    }

    pub fn size_in_bytes(&self) -> usize {
        self.0.iter().map(|s| s.len()).sum()
    }

    /// Construct from a pre-parsed list of per-chain values. Used by higher-level
    /// signature deserialization.
    pub fn from_chains(chains: Vec<Vec<u8>>) -> Self {
        Self(chains)
    }
}

impl WotsParams {
    pub fn new(n: u16, lg_w: u16) -> Self {
        assert!((1..=8).contains(&lg_w), "lg_w must be in 1..=8");
        assert_eq!(
            (8 * n) % lg_w,
            0,
            "total #bits is a multiple of #bits per winternitz chain"
        );
        let w = 1u16 << lg_w;
        WotsParams { n, lg_w, w }
    }

    fn num_digits(msg_len_in_bits: u16, num_bits_per_digit: u16) -> u16 {
        msg_len_in_bits.div_ceil(num_bits_per_digit)
    }

    // len_1
    pub fn num_msg_digits(&self) -> u16 {
        Self::num_digits(self.n * 8, self.lg_w)
    }

    pub fn max_checksum(&self) -> u16 {
        (self.w - 1) * self.num_msg_digits()
    }

    // len_2
    pub fn num_checksum_digits(&self) -> u16 {
        self.max_checksum().ilog(self.w) as u16 + 1
    }

    pub fn num_elements(&self) -> u16 {
        self.num_msg_digits() + self.num_checksum_digits()
    }
}

// ------------------------------------------------------------------
//            Message encoding (base-w digits + checksum)
// ------------------------------------------------------------------

fn encode_message(params: &WotsParams, msg: &[u8]) -> Vec<u8> {
    assert_eq!(
        msg.len(),
        params.n as usize,
        "msg length doesn't match params"
    );
    // lg_w ≤ 8 is enforced by WotsParams::new(), so each digit fits in u8.
    let mut msg_digits: Vec<u8> = bits_to_base(&bytes_to_bits(msg), params.lg_w)
        .into_iter()
        .map(|d| d as u8)
        .collect();
    let sum: u16 = msg_digits.iter().map(|&d| d as u16).sum();
    let checksum = params.max_checksum() - sum;
    let mask = params.w - 1;
    let checksum_digits = (0..params.num_checksum_digits())
        .rev()
        .map(|i| ((checksum >> (i * params.lg_w)) & mask) as u8)
        .collect::<Vec<_>>();
    msg_digits.extend_from_slice(&checksum_digits);
    assert_eq!(msg_digits.len(), params.num_elements() as usize);
    msg_digits
}

// ------------------------------------------------------------------
//                          Address helper
// ------------------------------------------------------------------

/// Derive a WOTS+ sub-address from the caller's WOTS+ address by swapping the
/// type while preserving the key-pair address. FIPS 205's `setType` zeros
/// words 5-7, which wipes the key-pair address too — every WOTS+ sub-address
/// (PRF for sk derivation, PK for compression) wants it restored.
fn wots_sub_adrs(adrs: Adrs, t: AdrsType) -> Adrs {
    adrs.with_type(t)
        .with_key_pair_address(adrs.get_key_pair_address())
}

// ------------------------------------------------------------------
//             Chain primitives (FIPS 205 Algorithm 5)
// ------------------------------------------------------------------

/// Advance `buf[..n]` along a WOTS+ chain from step `i` for `s` steps in-place.
#[inline]
fn chain_in_place(hasher: &TweakableHasher, buf: &mut [u8], i: u16, s: u16, adrs: Adrs) {
    let n = hasher.n();
    let mut next = [0u8; 32];
    for j in i..(i + s) {
        hasher.hash_into(adrs.with_hash_address(j), &buf[..n], &mut next[..n]);
        buf[..n].copy_from_slice(&next[..n]);
    }
}

// ------------------------------------------------------------------
//           Public & crate-internal API (FIPS 205 Algorithms 6, 7, 8)
// ------------------------------------------------------------------

pub(crate) fn wots_pk_gen_with_hasher(
    params: &WotsParams,
    sk_seed: &[u8],
    hasher: &TweakableHasher,
    adrs: Adrs,
) -> Vec<u8> {
    let n = hasher.n();
    let sk_adrs = wots_sub_adrs(adrs, AdrsType::WotsPrf);
    let hash_adrs = wots_sub_adrs(adrs, AdrsType::WotsHash);
    let mut pk_hasher = hasher.start_hash(wots_sub_adrs(adrs, AdrsType::WotsPk));

    let mut buf = [0u8; 32];
    for i in 0..params.num_elements() {
        hasher.hash_into(sk_adrs.with_chain_address(i), sk_seed, &mut buf[..n]);
        chain_in_place(
            hasher,
            &mut buf[..n],
            0,
            params.w - 1,
            hash_adrs.with_chain_address(i),
        );
        pk_hasher.update(&buf[..n]);
    }

    let mut pk = vec![0u8; n];
    hasher.finalize_into(pk_hasher, &mut pk);
    pk
}

pub fn wots_pk_gen(params: &WotsParams, sk_seed: &[u8], pk_seed: &[u8], adrs: Adrs) -> Vec<u8> {
    wots_pk_gen_with_hasher(params, sk_seed, &TweakableHasher::new(pk_seed), adrs)
}

pub(crate) fn wots_sign_with_hasher(
    params: &WotsParams,
    sk_seed: &[u8],
    hasher: &TweakableHasher,
    adrs: Adrs,
    msg: &[u8],
) -> WotsSignature {
    let n = hasher.n();
    let msg_digits = encode_message(params, msg);
    let sk_adrs = wots_sub_adrs(adrs, AdrsType::WotsPrf);
    let hash_adrs = wots_sub_adrs(adrs, AdrsType::WotsHash);

    let chains = (0..params.num_elements() as usize)
        .map(|i| {
            let mut val = vec![0u8; n];
            hasher.hash_into(sk_adrs.with_chain_address(i as u32), sk_seed, &mut val);
            chain_in_place(
                hasher,
                &mut val,
                0,
                msg_digits[i] as u16,
                hash_adrs.with_chain_address(i as u32),
            );
            val
        })
        .collect();
    WotsSignature(chains)
}

pub fn wots_sign(
    params: &WotsParams,
    sk_seed: &[u8],
    pk_seed: &[u8],
    adrs: Adrs,
    msg: &[u8],
) -> WotsSignature {
    wots_sign_with_hasher(params, sk_seed, &TweakableHasher::new(pk_seed), adrs, msg)
}

pub(crate) fn wots_pk_from_sig_with_hasher(
    params: &WotsParams,
    sig: &WotsSignature,
    msg: &[u8],
    hasher: &TweakableHasher,
    adrs: Adrs,
) -> Vec<u8> {
    assert_eq!(
        sig.0.len(),
        params.num_elements() as usize,
        "sig length doesn't match params"
    );
    let n = hasher.n();
    let msg_digits = encode_message(params, msg);
    let hash_adrs = wots_sub_adrs(adrs, AdrsType::WotsHash);
    let mut pk_hasher = hasher.start_hash(wots_sub_adrs(adrs, AdrsType::WotsPk));

    let mut buf = [0u8; 32];
    for (i, sig_elem) in sig.0.iter().enumerate() {
        assert_eq!(sig_elem.len(), n, "wots sig element length doesn't match n");
        buf[..n].copy_from_slice(sig_elem);
        let start = msg_digits[i] as u16;
        chain_in_place(
            hasher,
            &mut buf[..n],
            start,
            (params.w - 1) - start,
            hash_adrs.with_chain_address(i as u32),
        );
        pk_hasher.update(&buf[..n]);
    }

    let mut pk = vec![0u8; n];
    hasher.finalize_into(pk_hasher, &mut pk);
    pk
}

pub fn wots_pk_from_sig(
    params: &WotsParams,
    sig: &WotsSignature,
    msg: &[u8],
    pk_seed: &[u8],
    adrs: Adrs,
) -> Vec<u8> {
    wots_pk_from_sig_with_hasher(params, sig, msg, &TweakableHasher::new(pk_seed), adrs)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_params() {
        for n in [16u16, 24, 32] {
            let sphincs_params = WotsParams::new(n, 4);
            assert_eq!(sphincs_params.num_msg_digits(), 2 * n);
            assert_eq!(sphincs_params.num_checksum_digits(), 3);
            assert_eq!(sphincs_params.num_elements(), 2 * n + 3);
        }
    }

    /// Runs keygen → sign → verify and a wrong-message negative check for the given WOTS+ config.
    fn run_e2e(n: u16, lg_w: u16) {
        let params = WotsParams::new(n, lg_w);
        let n = n as usize;
        let pk_seed: Vec<u8> = (0..n).map(|i| 0xA0u8.wrapping_add(i as u8)).collect();
        let sk_seed: Vec<u8> = (0..n).map(|i| 0x50u8.wrapping_add(i as u8)).collect();
        let msg: Vec<u8> = (0..n).map(|i| 0x10u8.wrapping_add(i as u8)).collect();
        let adrs = Adrs::new();

        let pk = wots_pk_gen(&params, &sk_seed, &pk_seed, adrs);
        let sig = wots_sign(&params, &sk_seed, &pk_seed, adrs, &msg);
        let pk_recovered = wots_pk_from_sig(&params, &sig, &msg, &pk_seed, adrs);
        assert_eq!(pk, pk_recovered, "verify must recover same pk");

        let mut wrong_msg = msg.clone();
        wrong_msg[0] ^= 1;
        let pk_wrong = wots_pk_from_sig(&params, &sig, &wrong_msg, &pk_seed, adrs);
        assert_ne!(pk, pk_wrong, "wrong msg must not recover same pk");
    }

    // FIPS 205 (approved). All sets fix lg_w=4; n varies across security cats 1, 3, 5.

    #[test]
    fn test_wots_e2e_n16_lgw4() {
        run_e2e(16, 4);
    }

    #[test]
    fn test_wots_e2e_n24_lgw4() {
        run_e2e(24, 4);
    }

    #[test]
    fn test_wots_e2e_n32_lgw4() {
        run_e2e(32, 4);
    }

    // SP 800-230 IPD (draft, 2^24-sig-limit sets). lg_w varies: {2, 3}.

    #[test]
    fn test_wots_e2e_n16_lgw2() {
        run_e2e(16, 2);
    }

    #[test]
    fn test_wots_e2e_n24_lgw3() {
        run_e2e(24, 3);
    }

    #[test]
    fn test_wots_e2e_n32_lgw2() {
        run_e2e(32, 2);
    }
}

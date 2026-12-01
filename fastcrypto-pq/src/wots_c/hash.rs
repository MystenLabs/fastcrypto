// Copyright (c) 2022, Mysten Labs, Inc.
// SPDX-License-Identifier: Apache-2.0

//! The hash functions and addresses of FIPS 205 for its SHA2 sets at n = 24 (Sections 4.2 and
//! 11.2.2), plus the two calls that the target sum adds.

use digest::Digest;
use hmac::{Hmac, Mac};
use sha2::{Sha256, Sha512};

use super::WOTS_C_DIGEST_LENGTH;

/// The hash output length n in bytes.
pub(crate) const N: usize = 24;

const SHA256_BLOCK: usize = 64;
const SHA512_BLOCK: usize = 128;

/// The address types of FIPS 205 that WOTS+ uses, and two more for the randomizer and the message
/// hash, which FIPS 205 computes without an address. FIPS 205 itself stops at 6.
#[derive(Clone, Copy)]
#[repr(u8)]
pub(crate) enum AdrsType {
    WotsHash = 0,
    WotsPk = 1,
    WotsPrf = 5,
    Randomizer = 7,
    MessageHash = 8,
}

/// A compressed address (ADRSc, FIPS 205 Section 11.2): layer (1 byte), tree (8), type (1), then
/// the key pair, chain and hash addresses (4 each), all big-endian. Under one public seed no two
/// chain, leaf or randomizer calls share an address, which is what keeps an attack on one call
/// from paying off against the others. The message hash has one address per key.
#[derive(Clone, Copy)]
pub(crate) struct Adrs(pub(crate) [u8; 22]);

impl Adrs {
    pub(crate) fn new(layer: u8, tree: u64, adrs_type: AdrsType, keypair: u32) -> Self {
        let mut adrs = [0u8; 22];
        adrs[0] = layer;
        adrs[1..9].copy_from_slice(&tree.to_be_bytes());
        adrs[9] = adrs_type as u8;
        adrs[10..14].copy_from_slice(&keypair.to_be_bytes());
        Adrs(adrs)
    }

    pub(crate) fn with_chain(mut self, chain: u32) -> Self {
        self.0[14..18].copy_from_slice(&chain.to_be_bytes());
        self
    }

    pub(crate) fn with_hash(mut self, hash: u32) -> Self {
        self.0[18..22].copy_from_slice(&hash.to_be_bytes());
        self
    }
}

/// SHA-256 and SHA-512 with the first block, `PK.seed ‖ 0…0`, already absorbed. FIPS 205 pads the
/// seed to a full block for this: the block is hashed once per seed, and a chain step is then a
/// single compression.
#[derive(Clone)]
pub(crate) struct SeedHasher {
    sha256: Sha256,
    sha512: Sha512,
}

impl SeedHasher {
    pub(crate) fn new(pk_seed: &[u8; N]) -> Self {
        let mut sha256 = Sha256::new();
        sha256.update(pk_seed);
        sha256.update([0u8; SHA256_BLOCK - N]);
        let mut sha512 = Sha512::new();
        sha512.update(pk_seed);
        sha512.update([0u8; SHA512_BLOCK - N]);
        SeedHasher { sha256, sha512 }
    }

    /// `Trunc_n(SHA-256(PK.seed ‖ 0^(64-n) ‖ ADRSc ‖ m))`. This is F when `m` is a chain value and
    /// PRF when it is SK.seed.
    pub(crate) fn th256(&self, adrs: &Adrs, m: &[u8; N]) -> [u8; N] {
        let mut hasher = self.sha256.clone();
        hasher.update(adrs.0);
        hasher.update(m);
        truncate(&hasher.finalize())
    }

    /// `Trunc_n(SHA-512(PK.seed ‖ 0^(128-n) ‖ ADRSc ‖ parts))`. This is T_l over the chain ends
    /// and, here, the message hash. The tests also use it as H of FIPS 205 over two n-byte tree
    /// nodes. A tree with 2n-byte nodes, like the one over a batch, needs its own hash: this one
    /// cuts the output to n bytes.
    pub(crate) fn th512(&self, adrs: &Adrs, parts: &[&[u8]]) -> [u8; N] {
        let mut hasher = self.sha512.clone();
        hasher.update(adrs.0);
        for part in parts {
            hasher.update(part);
        }
        truncate(&hasher.finalize())
    }
}

/// PRF_msg of FIPS 205 with a retry counter:
/// `Trunc_n(HMAC-SHA-512(SK.prf, PK.seed ‖ ADRSc ‖ digest))`, with the counter as the hash address
/// of ADRSc.
///
/// PK.seed stands where FIPS 205 puts opt_rand, as in its deterministic variant. Without it, all
/// signers of one message would run the PRF on the same input.
///
/// The counter sits in the address and not after the digest, so that the input is 110 bytes.
/// That fits one SHA-512 block with its padding, and 4 more bytes would not.
pub(crate) struct RandomizerPrf<'a> {
    mac: Hmac<Sha512>,
    adrs: Adrs,
    digest: &'a [u8; WOTS_C_DIGEST_LENGTH],
}

impl<'a> RandomizerPrf<'a> {
    /// Keys the HMAC and takes in PK.seed once. A retry then costs two SHA-512 compressions: one
    /// for the inner hash and one for the outer.
    pub(crate) fn new(
        sk_prf: &[u8; N],
        pk_seed: &[u8; N],
        adrs: Adrs,
        digest: &'a [u8; WOTS_C_DIGEST_LENGTH],
    ) -> Self {
        let mut mac =
            Hmac::<Sha512>::new_from_slice(sk_prf).expect("HMAC can take key of any size");
        mac.update(pk_seed);
        RandomizerPrf { mac, adrs, digest }
    }

    pub(crate) fn randomizer(&self, counter: u32) -> [u8; N] {
        let mut mac = self.mac.clone();
        mac.update(&self.adrs.with_hash(counter).0);
        mac.update(self.digest);
        truncate(&mac.finalize().into_bytes())
    }
}

fn truncate(output: &[u8]) -> [u8; N] {
    let mut truncated = [0u8; N];
    truncated.copy_from_slice(&output[..N]);
    truncated
}

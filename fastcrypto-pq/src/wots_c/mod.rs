// Copyright (c) 2022, Mysten Labs, Inc.
// SPDX-License-Identifier: Apache-2.0

//! This module contains WOTS+C one-time signatures at 192 bits: the WOTS+ of
//! [FIPS 205](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.205.pdf) with a target sum in place
//! of its checksum chains, as in [SPHINCS+C](https://eprint.iacr.org/2022/778) (Section 3).
//!
//! A WOTS+ signature opens each hash chain at the step given by one base-16 digit of the message
//! digest. FIPS 205 adds three checksum chains so that a forger cannot raise a digit. Here the
//! signer tries randomizers until the 48 digits add up to a fixed target, and a verifier rejects
//! every signature whose digits do not: any other digest with that sum has some digit lower, and
//! opening that chain lower takes a preimage. This drops the checksum chains and makes every
//! signature cost the same to verify.
//!
//! The chains, hash functions and addresses are those of SLH-DSA-SHA2-192 (FIPS 205 Sections 5
//! and 11.2.2). The target sum, the randomizer and the message hash are specific to this module.
//!
//! A key signs once. Two signatures on different digests under one key reveal enough chain values
//! to forge others, and nothing here keeps track: a caller of [WotsCSecretSeed::sign] must make
//! sure it never happens.
//!
//! This module does not say whose keys these are: the owner signs each batch of public keys with a
//! long-term key. That scheme is not fixed here. It only has to sit behind fastcrypto's
//! [Signer](fastcrypto::traits::Signer) and [VerifyingKey](fastcrypto::traits::VerifyingKey), so
//! it is easy to switch: ML-DSA today, and SLH-DSA if an attack on lattices ever calls for it.
//!
//! Keys come in batches that share a secret seed and a public seed, and a [WotsCKeyAddress] tells
//! them apart. Digests can be signed and the signature can be verified again:
//! ```rust
//! # use fastcrypto_pq::wots_c::*;
//! # use fastcrypto::hash::{HashFunction, Sha512};
//! # use fastcrypto::traits::ToFromBytes;
//! use rand::thread_rng;
//! let secret_seed = WotsCSecretSeed::generate(&mut thread_rng());
//! let public_seed = WotsCPublicSeed::from_bytes(&[7u8; WOTS_C_SEED_LENGTH]).unwrap();
//! let key = WotsCKeyAddress { start: 1000, index: 5 };
//! let public_key = secret_seed.public_key(&public_seed, key);
//! let digest = Sha512::digest(b"Hello, Q world!");
//! let signature = secret_seed.sign(&public_seed, key, &digest);
//! assert!(public_key.verify(&public_seed, key, &digest, &signature).is_ok());
//! ```

use std::fmt::{self, Debug};

use zeroize::Zeroizing;

use fastcrypto_derive::{SilentDebug, SilentDisplay};

use fastcrypto::error::FastCryptoError::{InvalidInput, InvalidSignature};
use fastcrypto::hash::Digest;
use fastcrypto::serialize_deserialize_with_to_from_bytes;
use fastcrypto::{
    encoding::{Base64, Encoding},
    error::{FastCryptoError, FastCryptoResult},
    impl_base64_display_fmt,
    traits::{AllowedRng, EncodeDecodeBase64, ToFromBytes},
};

use self::hash::{Adrs, AdrsType, RandomizerPrf, SeedHasher, N};

pub(crate) mod hash;

/// The length of a public seed, and of each of the two secret seeds, in bytes.
pub const WOTS_C_SEED_LENGTH: usize = N;

/// The length of a public key in bytes.
pub const WOTS_C_PUBLIC_KEY_LENGTH: usize = N;

/// The length of a signature in bytes: the randomizer and one value per chain.
pub const WOTS_C_SIGNATURE_LENGTH: usize = (LEN + 1) * N;

/// The length in bytes of the message digest that a key signs: SHA-512 of the message.
pub const WOTS_C_DIGEST_LENGTH: usize = 64;

/// The target sum T. 48 uniform digits add up to 360 on average with a standard deviation of 32,
/// and T is one deviation above that: a signer tries 132 digests on average, and every signature
/// takes 48 * 15 - 392 = 328 chain steps to verify.
pub const WOTS_C_TARGET_SUM: u32 = 392;

/// The chain length w. A chain has w - 1 = 15 steps and carries one base-16 digit (lg_w = 4, the
/// only value FIPS 205 uses).
const W: u32 = 16;

/// The number of chains: one per base-16 digit of an n-byte digest (len_1 of FIPS 205), with no
/// checksum chains after them.
const LEN: usize = 2 * N;

/// The public seed of a batch of keys (PK.seed in FIPS 205), next to the hash states that
/// start from it.
#[derive(Clone)]
pub struct WotsCPublicSeed {
    bytes: [u8; N],
    hasher: SeedHasher,
}

/// The secret of a batch of keys: SK.seed, from which every chain starts, and SK.prf, which
/// derives the randomizers. Whoever knows SK.prf can predict a randomizer and look for two
/// messages with the same digits, so it needs the same care as SK.seed.
#[derive(SilentDebug, SilentDisplay)]
pub struct WotsCSecretSeed {
    sk_seed: Zeroizing<[u8; N]>,
    sk_prf: Zeroizing<[u8; N]>,
}

/// Which key of which batch: the first sequence number that the batch signs, and the index of the
/// key in the batch. They fill the tree address and the key pair address of FIPS 205, so no two
/// keys under one public seed share a hash input.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct WotsCKeyAddress {
    pub start: u64,
    pub index: u32,
}

/// WOTS+C public key: the hash of the 48 chain ends, the compressed WOTS+ public key of FIPS 205.
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct WotsCPublicKey([u8; WOTS_C_PUBLIC_KEY_LENGTH]);

/// WOTS+C signature.
#[derive(Clone, PartialEq, Eq)]
pub struct WotsCSignature([u8; WOTS_C_SIGNATURE_LENGTH]);

//
// The WOTS+ of FIPS 205, for any number of chains.
//

/// Where a WOTS+ key pair sits in the address space of FIPS 205.
#[derive(Clone, Copy)]
pub(crate) struct KeyPairAdrs {
    pub(crate) layer: u8,
    pub(crate) tree: u64,
    pub(crate) keypair: u32,
}

impl KeyPairAdrs {
    fn adrs(&self, adrs_type: AdrsType) -> Adrs {
        Adrs::new(self.layer, self.tree, adrs_type, self.keypair)
    }
}

impl From<WotsCKeyAddress> for KeyPairAdrs {
    fn from(key: WotsCKeyAddress) -> Self {
        KeyPairAdrs {
            layer: 0,
            tree: key.start,
            keypair: key.index,
        }
    }
}

/// The secret start of chain `i`: PRF of FIPS 205 on SK.seed.
fn chain_start(
    hasher: &SeedHasher,
    sk_seed: &[u8; N],
    at: KeyPairAdrs,
    i: usize,
) -> Zeroizing<[u8; N]> {
    let adrs = at.adrs(AdrsType::WotsPrf).with_chain(i as u32);
    Zeroizing::new(hasher.th256(&adrs, sk_seed))
}

/// `chain` of FIPS 205 (Algorithm 5): steps `from..to` of chain `i`, applied to `x`.
fn chain(
    hasher: &SeedHasher,
    at: KeyPairAdrs,
    i: usize,
    x: &[u8; N],
    from: u32,
    to: u32,
) -> [u8; N] {
    // Steps stay on the chain. A digit above w - 1 would make the range empty and hand `x` back.
    debug_assert!(from <= to && to < W);
    let adrs = at.adrs(AdrsType::WotsHash).with_chain(i as u32);
    // The values below the one a signature reveals stay secret, so none is left behind.
    let mut x = Zeroizing::new(*x);
    for j in from..to {
        *x = hasher.th256(&adrs.with_hash(j), &x);
    }
    *x
}

/// T_len of FIPS 205 over the chain ends.
fn compress<const L: usize>(hasher: &SeedHasher, at: KeyPairAdrs, ends: &[[u8; N]; L]) -> [u8; N] {
    hasher.th512(&at.adrs(AdrsType::WotsPk), &[ends.as_flattened()])
}

/// `wots_pkGen` of FIPS 205 (Algorithm 6) with `L` chains.
pub(crate) fn wots_public_key<const L: usize>(
    hasher: &SeedHasher,
    sk_seed: &[u8; N],
    at: KeyPairAdrs,
) -> [u8; N] {
    let ends: [[u8; N]; L] = std::array::from_fn(|i| {
        let start = chain_start(hasher, sk_seed, at, i);
        chain(hasher, at, i, &start, 0, W - 1)
    });
    compress(hasher, at, &ends)
}

/// `wots_sign` of FIPS 205 (Algorithm 7) from the digits on: chain `i` is opened at step
/// `digits[i]`.
pub(crate) fn wots_sign<const L: usize>(
    hasher: &SeedHasher,
    sk_seed: &[u8; N],
    at: KeyPairAdrs,
    digits: &[u8; L],
) -> [[u8; N]; L] {
    std::array::from_fn(|i| {
        let start = chain_start(hasher, sk_seed, at, i);
        chain(hasher, at, i, &start, 0, u32::from(digits[i]))
    })
}

/// `wots_pkFromSig` of FIPS 205 (Algorithm 8) from the digits on: every chain is finished from the
/// step where the signature opened it.
pub(crate) fn wots_public_key_from_signature<const L: usize>(
    hasher: &SeedHasher,
    at: KeyPairAdrs,
    digits: &[u8; L],
    signature: &[[u8; N]; L],
) -> [u8; N] {
    let ends: [[u8; N]; L] =
        std::array::from_fn(|i| chain(hasher, at, i, &signature[i], u32::from(digits[i]), W - 1));
    compress(hasher, at, &ends)
}

//
// The target sum.
//

/// The digits that `randomizer` gives `digest` under one key: the message hash in base 16, high
/// bits first.
fn message_digits(
    public_seed: &WotsCPublicSeed,
    at: KeyPairAdrs,
    randomizer: &[u8; N],
    digest: &Digest<WOTS_C_DIGEST_LENGTH>,
) -> [u8; LEN] {
    let hash = public_seed.hasher.th512(
        &at.adrs(AdrsType::MessageHash),
        &[randomizer, &digest.digest],
    );
    std::array::from_fn(|i| match i % 2 {
        0 => hash[i / 2] >> 4,
        _ => hash[i / 2] & 0xf,
    })
}

fn hits_target(digits: &[u8; LEN]) -> bool {
    digits.iter().map(|&digit| u32::from(digit)).sum::<u32>() == WOTS_C_TARGET_SUM
}

/// The first randomizer whose digits add up to the target, with those digits and the number of
/// randomizers tried. The counter only feeds the PRF and is not part of the signature, so the
/// same key and digest always give the same randomizer.
pub(crate) fn grind(
    sk_prf: &[u8; N],
    public_seed: &WotsCPublicSeed,
    at: KeyPairAdrs,
    digest: &Digest<WOTS_C_DIGEST_LENGTH>,
) -> ([u8; N], [u8; LEN], u64) {
    let prf = RandomizerPrf::new(
        sk_prf,
        &public_seed.bytes,
        at.adrs(AdrsType::Randomizer),
        &digest.digest,
    );
    (0..=u32::MAX)
        .find_map(|counter| {
            let randomizer = prf.randomizer(counter);
            let digits = message_digits(public_seed, at, &randomizer, digest);
            hits_target(&digits).then_some((randomizer, digits, u64::from(counter) + 1))
        })
        // One digest in 132 hits the target, so 2^32 misses in a row do not happen.
        .expect("a digest hits the target sum long before the counter runs out")
}

//
// Implementation of [WotsCPublicSeed].
//

impl ToFromBytes for WotsCPublicSeed {
    fn from_bytes(bytes: &[u8]) -> Result<Self, FastCryptoError> {
        let bytes: [u8; N] = bytes.try_into().map_err(|_| InvalidInput)?;
        Ok(WotsCPublicSeed {
            bytes,
            hasher: SeedHasher::new(&bytes),
        })
    }
}

impl AsRef<[u8]> for WotsCPublicSeed {
    fn as_ref(&self) -> &[u8] {
        &self.bytes
    }
}

impl PartialEq for WotsCPublicSeed {
    fn eq(&self, other: &Self) -> bool {
        self.bytes == other.bytes
    }
}

impl Eq for WotsCPublicSeed {}

impl Debug for WotsCPublicSeed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", Base64::encode(self.as_ref()))
    }
}

//
// Implementation of [WotsCSecretSeed].
//

impl WotsCSecretSeed {
    /// Draw a fresh secret for a batch of keys.
    pub fn generate<R: AllowedRng>(rng: &mut R) -> Self {
        let mut sk_seed = Zeroizing::new([0u8; N]);
        let mut sk_prf = Zeroizing::new([0u8; N]);
        rng.fill_bytes(sk_seed.as_mut());
        rng.fill_bytes(sk_prf.as_mut());
        WotsCSecretSeed { sk_seed, sk_prf }
    }

    #[cfg(test)]
    pub(crate) fn from_seeds(sk_seed: [u8; N], sk_prf: [u8; N]) -> Self {
        WotsCSecretSeed {
            sk_seed: Zeroizing::new(sk_seed),
            sk_prf: Zeroizing::new(sk_prf),
        }
    }

    /// The public key of the key at `key`.
    pub fn public_key(
        &self,
        public_seed: &WotsCPublicSeed,
        key: WotsCKeyAddress,
    ) -> WotsCPublicKey {
        WotsCPublicKey(wots_public_key::<LEN>(
            &public_seed.hasher,
            &self.sk_seed,
            key.into(),
        ))
    }

    /// Sign `digest` with the key at `key`. Signing is deterministic.
    ///
    /// The key must not sign any other digest, see the module documentation.
    pub fn sign(
        &self,
        public_seed: &WotsCPublicSeed,
        key: WotsCKeyAddress,
        digest: &Digest<WOTS_C_DIGEST_LENGTH>,
    ) -> WotsCSignature {
        let at = key.into();
        let (randomizer, digits, _) = grind(&self.sk_prf, public_seed, at, digest);
        let values = wots_sign(&public_seed.hasher, &self.sk_seed, at, &digits);

        let mut signature = [0u8; WOTS_C_SIGNATURE_LENGTH];
        signature[..N].copy_from_slice(&randomizer);
        signature[N..].copy_from_slice(values.as_flattened());
        WotsCSignature(signature)
    }
}

//
// Implementation of [WotsCSignature].
//

impl WotsCSignature {
    /// The public key under which this signature is valid for `digest` at `key`. A verifier that
    /// holds a hash tree over the public keys of a batch continues from here.
    ///
    /// Returns an error if the digits of the message hash do not add up to the target sum.
    pub fn recover_public_key(
        &self,
        public_seed: &WotsCPublicSeed,
        key: WotsCKeyAddress,
        digest: &Digest<WOTS_C_DIGEST_LENGTH>,
    ) -> FastCryptoResult<WotsCPublicKey> {
        let at = key.into();
        // The randomizer, then one value per chain, n bytes each.
        let (parts, _) = self.0.as_chunks::<N>();
        let digits = message_digits(public_seed, at, &parts[0], digest);
        // There are no checksum chains, so this check is what stops a forger from raising digits.
        if !hits_target(&digits) {
            return Err(InvalidSignature);
        }
        let values: [[u8; N]; LEN] = std::array::from_fn(|i| parts[i + 1]);
        Ok(WotsCPublicKey(wots_public_key_from_signature(
            &public_seed.hasher,
            at,
            &digits,
            &values,
        )))
    }
}

serialize_deserialize_with_to_from_bytes!(WotsCSignature, WOTS_C_SIGNATURE_LENGTH);

impl ToFromBytes for WotsCSignature {
    fn from_bytes(bytes: &[u8]) -> Result<Self, FastCryptoError> {
        bytes
            .try_into()
            .map(WotsCSignature)
            .map_err(|_| InvalidInput)
    }
}

impl AsRef<[u8]> for WotsCSignature {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl_base64_display_fmt!(WotsCSignature);

// A derived Debug would dump all 1176 bytes; Base64 keeps assertion failures readable.
impl Debug for WotsCSignature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", Base64::encode(self.as_ref()))
    }
}

//
// Implementation of [WotsCPublicKey].
//

impl WotsCPublicKey {
    /// Verify that `signature` is a signature of `digest` under this public key, which is the key
    /// at `key`. Returns an error if it is not, or otherwise returns ().
    pub fn verify(
        &self,
        public_seed: &WotsCPublicSeed,
        key: WotsCKeyAddress,
        digest: &Digest<WOTS_C_DIGEST_LENGTH>,
        signature: &WotsCSignature,
    ) -> FastCryptoResult<()> {
        // Every failure maps to InvalidSignature without classification
        match signature.recover_public_key(public_seed, key, digest) {
            Ok(recovered) if recovered == *self => Ok(()),
            _ => Err(InvalidSignature),
        }
    }
}

serialize_deserialize_with_to_from_bytes!(WotsCPublicKey, WOTS_C_PUBLIC_KEY_LENGTH);

impl ToFromBytes for WotsCPublicKey {
    fn from_bytes(bytes: &[u8]) -> Result<Self, FastCryptoError> {
        bytes
            .try_into()
            .map(WotsCPublicKey)
            .map_err(|_| InvalidInput)
    }
}

impl AsRef<[u8]> for WotsCPublicKey {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl_base64_display_fmt!(WotsCPublicKey);

impl Debug for WotsCPublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", Base64::encode(self.as_ref()))
    }
}

// Copyright (c) 2022, Mysten Labs, Inc.
// SPDX-License-Identifier: Apache-2.0

//! [SLIP-0010](https://github.com/satoshilabs/slips/blob/master/slip-0010.md)
//! hardened-only key derivation.
//!
//! One HMAC-SHA512 walk, keyed per scheme by [`Slip10MasterKey`]. Each scheme
//! decides what the 32-byte node secret means; for ed25519 and ML-DSA it is
//! the keygen seed.

use crate::error::{FastCryptoError, FastCryptoResult};
use hkdf::hmac::{Hmac, Mac};
use sha2::Sha512;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// SLIP-0010 seeds are 128 to 512 bits, see
/// [slip-0010.md#master-key-generation](https://github.com/satoshilabs/slips/blob/master/slip-0010.md#master-key-generation).
pub const MIN_SEED_LENGTH: usize = 16;
/// Upper bound of the SLIP-0010 seed range, see [`MIN_SEED_LENGTH`].
pub const MAX_SEED_LENGTH: usize = 64;

/// Indexes from this value on denote hardened children.
const HARDENED_OFFSET: u32 = 1 << 31;

/// The length in bytes of a node secret and of a chain code: the two halves of an
/// HMAC-SHA512 output.
const NODE_HALF_LENGTH: usize = 32;

/// The schemes this module derives keys for, each with its SLIP-0010 master key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Slip10MasterKey {
    /// `"ed25519 seed"`, from the SLIP-0010 curve table.
    Ed25519,
    /// `"ML-DSA-65 seed"`, as proposed in
    /// [satoshilabs/slips#1968](https://github.com/satoshilabs/slips/pull/1968).
    MlDsa65,
}

impl Slip10MasterKey {
    pub fn slip10_string(&self) -> &'static [u8] {
        match self {
            Slip10MasterKey::Ed25519 => b"ed25519 seed",
            Slip10MasterKey::MlDsa65 => b"ML-DSA-65 seed",
        }
    }
}

/// A derived SLIP-0010 node: the node secret `I_L` and chain code `I_R`.
/// Zeroized on drop and deliberately without `Debug`, since the secret is key
/// material.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct Slip10Node {
    pub secret: [u8; NODE_HALF_LENGTH],
    pub chain_code: [u8; NODE_HALF_LENGTH],
}

impl Slip10Node {
    /// The master node: `HMAC-SHA512(master key, seed)`.
    fn master(master_key: Slip10MasterKey, seed: &[u8]) -> Self {
        Self::from_bytes(hmac_sha512(master_key.slip10_string(), &[seed]))
    }

    /// The hardened child at `index`: `HMAC-SHA512(chain code, 0x00 || secret || ser32(index))`,
    /// where the zero byte pads the secret to the length of a serialized private key.
    ///
    /// The child is always hardened: the hardened bit is set whether or not `index` has it,
    /// so `index` and `index | 2^31` give the same child.
    fn hardened_child(&self, index: u32) -> Self {
        let index = index | HARDENED_OFFSET;
        Self::from_bytes(hmac_sha512(
            &self.chain_code,
            &[&[0x00], &self.secret, &index.to_be_bytes()],
        ))
    }

    /// Splits `bytes` into the node secret (left half) and the chain code (right half),
    /// and zeroizes `bytes`.
    fn from_bytes(mut bytes: [u8; 2 * NODE_HALF_LENGTH]) -> Self {
        let (secret, chain_code) = bytes.split_at(NODE_HALF_LENGTH);
        let node = Self {
            secret: secret.try_into().expect("left half of a 64-byte array"),
            chain_code: chain_code
                .try_into()
                .expect("right half of a 64-byte array"),
        };
        bytes.zeroize();
        node
    }
}

/// `HMAC-SHA512(key, data[0] || data[1] || ...)`.
fn hmac_sha512(key: &[u8], data: &[&[u8]]) -> [u8; 2 * NODE_HALF_LENGTH] {
    let mut mac = Hmac::<Sha512>::new_from_slice(key).expect("HMAC accepts any key length");
    for part in data {
        mac.update(part);
    }
    mac.finalize().into_bytes().into()
}

/// Derive the node for `indexes` under `master_key`. Every level is hardened,
/// whether or not the caller already set the hardened bit.
///
/// Returns `InputTooShort` / `InputTooLong` if `seed` is outside the SLIP-0010
/// range.
pub fn derive_hardened(
    master_key: Slip10MasterKey,
    seed: &[u8],
    indexes: &[u32],
) -> FastCryptoResult<Slip10Node> {
    if seed.len() < MIN_SEED_LENGTH {
        return Err(FastCryptoError::InputTooShort(MIN_SEED_LENGTH));
    }
    if seed.len() > MAX_SEED_LENGTH {
        return Err(FastCryptoError::InputTooLong(MAX_SEED_LENGTH));
    }
    // Each parent is dropped, and so zeroized, as soon as its child is derived.
    Ok(indexes
        .iter()
        .fold(Slip10Node::master(master_key, seed), |node, &index| {
            node.hardened_child(index)
        }))
}

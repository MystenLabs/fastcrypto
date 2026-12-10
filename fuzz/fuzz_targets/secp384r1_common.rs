// Copyright (c) 2022, Mysten Labs, Inc.
// SPDX-License-Identifier: Apache-2.0

// THIS FILE IS AI-ONLY

//! Shared by the secp384r1 fuzz targets: the curve constants, a specification of the accepted public
//! key encoding written with crypto-bigint (re-exported by p384) and independent of p384's
//! fiat-crypto field arithmetic, ring as an independent P-384 ECDSA implementation to compare with,
//! values at and near the bounds of the accepted ranges, and a fixed key pair, so that the fuzzer
//! also explores keys and signatures close to valid ones. None of fastcrypto's secp384r1
//! dependencies, nor ring, change behaviour under `cfg(fuzzing)`.

#![allow(dead_code)]

use arbitrary::Arbitrary;
use fastcrypto::secp384r1::Secp384r1KeyPair;
use fastcrypto::traits::KeyPair;
use hex_literal::hex;
use once_cell::sync::Lazy;
use p384::elliptic_curve::bigint::modular::runtime_mod::{DynResidue, DynResidueParams};
use p384::elliptic_curve::bigint::ArrayEncoding;
use p384::U384;
use rand::{rngs::StdRng, SeedableRng};
use ring::rand::SystemRandom;
use ring::signature::{
    EcdsaKeyPair, UnparsedPublicKey, ECDSA_P384_SHA384_FIXED, ECDSA_P384_SHA384_FIXED_SIGNING,
};

pub const PK_LENGTH: usize = 49;
pub const SIG_LENGTH: usize = 96;
pub const SK_LENGTH: usize = 48;
/// The length of a field element or a scalar.
pub const ELEMENT_LENGTH: usize = 48;

/// The order n of the group, big-endian.
pub const GROUP_ORDER: [u8; ELEMENT_LENGTH] = hex!("ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973");

/// floor(n / 2), big-endian. A signature has a low s if s <= floor(n / 2).
pub const HALF_GROUP_ORDER: [u8; ELEMENT_LENGTH] = hex!("7fffffffffffffffffffffffffffffffffffffffffffffffe3b1a6c0fa1b96efac0d06d9245853bd76760cb5666294b9");

/// The field modulus p = 2^384 - 2^128 - 2^96 + 2^32 - 1, big-endian.
pub const FIELD_MODULUS: [u8; ELEMENT_LENGTH] = hex!("fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffff");

/// The coefficient b of the curve y^2 = x^3 - 3x + b, big-endian.
const CURVE_B: [u8; ELEMENT_LENGTH] = hex!("b3312fa7e23ee7e4988e056be3f82d19181d9c6efe8141120314088f5013875ac656398d8a2ed19d2a85c8edd3ec2aef");

/// The fixed key pair.
pub static KEY: Lazy<Secp384r1KeyPair> =
    Lazy::new(|| Secp384r1KeyPair::generate(&mut StdRng::from_seed([1; 32])));

/// Whether the bytes are a big-endian scalar in [1, n - 1], which private keys and the r and s of
/// signatures must be.
pub fn is_nonzero_scalar(bytes: &[u8]) -> bool {
    bytes.len() == ELEMENT_LENGTH && bytes.iter().any(|b| *b != 0) && bytes < &GROUP_ORDER[..]
}

/// Whether the s of r || s is greater than n / 2.
pub fn is_high_s(signature: &[u8]) -> bool {
    signature[ELEMENT_LENGTH..SIG_LENGTH] > HALF_GROUP_ORDER[..]
}

/// Replaces s by n - s in r || s, with s in [1, n - 1].
pub fn negate_s(signature: &[u8]) -> Vec<u8> {
    let s = U384::from_be_slice(&signature[ELEMENT_LENGTH..SIG_LENGTH]);
    let negated = U384::from_be_slice(&GROUP_ORDER).wrapping_sub(&s);
    [&signature[..ELEMENT_LENGTH], &negated.to_be_byte_array()].concat()
}

/// The specification of the accepted public key encoding, written from SEC1, sec. 2.3.4: 49 bytes,
/// a tag 0x02 or 0x03 and an x-coordinate smaller than p for which x^3 - 3x + b is a square modulo
/// p. Returns the uncompressed encoding 0x04 || x || y of the point, where y has the parity of the
/// tag (0x02 for even). The identity has no 49-byte encoding.
pub fn decompress(bytes: &[u8]) -> Option<Vec<u8>> {
    if bytes.len() != PK_LENGTH
        || !matches!(bytes[0], 0x02 | 0x03)
        || bytes[1..] >= FIELD_MODULUS[..]
    {
        return None;
    }
    let p = U384::from_be_slice(&FIELD_MODULUS);
    let params = DynResidueParams::new(&p);
    let residue = |value: &U384| DynResidue::new(value, params);
    let x = residue(&U384::from_be_slice(&bytes[1..]));
    let y_squared =
        x.square() * x - residue(&U384::from_u8(3)) * x + residue(&U384::from_be_slice(&CURVE_B));
    // p = 3 mod 4, so if y^2 is a square, y^2^((p + 1) / 4) is a square root of it.
    let y = y_squared.pow(&p.wrapping_add(&U384::ONE).shr_vartime(2));
    if y.square() != y_squared {
        return None;
    }
    // y is not zero, since the group has a prime order and so no point of order 2.
    let y = y.retrieve();
    let y = match y.bit_vartime(0) == (bytes[0] == 0x03) {
        true => y,
        false => p.wrapping_sub(&y),
    };
    Some([&[0x04], &bytes[1..], &y.to_be_byte_array()].concat())
}

/// ECDSA verification with SHA-384 by ring, which unlike fastcrypto accepts a high s. Takes the
/// uncompressed public key and the signature r || s.
pub fn ring_verify(uncompressed_pk: &[u8], msg: &[u8], signature: &[u8]) -> bool {
    UnparsedPublicKey::new(&ECDSA_P384_SHA384_FIXED, uncompressed_pk)
        .verify(msg, signature)
        .is_ok()
}

/// Whether ring accepts the private key and derives the public key with the uncompressed encoding.
pub fn ring_derives(private_key: &[u8], uncompressed_pk: &[u8]) -> bool {
    EcdsaKeyPair::from_private_key_and_public_key(
        &ECDSA_P384_SHA384_FIXED_SIGNING,
        private_key,
        uncompressed_pk,
        &SystemRandom::new(),
    )
    .is_ok()
}

#[derive(Arbitrary, Debug, Clone, Copy)]
pub enum Bound {
    Zero,
    HalfGroupOrder,
    GroupOrder,
    FieldModulus,
}

/// 48 big-endian bytes, for a scalar or a field element. `Near` comes first and is short, so that
/// short inputs, which libFuzzer tries first, already reach the bounds.
#[derive(Arbitrary, Debug, Clone)]
pub enum Value {
    /// A bound plus an offset, modulo 2^384. Below zero is near 2^384.
    Near(Bound, i8),
    Bytes([u8; ELEMENT_LENGTH]),
}

impl Value {
    pub fn bytes(&self) -> [u8; ELEMENT_LENGTH] {
        let (bound, offset) = match self {
            Value::Near(bound, offset) => (bound, *offset),
            Value::Bytes(bytes) => return *bytes,
        };
        let bound = U384::from_be_slice(match bound {
            Bound::Zero => &[0; ELEMENT_LENGTH],
            Bound::HalfGroupOrder => &HALF_GROUP_ORDER,
            Bound::GroupOrder => &GROUP_ORDER,
            Bound::FieldModulus => &FIELD_MODULUS,
        });
        let delta = U384::from_u8(offset.unsigned_abs());
        match offset < 0 {
            true => bound.wrapping_sub(&delta),
            false => bound.wrapping_add(&delta),
        }
        .to_be_byte_array()
        .into()
    }
}

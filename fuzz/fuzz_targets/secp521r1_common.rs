// Copyright (c) 2022, Mysten Labs, Inc.
// SPDX-License-Identifier: Apache-2.0

// THIS FILE IS AI-ONLY

//! Shared by the secp521r1 fuzz targets: the curve constants, a specification of the accepted public
//! key encoding written with crypto-bigint (re-exported by p521) and independent of both P-521
//! implementations, p521 as an independent P-521 ECDSA implementation to compare with, the point
//! that aws-lc-rs (the backend of fastcrypto's secp521r1) decodes a public key to, values at and
//! near the bounds of the accepted ranges, and a fixed key pair, so that the fuzzer also explores
//! keys and signatures close to valid ones. Neither aws-lc-rs nor p521 change behaviour under
//! `cfg(fuzzing)`.

#![allow(dead_code)]

use arbitrary::Arbitrary;
use aws_lc_rs::encoding::AsDer;
use aws_lc_rs::signature::{UnparsedPublicKey, ECDSA_P521_SHA512_FIXED};
use ecdsa::signature::hazmat::PrehashVerifier;
use fastcrypto::secp521r1::Secp521r1KeyPair;
use fastcrypto::traits::KeyPair;
use hex_literal::hex;
use once_cell::sync::Lazy;
use p521::elliptic_curve::bigint::modular::runtime_mod::{DynResidue, DynResidueParams};
use p521::elliptic_curve::bigint::ArrayEncoding;
use p521::{NistP521, U576};
use rand::{rngs::StdRng, SeedableRng};
use sha2::{Digest, Sha512};

pub const PK_LENGTH: usize = 67;
pub const SIG_LENGTH: usize = 132;
pub const SK_LENGTH: usize = 66;
/// The length of a field element or a scalar. They have 521 bits, so the top 7 bits are zero.
pub const ELEMENT_LENGTH: usize = 66;

/// The order n of the group, big-endian.
pub const GROUP_ORDER: [u8; ELEMENT_LENGTH] = hex!("01fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffa51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e91386409");

/// floor(n / 2), big-endian. A signature has a low s if s <= floor(n / 2).
pub const HALF_GROUP_ORDER: [u8; ELEMENT_LENGTH] = hex!("00fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffd28c343c1df97cb35bfe600a47b84d2e81ddae4dc44ce23d75db7db8f489c3204");

/// The field modulus p = 2^521 - 1, big-endian.
pub const FIELD_MODULUS: [u8; ELEMENT_LENGTH] = hex!("01ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff");

/// The x-coordinate of the points (x, 9) and (x, p - 9). p521 0.13 decodes 0x02 || x and 0x03 || x
/// to the point that SEC1 gives the other tag, so p521 is only given uncompressed keys.
pub const X_SMALL_Y: [u8; ELEMENT_LENGTH] = hex!("01483d34adb8a0212de563e4004013d44010adeb25fa54c418ea9c4e5bd1e2a00294e3b1d25daf5864b8b75dd5fda07d293b68a445d4a2472840af3431dbb1540e92");

/// The coefficient b of the curve y^2 = x^3 - 3x + b, big-endian.
const CURVE_B: [u8; ELEMENT_LENGTH] = hex!("0051953eb9618e1c9a1f929a21a0b68540eea2da725b99b315f3b8b489918ef109e156193951ec7e937b1652c0bd3bb1bf073573df883d2c34f1ef451fd46b503f00");

/// The fixed key pair.
pub static KEY: Lazy<Secp521r1KeyPair> =
    Lazy::new(|| Secp521r1KeyPair::generate(&mut StdRng::from_seed([1; 32])));

/// A 66-byte big-endian integer as a U576.
fn to_uint(bytes: &[u8]) -> U576 {
    let mut padded = [0; U576::BYTES];
    padded[U576::BYTES - ELEMENT_LENGTH..].copy_from_slice(bytes);
    U576::from_be_slice(&padded)
}

/// The low 66 bytes of a U576, big-endian, so the integer modulo 2^528.
fn from_uint(x: &U576) -> [u8; ELEMENT_LENGTH] {
    x.to_be_byte_array()[U576::BYTES - ELEMENT_LENGTH..]
        .try_into()
        .unwrap()
}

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
    let s = to_uint(&signature[ELEMENT_LENGTH..SIG_LENGTH]);
    let negated = to_uint(&GROUP_ORDER).wrapping_sub(&s);
    [&signature[..ELEMENT_LENGTH], &from_uint(&negated)].concat()
}

/// The specification of the accepted public key encoding, written from SEC1, sec. 2.3.4: 67 bytes,
/// a tag 0x02 or 0x03 and an x-coordinate smaller than p for which x^3 - 3x + b is a square modulo
/// p. Returns the uncompressed encoding 0x04 || x || y of the point, where y has the parity of the
/// tag (0x02 for even). The identity has no 67-byte encoding.
pub fn decompress(bytes: &[u8]) -> Option<Vec<u8>> {
    if bytes.len() != PK_LENGTH
        || !matches!(bytes[0], 0x02 | 0x03)
        || bytes[1..] >= FIELD_MODULUS[..]
    {
        return None;
    }
    let p = to_uint(&FIELD_MODULUS);
    let params = DynResidueParams::new(&p);
    let residue = |value: &U576| DynResidue::new(value, params);
    let x = residue(&to_uint(&bytes[1..]));
    let y_squared = x.square() * x - residue(&U576::from_u8(3)) * x + residue(&to_uint(&CURVE_B));
    // p = 3 mod 4, so if y^2 is a square, y^2^((p + 1) / 4) is a square root of it.
    let y = y_squared.pow(&p.wrapping_add(&U576::ONE).shr_vartime(2));
    if y.square() != y_squared {
        return None;
    }
    // y is not zero, since the group has a prime order and so no point of order 2.
    let y = y.retrieve();
    let y = match y.bit_vartime(0) == (bytes[0] == 0x03) {
        true => y,
        false => p.wrapping_sub(&y),
    };
    Some([&[0x04], &bytes[1..], &from_uint(&y)].concat())
}

/// The uncompressed encoding of the point that aws-lc-rs decodes a public key to, which its X.509
/// encoding ends with, or None if aws-lc-rs rejects the key.
pub fn aws_lc_point(public_key: &[u8]) -> Option<Vec<u8>> {
    let parsed = UnparsedPublicKey::new(&ECDSA_P521_SHA512_FIXED, public_key)
        .parse()
        .ok()?;
    let x509 = parsed.as_der().unwrap();
    Some(x509.as_ref()[x509.as_ref().len() - (1 + 2 * ELEMENT_LENGTH)..].to_vec())
}

/// ECDSA verification with SHA-512 by p521, which unlike fastcrypto's `verify` accepts a high s.
/// Takes the uncompressed public key and the signature r || s.
pub fn p521_verify(uncompressed_pk: &[u8], msg: &[u8], signature: &[u8]) -> bool {
    match (
        ecdsa::VerifyingKey::<NistP521>::from_sec1_bytes(uncompressed_pk),
        ecdsa::Signature::<NistP521>::from_slice(signature),
    ) {
        (Ok(pk), Ok(signature)) => pk.verify_prehash(&Sha512::digest(msg), &signature).is_ok(),
        _ => false,
    }
}

/// Whether p521 accepts the private key and derives the public key with the uncompressed encoding.
pub fn p521_derives(private_key: &[u8], uncompressed_pk: &[u8]) -> bool {
    ecdsa::SigningKey::<NistP521>::from_slice(private_key)
        .is_ok_and(|sk| sk.verifying_key().to_encoded_point(false).as_bytes() == uncompressed_pk)
}

#[derive(Arbitrary, Debug, Clone, Copy)]
pub enum Bound {
    Zero,
    HalfGroupOrder,
    GroupOrder,
    FieldModulus,
    XSmallY,
}

/// 66 big-endian bytes, for a scalar or a field element. `Near` comes first and is short, so that
/// short inputs, which libFuzzer tries first, already reach the bounds.
#[derive(Arbitrary, Debug, Clone)]
pub enum Value {
    /// A bound plus an offset, modulo 2^528. Below zero is near 2^528.
    Near(Bound, i8),
    /// These bytes with the top 7 bits cleared, so below 2^521: almost always a valid scalar or
    /// field element. Arbitrary bytes almost never are.
    Below2To521([u8; ELEMENT_LENGTH]),
    Bytes([u8; ELEMENT_LENGTH]),
}

impl Value {
    pub fn bytes(&self) -> [u8; ELEMENT_LENGTH] {
        let (bound, offset) = match self {
            Value::Near(bound, offset) => (bound, *offset),
            Value::Below2To521(bytes) => {
                let mut bytes = *bytes;
                bytes[0] &= 1;
                return bytes;
            }
            Value::Bytes(bytes) => return *bytes,
        };
        let bound = to_uint(match bound {
            Bound::Zero => &[0; ELEMENT_LENGTH],
            Bound::HalfGroupOrder => &HALF_GROUP_ORDER,
            Bound::GroupOrder => &GROUP_ORDER,
            Bound::FieldModulus => &FIELD_MODULUS,
            Bound::XSmallY => &X_SMALL_Y,
        });
        let delta = U576::from_u8(offset.unsigned_abs());
        from_uint(&match offset < 0 {
            true => bound.wrapping_sub(&delta),
            false => bound.wrapping_add(&delta),
        })
    }
}

// Copyright (c) 2022, Mysten Labs, Inc.
// SPDX-License-Identifier: Apache-2.0

use base64::Engine as _;
use hex_literal::hex;
use itertools::iproduct;
use once_cell::sync::Lazy;
use p384::ecdsa::{Signature, SigningKey};
use p384::elliptic_curve::bigint::modular::runtime_mod::{DynResidue, DynResidueParams};
use p384::elliptic_curve::bigint::ArrayEncoding;
use p384::elliptic_curve::ops::Reduce;
use p384::elliptic_curve::sec1::ToEncodedPoint;
use p384::{FieldBytes, Scalar, U384};
use proptest::collection;
use proptest::test_runner::TestRunner;
use proptest::{prelude::*, strategy::Strategy};
use rand::{rngs::StdRng, SeedableRng as _};
use ring::rand::SystemRandom;
use ring::signature::{
    EcdsaKeyPair, UnparsedPublicKey, ECDSA_P384_SHA384_FIXED, ECDSA_P384_SHA384_FIXED_SIGNING,
};
use sha2::{Digest as _, Sha384};
use std::cmp::Ordering;
use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};
use std::str::FromStr;
use wycheproof::ecdsa::{TestName, TestSet};
use wycheproof::TestResult;

use crate::encoding::{Base64, Encoding, Hex};
use crate::error::FastCryptoError;
use crate::hash::{Blake2b256, HashFunction};
use crate::nitro_attestation::nitro_attestation_tests::VALID_PCR16_ATTESTATION;
use crate::nitro_attestation::parse_nitro_attestation;
use crate::secp384r1::{
    Secp384r1KeyPair, Secp384r1PrivateKey, Secp384r1PublicKey, Secp384r1PublicKeyAsBytes,
    Secp384r1Signature, Secp384r1SignatureAsBytes, SECP384R1_KEYPAIR_LENGTH,
    SECP384R1_PRIVATE_KEY_LENGTH, SECP384R1_PUBLIC_KEY_LENGTH, SECP384R1_SIGNATURE_LENGTH,
};
use crate::signature_service::SignatureService;
use crate::test_helpers::{self, count, samples, verify_serialization};
use crate::traits::{
    Authenticator, EncodeDecodeBase64, KeyPair, Signer, ToFromBytes, VerifyingKey,
};

//
// Helper functions
//

const MSG: &[u8] = b"Hello, world!";

const PK_LENGTH: usize = SECP384R1_PUBLIC_KEY_LENGTH;
const SIG_LENGTH: usize = SECP384R1_SIGNATURE_LENGTH;
const SK_LENGTH: usize = SECP384R1_PRIVATE_KEY_LENGTH;

/// The length of a field element and of a scalar, so of x and y, of r and s and of a private key.
const SCALAR_LENGTH: usize = 48;

/// The length of the uncompressed SEC1 encoding of a point, 0x04 || x || y.
const UNCOMPRESSED_PK_LENGTH: usize = 1 + 2 * SCALAR_LENGTH;

/// The order n of the P-384 group, big-endian.
const GROUP_ORDER: [u8; SCALAR_LENGTH] = hex!("ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973");

/// floor(n / 2), big-endian. A signature has a low s if s <= floor(n / 2).
const HALF_GROUP_ORDER: [u8; SCALAR_LENGTH] = hex!("7fffffffffffffffffffffffffffffffffffffffffffffffe3b1a6c0fa1b96efac0d06d9245853bd76760cb5666294b9");

/// The field modulus p = 2^384 - 2^128 - 2^96 + 2^32 - 1, big-endian.
const FIELD_MODULUS: [u8; SCALAR_LENGTH] = hex!("fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffff");

/// The coefficient b of the curve y^2 = x^3 - 3x + b, big-endian.
const CURVE_B: [u8; SCALAR_LENGTH] = hex!("b3312fa7e23ee7e4988e056be3f82d19181d9c6efe8141120314088f5013875ac656398d8a2ed19d2a85c8edd3ec2aef");

/// The compressed encoding of the generator, which is the public key of the private key 1. Its y is
/// odd.
const GENERATOR_COMPRESSED: [u8; PK_LENGTH] = hex!("03aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab7");

/// The compressed encoding of a point with x = 0, the smallest x-coordinate on the curve.
const X_ZERO_COMPRESSED: [u8; PK_LENGTH] = hex!("02000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000");

/// `X_ZERO_COMPRESSED` with x = p instead of 0, that is, the same field element not reduced modulo
/// p.
const X_ZERO_UNREDUCED: [u8; PK_LENGTH] = hex!("02fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffff");

/// A compressed encoding with x = 1, which is not the x-coordinate of a point on the curve.
const X_ONE_COMPRESSED: [u8; PK_LENGTH] = hex!("02000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001");

/// The private key of RFC 6979, A.2.6, its public key (Ux, Uy) in the uncompressed encoding
/// 0x04 || Ux || Uy, and its compressed encoding: Uy is even, so the tag is 0x02.
const RFC6979_PRIVATE_KEY: [u8; SK_LENGTH] = hex!("6b9d3dad2e1b8c1c05b19875b6659f4de23c3b667bf297ba9aa47740787137d896d5724e4c70a825f872c9ea60d2edf5");
const RFC6979_PUBLIC_KEY_UNCOMPRESSED: [u8; UNCOMPRESSED_PK_LENGTH] = hex!("04ec3a4e415b4e19a4568618029f427fa5da9a8bc4ae92e02e06aae5286b300c64def8f0ea9055866064a254515480bc138015d9b72d7d57244ea8ef9ac0c621896708a59367f9dfb9f54ca84b3f1c9db1288b231c3ae0d4fe7344fd2533264720");
const RFC6979_PUBLIC_KEY: [u8; PK_LENGTH] = hex!("02ec3a4e415b4e19a4568618029f427fa5da9a8bc4ae92e02e06aae5286b300c64def8f0ea9055866064a254515480bc13");

/// The messages and signatures r || s with SHA-384 of RFC 6979, A.2.6. Both have a high s.
const RFC6979_SHA384_SIGNATURES: [(&[u8], [u8; SIG_LENGTH]); 2] = [
    (
        b"sample",
        hex!("94edbb92a5ecb8aad4736e56c691916b3f88140666ce9fa73d64c4ea95ad133c81a648152e44acf96e36dd1e80fabe4699ef4aeb15f178cea1fe40db2603138f130e740a19624526203b6351d0a3a94fa329c145786e679e7b82c71a38628ac8"),
    ),
    (
        b"test",
        hex!("8203b63d3c853e8d77227fb377bcf7b7b772e97892a80f36ab775d509d7a5feb0542a7f0812998da8f1dd3ca3cf023dbddd0760448d42d8a43af45af836fce4de8be06b485e9b61b827c2f13173923e06a739f040649a667bf3b828246baa5a5"),
    ),
];

/// The compressed public key of the leaf certificate of `VALID_PCR16_ATTESTATION`, a real AWS Nitro
/// attestation document: a COSE_Sign1 signed with ES384 (ECDSA over P-384 with SHA-384) by this
/// key. Its y is odd.
const NITRO_LEAF_PUBLIC_KEY: [u8; PK_LENGTH] = hex!("034cecf4194546b5bed057743d3b17aeb423dfda0a89c3a28213a44ec898bfaa37b9900343a5acf50d30c13b6e2a2e185d");

/// The messages that the proptests sign.
const MESSAGES: [&[u8]; 3] = [b"", MSG, b"Another message"];

/// The key pairs that the proptests sign with, and their signatures on [MESSAGES]:
/// `HONEST_SIGNATURES[i][j]` is the signature of `HONEST_KEYS[i]` on `MESSAGES[j]`.
static HONEST_KEYS: Lazy<Vec<Secp384r1KeyPair>> = Lazy::new(keys);
static HONEST_SIGNATURES: Lazy<Vec<Vec<Vec<u8>>>> = Lazy::new(|| {
    HONEST_KEYS
        .iter()
        .map(|kp| {
            MESSAGES
                .iter()
                .map(|msg| kp.sign(msg).as_bytes().to_vec())
                .collect()
        })
        .collect()
});

fn keys() -> Vec<Secp384r1KeyPair> {
    test_helpers::keys(4)
}

/// Three public keys and their signatures on [MSG].
fn signature_test_inputs() -> (Vec<Secp384r1PublicKey>, Vec<Secp384r1Signature>) {
    keys()
        .into_iter()
        .take(3)
        .map(|kp| (kp.public().clone(), kp.sign(MSG)))
        .unzip()
}

fn hash_of<T: Hash + ?Sized>(value: &T) -> u64 {
    let mut hasher = DefaultHasher::new();
    value.hash(&mut hasher);
    hasher.finish()
}

/// The JSON encoding of bytes: a string with their standard Base64 with padding (RFC 4648, sec. 4),
/// computed with the base64 crate rather than fastcrypto's encoder.
fn json_of(bytes: &[u8]) -> String {
    format!(
        "\"{}\"",
        base64::engine::general_purpose::STANDARD.encode(bytes)
    )
}

/// Checks that BCS and bincode encode a value as the given bytes, without a length prefix, and JSON
/// as their Base64.
fn check_encodings<T: serde::Serialize>(value: &T, expected: &[u8]) {
    assert_eq!(bcs::to_bytes(value).unwrap(), expected);
    assert_eq!(bincode::serialize(value).unwrap(), expected);
    assert_eq!(serde_json::to_string(value).unwrap(), json_of(expected));
}

/// The bytes of a value in memory.
fn memory_of<T>(value: &T) -> Vec<u8> {
    let ptr = value as *const T as *const u8;
    unsafe { std::slice::from_raw_parts(ptr, std::mem::size_of::<T>()) }.to_vec()
}

/// Whether `needle` occurs in `haystack`.
fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack
        .windows(needle.len())
        .any(|window| window == needle)
}

/// Adds a small signed integer to a 48-byte big-endian integer, modulo 2^384.
fn add_small(bytes: &[u8; SCALAR_LENGTH], delta: i64) -> [u8; SCALAR_LENGTH] {
    let x = U384::from_be_slice(bytes);
    let d = U384::from_u64(delta.unsigned_abs());
    match delta >= 0 {
        true => x.wrapping_add(&d),
        false => x.wrapping_sub(&d),
    }
    .to_be_byte_array()
    .into()
}

/// Whether bytes are a big-endian integer in [1, n - 1], the range of private keys and of r and s.
fn is_valid_scalar(bytes: &[u8]) -> bool {
    bytes.len() == SCALAR_LENGTH && bytes != [0; SCALAR_LENGTH] && bytes < &GROUP_ORDER[..]
}

/// Whether bytes are r || s with r and s in [1, n - 1].
fn is_valid_signature(bytes: &[u8]) -> bool {
    bytes.len() == SIG_LENGTH
        && is_valid_scalar(&bytes[..SCALAR_LENGTH])
        && is_valid_scalar(&bytes[SCALAR_LENGTH..])
}

/// Whether the s of an r || s signature is greater than n / 2.
fn is_high_s(signature: &[u8]) -> bool {
    signature[SCALAR_LENGTH..SIG_LENGTH] > HALF_GROUP_ORDER[..]
}

/// Replaces s by n - s in an r || s signature. The result verifies under plain ECDSA iff the input
/// does, so it is the other signature from ECDSA's malleability.
fn negate_s(signature: &[u8]) -> Vec<u8> {
    let s = U384::from_be_slice(&signature[SCALAR_LENGTH..SIG_LENGTH]);
    let negated = U384::from_be_slice(&GROUP_ORDER).wrapping_sub(&s);
    [&signature[..SCALAR_LENGTH], &negated.to_be_byte_array()].concat()
}

/// The specification of the accepted public key encoding, written from SEC1, sec. 2.3.4, with
/// crypto-bigint instead of p384's field arithmetic, which fastcrypto uses: 49 bytes, a tag 0x02 or
/// 0x03 and an x-coordinate smaller than p for which x^3 - 3x + b is a square modulo p. Returns the
/// uncompressed encoding 0x04 || x || y of the point, where y has the parity of the tag (0x02 for
/// even). The identity has no 49-byte encoding.
fn decompress(bytes: &[u8]) -> Option<Vec<u8>> {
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

/// The uncompressed encoding 0x04 || x || y of a valid compressed public key, by [decompress].
fn uncompressed(compressed: &[u8]) -> Vec<u8> {
    decompress(compressed).unwrap()
}

/// The compressed encoding of an uncompressed public key.
fn compressed(uncompressed: &[u8]) -> Vec<u8> {
    let tag = 0x02 | (uncompressed[UNCOMPRESSED_PK_LENGTH - 1] & 1);
    [&[tag], &uncompressed[1..1 + SCALAR_LENGTH]].concat()
}

/// Verification with ring, an independent implementation, of an r || s signature on the message
/// hashed with SHA-384, given the uncompressed public key. Unlike fastcrypto, ring accepts a high
/// s.
fn ring_verify(uncompressed_pk: &[u8], msg: &[u8], signature: &[u8]) -> bool {
    UnparsedPublicKey::new(&ECDSA_P384_SHA384_FIXED, uncompressed_pk)
        .verify(msg, signature)
        .is_ok()
}

/// Whether ring accepts a private key with an uncompressed public key. ring derives the public key
/// from the private key and rejects the pair if they differ.
fn ring_accepts_key_pair(sk: &[u8], uncompressed_pk: &[u8]) -> bool {
    EcdsaKeyPair::from_private_key_and_public_key(
        &ECDSA_P384_SHA384_FIXED_SIGNING,
        sk,
        uncompressed_pk,
        &SystemRandom::new(),
    )
    .is_ok()
}

//
// Serialization tests
//

#[test]
fn serialize_deserialize() {
    let kp = keys().pop().unwrap();
    let pk = kp.public().clone();
    let sig = kp.sign(MSG);
    verify_serialization(&pk, Some(pk.as_bytes()));
    verify_serialization(&sig, Some(sig.as_bytes()));
    verify_serialization(&kp, Some(kp.as_bytes()));
    let sk = kp.private();
    verify_serialization(&sk, Some(sk.as_bytes()));
}

#[test]
fn serde_and_bytes_representations() {
    let kp = keys().pop().unwrap();
    let pk = kp.public().clone();
    let signature = kp.sign(MSG);
    let sk = Secp384r1PrivateKey::from_bytes(kp.as_bytes()).unwrap();

    // Human-readable formats use Base64 (binary formats are checked in serialize_deserialize). A key
    // pair is encoded as its private key.
    for (json, bytes) in [
        (serde_json::to_string(&pk).unwrap(), pk.as_bytes()),
        (
            serde_json::to_string(&signature).unwrap(),
            signature.as_bytes(),
        ),
        (serde_json::to_string(&sk).unwrap(), sk.as_bytes()),
        (serde_json::to_string(&kp).unwrap(), sk.as_bytes()),
    ] {
        assert_eq!(json, json_of(bytes));
    }
    assert_eq!(
        serde_json::from_str::<Secp384r1PublicKey>(&json_of(pk.as_bytes())).unwrap(),
        pk
    );
    assert_eq!(
        serde_json::from_str::<Secp384r1Signature>(&json_of(signature.as_bytes())).unwrap(),
        signature
    );
    assert_eq!(
        serde_json::from_str::<Secp384r1KeyPair>(&json_of(sk.as_bytes())).unwrap(),
        kp
    );

    // The encodings are the standard ones, here for the key and signatures of RFC 6979, A.2.6: the
    // private key and a key pair are the 48-byte big-endian scalar (SEC1, sec. 2.3.7), the public
    // key is the 49-byte compressed point (SEC1, sec. 2.3.3) and a signature is r || s in 96 bytes
    // (IEEE 1363, as in JOSE and COSE ES384). Binary formats use these bytes without a length
    // prefix, and JSON uses their Base64.
    // The compressed key is the RFC's point (Ux, Uy), with the tag given by the parity of Uy.
    assert_eq!(
        compressed(&RFC6979_PUBLIC_KEY_UNCOMPRESSED),
        RFC6979_PUBLIC_KEY
    );
    assert_eq!(
        uncompressed(&RFC6979_PUBLIC_KEY),
        RFC6979_PUBLIC_KEY_UNCOMPRESSED
    );
    let rfc_kp = Secp384r1KeyPair::from_bytes(&RFC6979_PRIVATE_KEY).unwrap();
    let (msg, rfc_signature) = RFC6979_SHA384_SIGNATURES[0];
    let rfc_signature = negate_s(&rfc_signature);
    let rfc_sig = rfc_kp.sign(msg);
    check_encodings(rfc_kp.public(), &RFC6979_PUBLIC_KEY);
    check_encodings(
        &Secp384r1PublicKeyAsBytes::from(rfc_kp.public()),
        &RFC6979_PUBLIC_KEY,
    );
    check_encodings(&rfc_sig, &rfc_signature);
    check_encodings(&Secp384r1SignatureAsBytes::from(&rfc_sig), &rfc_signature);
    check_encodings(&rfc_kp, &RFC6979_PRIVATE_KEY);
    check_encodings(&rfc_kp.private(), &RFC6979_PRIVATE_KEY);

    // Deserialization validates like from_bytes, so public keys are only accepted compressed.
    let mut compact = RFC6979_PUBLIC_KEY;
    compact[0] = 0x05;
    for other_encoding in [&RFC6979_PUBLIC_KEY_UNCOMPRESSED[..], &compact] {
        assert!(bcs::from_bytes::<Secp384r1PublicKey>(other_encoding).is_err());
        assert!(serde_json::from_str::<Secp384r1PublicKey>(&json_of(other_encoding)).is_err());
    }
    assert!(bcs::from_bytes::<Secp384r1Signature>(&[0; SIG_LENGTH]).is_err());
    assert!(serde_json::from_str::<Secp384r1Signature>(&json_of(&[0; SIG_LENGTH])).is_err());
    assert!(bcs::from_bytes::<Secp384r1PublicKey>(&X_ONE_COMPRESSED).is_err());
    assert!(serde_json::from_str::<Secp384r1PublicKey>(&json_of(&X_ONE_COMPRESSED)).is_err());
    assert!(bcs::from_bytes::<Secp384r1PrivateKey>(&[0; SK_LENGTH]).is_err());
    assert!(bcs::from_bytes::<Secp384r1KeyPair>(&GROUP_ORDER).is_err());
    assert!(serde_json::from_str::<Secp384r1KeyPair>(&json_of(&GROUP_ORDER)).is_err());

    // The *AsBytes types hold any bytes of the right length, and converting them validates.
    let pk_bytes: Secp384r1PublicKeyAsBytes = bcs::from_bytes(&X_ONE_COMPRESSED).unwrap();
    assert!(Secp384r1PublicKey::try_from(&pk_bytes).is_err());
    let pk_bytes: Secp384r1PublicKeyAsBytes = bcs::from_bytes(pk.as_bytes()).unwrap();
    assert_eq!(pk_bytes.0, pk.as_bytes());
    assert_eq!(Secp384r1PublicKey::try_from(&pk_bytes).unwrap(), pk);
    assert_eq!(Secp384r1PublicKeyAsBytes::from(&pk), pk_bytes);
    assert_eq!(
        serde_json::to_string(&pk_bytes).unwrap(),
        json_of(pk.as_bytes())
    );
    let signature_bytes: Secp384r1SignatureAsBytes = bcs::from_bytes(&[0; SIG_LENGTH]).unwrap();
    assert!(Secp384r1Signature::try_from(&signature_bytes).is_err());
    let signature_bytes: Secp384r1SignatureAsBytes = bcs::from_bytes(signature.as_bytes()).unwrap();
    assert_eq!(signature_bytes.0, signature.as_bytes());
    assert_eq!(
        Secp384r1Signature::try_from(&signature_bytes).unwrap(),
        signature
    );
    assert_eq!(Secp384r1SignatureAsBytes::from(&signature), signature_bytes);
    assert_eq!(
        serde_json::from_str::<Secp384r1SignatureAsBytes>(&json_of(signature.as_bytes())).unwrap(),
        signature_bytes
    );
}

#[test]
fn import_export_public_key() {
    let kp = keys().pop().unwrap();
    let public_key = kp.public();
    let export = public_key.encode_base64();
    let import = Secp384r1PublicKey::decode_base64(&export).unwrap();
    assert_eq!(&import, public_key);
}

#[test]
fn public_key_from_bytes() {
    // Only the 49-byte compressed encoding is accepted, and a key keeps the bytes it was decoded
    // from.
    assert_eq!(<Secp384r1PublicKey as VerifyingKey>::LENGTH, PK_LENGTH);
    let mut pks: Vec<_> = keys().iter().map(|kp| kp.public().clone()).collect();
    for bytes in [GENERATOR_COMPRESSED, X_ZERO_COMPRESSED] {
        pks.push(Secp384r1PublicKey::from_bytes(&bytes).unwrap());
    }
    for pk in pks {
        let compressed = pk.as_bytes().to_vec();
        let uncompressed = uncompressed(&compressed);
        assert_eq!(
            Secp384r1PublicKey::from_bytes(&compressed)
                .unwrap()
                .as_bytes(),
            compressed
        );

        // p384 also accepts the uncompressed (0x04) and compact (0x05) encodings of the point; the
        // loops below check that only the tags 0x02 and 0x03 with 49 bytes are accepted.
        let mut compact = compressed.clone();
        compact[0] = 0x05;
        assert!(p384::PublicKey::from_sec1_bytes(&compact).is_ok());
        assert!(p384::PublicKey::from_sec1_bytes(&uncompressed).is_ok());
        assert!(Secp384r1PublicKey::from_bytes(&uncompressed).is_err());
        for tag in 0..=u8::MAX {
            let mut short = compressed.clone();
            short[0] = tag;
            assert_eq!(
                Secp384r1PublicKey::from_bytes(&short).is_ok(),
                [0x02, 0x03].contains(&tag)
            );
        }

        // Other lengths are rejected.
        for len in [
            0,
            1,
            PK_LENGTH - 1,
            PK_LENGTH + 1,
            2 * SCALAR_LENGTH,
            UNCOMPRESSED_PK_LENGTH,
            UNCOMPRESSED_PK_LENGTH + 1,
        ] {
            let mut bytes = compressed.clone();
            bytes.resize(len, 0);
            assert_eq!(
                Secp384r1PublicKey::from_bytes(&bytes),
                Err(FastCryptoError::InvalidInput)
            );
        }
    }

    // An x-coordinate that is not on the curve or not reduced modulo p, and the identity (a single
    // zero byte in SEC1) are rejected. Reduced modulo p, the x-coordinate of X_ZERO_UNREDUCED is on
    // the curve.
    let mut x_one_odd = X_ONE_COMPRESSED;
    x_one_odd[0] = 0x03;
    for bytes in [
        &X_ONE_COMPRESSED[..],
        &x_one_odd,
        &X_ZERO_UNREDUCED,
        &[0x00],
        &[0; PK_LENGTH],
    ] {
        assert_eq!(
            Secp384r1PublicKey::from_bytes(bytes),
            Err(FastCryptoError::InvalidInput)
        );
    }
}

#[test]
fn import_export_secret_key() {
    let kp = keys().pop().unwrap();
    let secret_key = kp.private();
    let export = secret_key.encode_base64();
    let import = Secp384r1PrivateKey::decode_base64(&export).unwrap();
    assert_eq!(import, secret_key);
}

#[test]
fn private_key_from_bytes() {
    let kp = keys().pop().unwrap();
    let sk = kp.private();
    let rebuilt = Secp384r1PrivateKey::from_bytes(sk.as_bytes()).unwrap();
    assert_eq!(rebuilt, sk);
    assert_eq!(rebuilt.as_bytes(), sk.as_bytes());
    assert_eq!(
        Secp384r1PrivateKey::from_bytes(&sk.as_bytes()[1..]),
        Err(FastCryptoError::InputLengthWrong(SK_LENGTH))
    );
}

#[test]
fn non_canonical_secret_key() {
    // Private keys are integers in [1, n - 1], and key pairs are decoded from their private key.
    let one = add_small(&[0; SK_LENGTH], 1);
    let order_minus_one = add_small(&GROUP_ORDER, -1);
    for (bytes, valid) in [
        ([0; SK_LENGTH], false),
        (one, true),
        (order_minus_one, true),
        (GROUP_ORDER, false),
        (add_small(&GROUP_ORDER, 1), false),
        ([0xff; SK_LENGTH], false),
    ] {
        let expected = match valid {
            true => Ok(()),
            false => Err(FastCryptoError::InvalidInput),
        };
        assert_eq!(
            Secp384r1PrivateKey::from_bytes(&bytes).map(|_| ()),
            expected
        );
        assert_eq!(Secp384r1KeyPair::from_bytes(&bytes).map(|_| ()), expected);
    }

    // The public key of 1 is the generator, and the public key of n - 1 is its negation.
    let mut negated_generator = GENERATOR_COMPRESSED;
    negated_generator[0] = 0x02;
    for (sk, pk) in [
        (one, GENERATOR_COMPRESSED),
        (order_minus_one, negated_generator),
    ] {
        let kp = Secp384r1KeyPair::from_bytes(&sk).unwrap();
        assert_eq!(kp.public().as_bytes(), pk);
        assert_eq!(kp.as_bytes(), sk);
    }

    // Only 48 bytes are accepted. p384 also accepts 24 to 47 bytes and pads them with zeros.
    for len in 0..=2 * SK_LENGTH {
        let bytes = vec![1; len];
        let expected = match len == SK_LENGTH {
            true => Ok(()),
            false => Err(FastCryptoError::InputLengthWrong(SK_LENGTH)),
        };
        assert_eq!(
            Secp384r1PrivateKey::from_bytes(&bytes).map(|_| ()),
            expected
        );
        assert_eq!(Secp384r1KeyPair::from_bytes(&bytes).map(|_| ()), expected);
        assert_eq!(
            SigningKey::from_slice(&bytes).is_ok(),
            (24..=SK_LENGTH).contains(&len)
        );
    }
}

#[test]
fn key_pair_from_string_roundtrip() {
    let kp = keys().pop().unwrap();
    let kp_str = Base64::encode(kp.as_ref());
    let recovered = Secp384r1KeyPair::from_str(&kp_str).unwrap();
    assert_eq!(kp, recovered);
}

#[test]
#[cfg(feature = "copy_key")]
fn test_copy_key_pair() {
    let kp = keys().pop().unwrap();
    let kp_copied = kp.copy();
    assert_eq!(kp, kp_copied);
    assert_eq!(kp.as_bytes(), kp_copied.as_bytes());
}

#[test]
fn serialize_private_key_only_for_keypair() {
    for kp in keys() {
        let serialized_kp = bincode::serialize(&kp).unwrap();
        assert_eq!(serialized_kp.len(), SECP384R1_KEYPAIR_LENGTH);
        let sk = kp.private();
        let serialized_sk = bincode::serialize(&sk).unwrap();
        assert_eq!(serialized_sk, serialized_kp);
    }
}

#[test]
fn to_from_bytes_signature() {
    let kp = keys().pop().unwrap();
    let signature = kp.sign(MSG);
    let rebuilt = <Secp384r1Signature as ToFromBytes>::from_bytes(signature.as_ref()).unwrap();
    assert_eq!(rebuilt, signature);
    assert_eq!(rebuilt.as_bytes(), signature.as_bytes());
    // Sui splits flag || signature || public key by the LENGTH of the traits.
    assert_eq!(<Secp384r1Signature as Authenticator>::LENGTH, SIG_LENGTH);

    // Only 96 bytes r || s are accepted, so DER encoded signatures are rejected.
    for len in [0, 1, SCALAR_LENGTH, SIG_LENGTH - 1, SIG_LENGTH + 1, 104] {
        let mut bytes = signature.as_ref().to_vec();
        bytes.resize(len, 0);
        assert_eq!(
            <Secp384r1Signature as ToFromBytes>::from_bytes(&bytes),
            Err(FastCryptoError::InputLengthWrong(SIG_LENGTH))
        );
    }

    // r and s must be in [1, n - 1], and accepted values are encoded as given.
    for (value, valid) in [
        ([0; SCALAR_LENGTH], false),
        (add_small(&[0; SCALAR_LENGTH], 1), true),
        (add_small(&GROUP_ORDER, -1), true),
        (GROUP_ORDER, false),
        ([0xff; SCALAR_LENGTH], false),
    ] {
        for offset in [0, SCALAR_LENGTH] {
            let mut bytes = signature.as_ref().to_vec();
            bytes[offset..offset + SCALAR_LENGTH].copy_from_slice(&value);
            let decoded = <Secp384r1Signature as ToFromBytes>::from_bytes(&bytes);
            assert_eq!(decoded.is_ok(), valid);
            match decoded {
                Ok(decoded) => assert_eq!(decoded.as_bytes(), bytes),
                Err(e) => assert_eq!(e, FastCryptoError::InvalidInput),
            }
        }
    }
}

//
// Signature verification tests
//

#[test]
fn verify_invalid_signature() {
    // A signature does not verify for another message or under another key.
    let signature = HONEST_KEYS[3].sign(MSG);
    assert!(HONEST_KEYS[3].public().verify(MSG, &signature).is_ok());
    assert_eq!(
        HONEST_KEYS[3].public().verify(b"Bad message!", &signature),
        Err(FastCryptoError::InvalidSignature)
    );
    assert_eq!(
        HONEST_KEYS[0].public().verify(MSG, &signature),
        Err(FastCryptoError::InvalidSignature)
    );
}

#[test]
fn fail_to_verify_if_upper_s() {
    // The high-s twin of a signature decodes, but verify rejects it. verify_also_high_s accepts
    // both.
    let kp = keys().pop().unwrap();
    let low_s = kp.sign(MSG);
    let high_s = negate_s(low_s.as_ref());
    assert!(is_high_s(&high_s));
    let high_s = <Secp384r1Signature as ToFromBytes>::from_bytes(&high_s).unwrap();
    assert_eq!(
        kp.public().verify(MSG, &high_s),
        Err(FastCryptoError::InvalidSignature)
    );
    assert!(kp.public().verify_also_high_s(MSG, &high_s).is_ok());
    assert!(kp.public().verify_also_high_s(MSG, &low_s).is_ok());
}

#[test]
fn verify_fails_if_verification_point_is_identity() {
    // With r = -z / d, where z is the hash of the message and d the private key, and s = 1, the
    // point u1 G + u2 Q computed by verification is z G - z G, the identity, which has no
    // x-coordinate.
    let kp = keys().pop().unwrap();
    let d = <Scalar as Reduce<U384>>::reduce_bytes(FieldBytes::from_slice(kp.as_bytes()));
    let z = <Scalar as Reduce<U384>>::reduce_bytes(&Sha384::digest(MSG));
    let r = -(z * d.invert().unwrap());
    let bytes = Signature::from_scalars(r, Scalar::ONE)
        .unwrap()
        .to_bytes()
        .to_vec();
    let signature = <Secp384r1Signature as ToFromBytes>::from_bytes(&bytes).unwrap();
    assert_eq!(
        kp.public().verify(MSG, &signature),
        Err(FastCryptoError::InvalidSignature)
    );
}

#[test]
fn sign_and_verify_with_small_keys() {
    // The private keys 1, 2, 3, n - 1 and n - 2, whose public keys are small multiples of the
    // generator. ring derives the same public keys and accepts the signatures.
    for sk in [
        add_small(&[0; SK_LENGTH], 1),
        add_small(&[0; SK_LENGTH], 2),
        add_small(&[0; SK_LENGTH], 3),
        add_small(&GROUP_ORDER, -1),
        add_small(&GROUP_ORDER, -2),
    ] {
        let kp = Secp384r1KeyPair::from_bytes(&sk).unwrap();
        let uncompressed_pk = uncompressed(kp.public().as_bytes());
        assert!(ring_accepts_key_pair(&sk, &uncompressed_pk));
        let signature = kp.sign(MSG);
        assert!(ring_verify(&uncompressed_pk, MSG, signature.as_ref()));
        assert!(kp.public().verify(MSG, &signature).is_ok());
    }
}

#[test]
fn rfc6979_test_vectors() {
    // RFC 6979, A.2.6: deterministic signatures with P-384 and SHA-384. Signing normalizes s, and
    // the s of both RFC signatures is high, so signing gives them with s replaced by n - s. The RFC
    // signatures themselves only pass verify_also_high_s.
    let kp = Secp384r1KeyPair::from_bytes(&RFC6979_PRIVATE_KEY).unwrap();
    assert_eq!(kp.public().as_bytes(), RFC6979_PUBLIC_KEY);
    for (msg, expected) in RFC6979_SHA384_SIGNATURES {
        assert!(is_high_s(&expected));
        let signature = kp.sign(msg);
        assert_eq!(signature.as_bytes(), negate_s(&expected));
        assert!(kp.public().verify(msg, &signature).is_ok());
        let expected = <Secp384r1Signature as ToFromBytes>::from_bytes(&expected).unwrap();
        assert!(kp.public().verify(msg, &expected).is_err());
        assert!(kp.public().verify_also_high_s(msg, &expected).is_ok());
    }
}

#[test]
fn wycheproof_test() {
    // Wycheproof follows plain ECDSA, where both (r, s) and (r, n - s) are valid, so
    // verify_also_high_s accepts exactly its valid signatures, and verify those with a low s. The
    // P1363 suite encodes signatures as r || s, like from_bytes. Its keys are uncompressed.
    let (mut accepted, mut valid_high_s) = (0, 0);
    for test_group in TestSet::load(TestName::EcdsaSecp384r1Sha384P1363)
        .unwrap()
        .test_groups
    {
        let pk = Secp384r1PublicKey::from_bytes(&compressed(&test_group.key.key)).unwrap();
        for test in test_group.tests {
            let valid = test.result == TestResult::Valid;
            let high_s = is_valid_signature(&test.sig) && is_high_s(&test.sig);
            let signature = <Secp384r1Signature as ToFromBytes>::from_bytes(&test.sig);
            let ok = signature
                .as_ref()
                .is_ok_and(|signature| pk.verify(&test.msg, signature).is_ok());
            let ok_also_high_s = signature
                .as_ref()
                .is_ok_and(|signature| pk.verify_also_high_s(&test.msg, signature).is_ok());
            assert_eq!(ok, valid && !high_s, "tc {}: {}", test.tc_id, test.comment);
            assert_eq!(ok_also_high_s, valid, "tc {}: {}", test.tc_id, test.comment);
            accepted += ok as usize;
            valid_high_s += (valid && high_s) as usize;
        }
    }
    assert_eq!((accepted, valid_high_s), (105, 88));
}

#[test]
fn verify_real_nitro_attestation_signature() {
    // parse_nitro_attestation checks the ES384 header and returns the signature and the signed COSE
    // Sig_structure. The signature has a high s, so verify_also_high_s accepts it, and verify only
    // once s is normalized.
    let document = Hex::decode(VALID_PCR16_ATTESTATION).unwrap();
    let (signature, signed_message, _) =
        parse_nitro_attestation(&document, true, true, true).unwrap();
    let pk = Secp384r1PublicKey::from_bytes(&NITRO_LEAF_PUBLIC_KEY).unwrap();
    assert!(is_high_s(&signature));
    let high_s = <Secp384r1Signature as ToFromBytes>::from_bytes(&signature).unwrap();
    assert!(pk.verify_also_high_s(&signed_message, &high_s).is_ok());
    assert_eq!(
        pk.verify(&signed_message, &high_s),
        Err(FastCryptoError::InvalidSignature)
    );
    let normalized =
        <Secp384r1Signature as ToFromBytes>::from_bytes(&negate_s(&signature)).unwrap();
    assert!(pk.verify(&signed_message, &normalized).is_ok());
}

#[test]
fn verify_valid_batch() {
    let (pubkeys, signatures) = signature_test_inputs();
    assert!(Secp384r1PublicKey::verify_batch_empty_fail(MSG, &pubkeys, &signatures).is_ok());
}

#[test]
fn verify_invalid_batch() {
    let (pubkeys, mut signatures) = signature_test_inputs();
    signatures.swap(0, 1);
    assert_eq!(
        Secp384r1PublicKey::verify_batch_empty_fail(MSG, &pubkeys, &signatures),
        Err(FastCryptoError::InvalidSignature)
    );
}

#[test]
fn verify_empty_batch() {
    assert_eq!(
        Secp384r1PublicKey::verify_batch_empty_fail(MSG, &[], &[]),
        Err(FastCryptoError::InvalidInput)
    );
}

#[test]
fn verify_batch_missing_public_keys() {
    let (pubkeys, signatures) = signature_test_inputs();
    for (pks, sigs) in [
        (&pubkeys[1..], &signatures[..]),
        (&pubkeys[..2], &signatures[..]),
        (&pubkeys[..], &signatures[..2]),
    ] {
        assert_eq!(
            Secp384r1PublicKey::verify_batch_empty_fail(MSG, pks, sigs),
            Err(FastCryptoError::InvalidInput)
        );
    }
}

#[test]
fn verify_valid_batch_different_msg() {
    let inputs = test_helpers::signature_test_inputs_different_msg::<Secp384r1KeyPair>();
    assert!(Secp384r1PublicKey::verify_batch_empty_fail_different_msg(
        &inputs.digests,
        &inputs.pubkeys,
        &inputs.signatures
    )
    .is_ok());
}

#[test]
fn verify_invalid_batch_different_msg() {
    // Empty inputs and length mismatches. All the entries are valid, so ignoring the end of a longer
    // list would accept it.
    let mut inputs = test_helpers::signature_test_inputs_different_msg::<Secp384r1KeyPair>();
    let (msgs, pks, sigs) = (&inputs.digests, &inputs.pubkeys, &inputs.signatures);
    for (m, p, s) in iproduct!([0, 2, 3], [0, 2, 3], [0, 2, 3]) {
        let expected = match m == p && p == s && s > 0 {
            true => Ok(()),
            false => Err(FastCryptoError::InvalidInput),
        };
        assert_eq!(
            Secp384r1PublicKey::verify_batch_empty_fail_different_msg(
                &msgs[..m],
                &pks[..p],
                &sigs[..s]
            ),
            expected
        );
    }

    inputs.signatures.swap(0, 1);
    assert_eq!(
        Secp384r1PublicKey::verify_batch_empty_fail_different_msg(
            &inputs.digests,
            &inputs.pubkeys,
            &inputs.signatures
        ),
        Err(FastCryptoError::InvalidSignature)
    );
}

//
// Other tests
//

#[test]
fn public_key_ordering() {
    // Ord is the order of the compressed encodings, which start with the parity of y. The generator
    // has an odd y, so it is greater than its negation.
    let generator = Secp384r1PublicKey::from_bytes(&GENERATOR_COMPRESSED).unwrap();
    let mut negated_bytes = GENERATOR_COMPRESSED;
    negated_bytes[0] = 0x02;
    let negated = Secp384r1PublicKey::from_bytes(&negated_bytes).unwrap();
    assert_eq!(generator.cmp(&negated), Ordering::Greater);

    // Ord, Eq and Hash agree with each other and with the bytes.
    let mut pks: Vec<_> = keys().iter().map(|kp| kp.public().clone()).collect();
    pks.extend([
        generator,
        negated,
        Secp384r1PublicKey::from_bytes(&X_ZERO_COMPRESSED).unwrap(),
    ]);
    for pk1 in &pks {
        for pk2 in &pks {
            assert_eq!(pk1.cmp(pk2), pk1.as_bytes().cmp(pk2.as_bytes()));
            assert_eq!(pk1.partial_cmp(pk2), Some(pk1.cmp(pk2)));
            assert_eq!(pk1.cmp(pk2) == Ordering::Equal, pk1 == pk2);
            assert_eq!(pk1 == pk2, hash_of(pk1) == hash_of(pk2));
        }
    }
}

#[test]
fn hash_public_key() {
    let kp = keys().pop().unwrap();
    let public_key = kp.public();
    assert_eq!(hash_of(public_key), hash_of(public_key.as_bytes()));
}

#[test]
fn fmt_public_key() {
    let kp = keys().pop().unwrap();
    let public_key = kp.public();
    let expected = Base64::encode(public_key.as_bytes());
    assert_eq!(public_key.to_string(), expected);
    assert_eq!(format!("{:?}", public_key), expected);
}

#[test]
fn fmt_signature() {
    let sig = keys().pop().unwrap().sign(MSG);
    let expected = Base64::encode(sig.as_bytes());
    assert_eq!(sig.to_string(), expected);
    assert_eq!(format!("{:?}", sig), expected);
}

#[tokio::test]
async fn signature_service() {
    let kp = keys().pop().unwrap();
    let pk = kp.public().clone();
    let service = SignatureService::new(kp);
    let digest = Blake2b256::digest(MSG);
    let signature = service.request_signature(digest).await;
    assert!(pk.verify(digest.as_ref(), &signature).is_ok());
}

#[test]
fn test_sk_zeroization_on_drop() {
    // The memory of a private key holds the secret twice: as bytes, and as the scalar of p384 (in
    // Montgomery form). Neither remains after drop: the bytes are wiped and p384 sets the scalar
    // to one.
    let kp = keys().pop().unwrap();
    let sk_bytes = kp.as_bytes().to_vec();
    let scalar = memory_of(
        &**SigningKey::from_slice(&sk_bytes)
            .unwrap()
            .as_nonzero_scalar(),
    );
    let one = memory_of(&Scalar::ONE);

    let ptr: *const u8;
    {
        let sk = kp.private();
        ptr = &sk as *const Secp384r1PrivateKey as *const u8;
        let memory = memory_of(&sk);
        assert!(contains(&memory, &sk_bytes));
        assert!(contains(&memory, &scalar));
        assert!(!contains(&memory, &one));
    }

    let len = std::mem::size_of::<Secp384r1PrivateKey>();
    let memory = unsafe { std::slice::from_raw_parts(ptr, len) };
    assert!(!contains(memory, &sk_bytes));
    assert!(!contains(memory, &scalar));
    assert!(contains(memory, &one));
}

#[test]
fn dont_display_secrets() {
    let kp = keys().pop().unwrap();
    let secret_encodings = [Base64::encode(kp.as_bytes()), hex::encode(kp.as_bytes())];
    let kp_debug = format!("{:?}", kp);
    assert!(kp_debug.contains(&Base64::encode(kp.public().as_bytes())));
    let sk = kp.private();
    assert_eq!(format!("{}", sk), "<elided secret for Secp384r1PrivateKey>");
    assert_eq!(
        format!("{:?}", sk),
        "<elided secret for Secp384r1PrivateKey>"
    );
    for encoding in &secret_encodings {
        assert!(!kp_debug.contains(encoding));
    }
}

//
// Proptests
//

/// Key pairs from a seed.
fn arb_keypair() -> impl Strategy<Value = Secp384r1KeyPair> {
    any::<[u8; 32]>()
        .prop_map(|seed| Secp384r1KeyPair::generate(&mut StdRng::from_seed(seed)))
        .no_shrink()
}

/// One of the honest public keys.
fn arb_honest_public_key() -> impl Strategy<Value = Vec<u8>> {
    (0..HONEST_KEYS.len()).prop_map(|i| HONEST_KEYS[i].public().as_bytes().to_vec())
}

/// Public keys: honest keys, random x-coordinates (about half of them are on the curve), bit flips,
/// other lengths and arbitrary bytes. Other tags and encodings and edge-case x-coordinates are
/// checked exhaustively in public_key_from_bytes.
fn arb_public_key_bytes() -> impl Strategy<Value = Vec<u8>> {
    prop_oneof![
        arb_honest_public_key(),
        (
            prop_oneof![Just(0x02), Just(0x03)],
            any::<[u8; SCALAR_LENGTH]>()
        )
            .prop_map(|(tag, x)| [&[tag], &x[..]].concat()),
        (arb_honest_public_key(), 0..PK_LENGTH * 8).prop_map(|(mut bytes, bit)| {
            bytes[bit / 8] ^= 1 << (bit % 8);
            bytes
        }),
        (arb_honest_public_key(), 0..3 * PK_LENGTH).prop_map(|(mut bytes, len)| {
            bytes.resize(len, 0);
            bytes
        }),
        collection::vec(any::<u8>(), 0..3 * PK_LENGTH),
    ]
}

/// One of the honest signatures, as (key index, message index, signature).
fn arb_honest_signature() -> impl Strategy<Value = (usize, usize, Vec<u8>)> {
    (0..HONEST_KEYS.len(), 0..MESSAGES.len())
        .prop_map(|(i, j)| (i, j, HONEST_SIGNATURES[i][j].clone()))
}

/// Signatures with the key and message to verify them with: honest signatures, their high-s
/// twins, signatures for another key or message, bit flips, other lengths and arbitrary bytes.
fn arb_signature_input() -> impl Strategy<Value = (usize, usize, Vec<u8>)> {
    prop_oneof![
        2 => arb_honest_signature(),
        1 => arb_honest_signature().prop_map(|(i, j, signature)| (i, j, negate_s(&signature))),
        1 => (arb_honest_signature(), 0..HONEST_KEYS.len(), 0..MESSAGES.len())
            .prop_map(|((_, _, signature), i, j)| (i, j, signature)),
        1 => (arb_honest_signature(), 0..SIG_LENGTH * 8).prop_map(|((i, j, mut signature), bit)| {
            signature[bit / 8] ^= 1 << (bit % 8);
            (i, j, signature)
        }),
        2 => (arb_honest_signature(), 0..2 * SIG_LENGTH).prop_map(|((i, j, mut signature), len)| {
            signature.resize(len, 0);
            (i, j, signature)
        }),
        1 => (
            0..HONEST_KEYS.len(),
            0..MESSAGES.len(),
            collection::vec(any::<u8>(), SIG_LENGTH)
        ),
    ]
}

/// Private keys: arbitrary 48 bytes (almost all valid), values near 0, n and 2^384 and other
/// lengths.
fn arb_private_key_bytes() -> impl Strategy<Value = Vec<u8>> {
    prop_oneof![
        3 => any::<[u8; SK_LENGTH]>().prop_map(|bytes| bytes.to_vec()),
        1 => (
            prop_oneof![
                Just([0; SK_LENGTH]),
                Just(GROUP_ORDER),
                Just([0xff; SK_LENGTH])
            ],
            -3i64..=3
        )
            .prop_map(|(base, delta)| add_small(&base, delta).to_vec()),
        1 => collection::vec(any::<u8>(), 0..2 * SK_LENGTH),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(16))]

    #[test]
    fn test_keypair_roundtrip(kp in arb_keypair()) {
        let decoded: Secp384r1KeyPair =
            bincode::deserialize(&bincode::serialize(&kp).unwrap()).unwrap();
        prop_assert_eq!(decoded, kp);
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(32))]

    #[test]
    fn test_decode_adversarial_private_keys(bytes in arb_private_key_bytes()) {
        // Exactly 48 bytes encoding an integer in [1, n - 1] are accepted.
        let valid = is_valid_scalar(&bytes);
        let sk = Secp384r1PrivateKey::from_bytes(&bytes);
        prop_assert_eq!(sk.is_ok(), valid);
        let kp = Secp384r1KeyPair::from_bytes(&bytes);
        prop_assert_eq!(kp.is_ok(), valid);
        let (Ok(sk), Ok(kp)) = (sk, kp) else {
            return Ok(());
        };
        prop_assert_eq!(sk.as_bytes(), &bytes[..]);
        prop_assert_eq!(kp.as_bytes(), &bytes[..]);

        // ring derives the same public key, and the signature verifies here and under ring.
        let uncompressed_pk = uncompressed(kp.public().as_bytes());
        prop_assert!(ring_accepts_key_pair(&bytes, &uncompressed_pk));
        let signature = kp.sign(MSG);
        prop_assert!(kp.public().verify(MSG, &signature).is_ok());
        prop_assert!(ring_verify(&uncompressed_pk, MSG, signature.as_ref()));
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    #[test]
    fn test_decode_adversarial_public_keys(bytes in arb_public_key_bytes()) {
        // from_bytes accepts exactly the encodings of the specification.
        let decoded = Secp384r1PublicKey::from_bytes(&bytes);
        let point = decompress(&bytes);
        prop_assert_eq!(decoded.is_ok(), point.is_some());
        let (Ok(pk), Some(point)) = (decoded, point) else {
            return Ok(());
        };
        prop_assert_eq!(pk.as_bytes(), &bytes[..]);

        // Verification uses the point of the specification, with the y that the tag gives.
        let decoded_point = p384::PublicKey::from_sec1_bytes(pk.as_bytes())
            .unwrap()
            .to_encoded_point(false);
        prop_assert_eq!(decoded_point.as_bytes(), &point[..]);
    }

    #[test]
    fn test_decode_and_verify_adversarial_signatures(
        (i, j, bytes) in arb_signature_input()
    ) {
        let (pk, msg) = (HONEST_KEYS[i].public(), MESSAGES[j]);

        // Decoding accepts exactly r || s with r and s in [1, n - 1].
        let decoded = <Secp384r1Signature as ToFromBytes>::from_bytes(&bytes);
        prop_assert_eq!(decoded.is_ok(), is_valid_signature(&bytes));
        let Ok(signature) = decoded else {
            return Ok(());
        };
        prop_assert_eq!(signature.as_bytes(), &bytes[..]);

        // verify_also_high_s is ECDSA verification, as in ring, and verify also rejects a high s.
        let ring_verified = ring_verify(&uncompressed(pk.as_bytes()), msg, &bytes);
        prop_assert_eq!(pk.verify_also_high_s(msg, &signature).is_ok(), ring_verified);
        let verified = pk.verify(msg, &signature).is_ok();
        prop_assert_eq!(verified, ring_verified && !is_high_s(&bytes));

        // The inputs never sign with the honest keys, so only the honest signature and its high-s
        // twin verify.
        if ring_verified {
            let honest = &HONEST_SIGNATURES[i][j];
            prop_assert!(bytes == *honest || bytes == negate_s(honest));
        }
    }
}

#[test]
fn test_proptest_strategies_are_not_vacuous() {
    // A good part of the adversarial inputs above is accepted, and a good part is rejected. The
    // proptests check that the implementation agrees with the predicates below.
    const SAMPLES: usize = 100;
    let mut runner = TestRunner::deterministic();
    let public_keys = samples(arb_public_key_bytes(), SAMPLES, &mut runner);
    let signature_inputs = samples(arb_signature_input(), SAMPLES, &mut runner);
    let private_keys = samples(arb_private_key_bytes(), SAMPLES, &mut runner);
    let counts = [
        count(&public_keys, |bytes| decompress(bytes).is_some()),
        count(&signature_inputs, |(_, _, bytes)| is_valid_signature(bytes)),
        count(&signature_inputs, |(i, j, bytes)| {
            let pk = uncompressed(HONEST_KEYS[*i].public().as_bytes());
            is_valid_signature(bytes) && ring_verify(&pk, MESSAGES[*j], bytes)
        }),
        count(&signature_inputs, |(i, j, bytes)| {
            let pk = uncompressed(HONEST_KEYS[*i].public().as_bytes());
            is_valid_signature(bytes) && !is_high_s(bytes) && ring_verify(&pk, MESSAGES[*j], bytes)
        }),
        count(&private_keys, |bytes| is_valid_scalar(bytes)),
    ];
    println!(
        "public keys, signatures, verified with any s, verified with a low s, private keys: \
         {counts:?}"
    );
    for accepted in counts {
        assert!(
            accepted > SAMPLES / 10 && accepted < SAMPLES * 9 / 10,
            "{counts:?}"
        );
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    #[test]
    fn test_verify_matches_p384(
        kp in arb_keypair(),
        msg in collection::vec(any::<u8>(), 0..64),
        negate in any::<bool>(),
        flip in prop::option::of((0..SIG_LENGTH, 0u8..8)),
    ) {
        // The windowed two-scalar multiplication in verify gives the same result as p384, for
        // signatures with a low or a high s and for signatures with one bit flipped.
        let mut bytes = kp.sign(&msg).as_ref().to_vec();
        if negate {
            bytes = negate_s(&bytes).to_vec();
        }
        if let Some((i, bit)) = flip {
            bytes[i] ^= 1 << bit;
        }
        let Ok(signature) = <Secp384r1Signature as ToFromBytes>::from_bytes(&bytes) else {
            return Ok(());
        };
        let pk = p384::ecdsa::VerifyingKey::from_sec1_bytes(kp.public().as_bytes()).unwrap();
        let sig = p384::ecdsa::Signature::from_slice(&bytes).unwrap();
        let expected = p384::ecdsa::signature::Verifier::verify(&pk, &msg, &sig).is_ok();
        prop_assert_eq!(kp.public().verify_also_high_s(&msg, &signature).is_ok(), expected);
    }
}

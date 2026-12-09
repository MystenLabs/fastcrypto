// Copyright (c) 2022, Mysten Labs, Inc.
// SPDX-License-Identifier: Apache-2.0

use aws_lc_rs::encoding::AsDer;
use aws_lc_rs::signature::{UnparsedPublicKey, ECDSA_P521_SHA512_FIXED};
use base64::Engine as _;
use ecdsa::signature::hazmat::PrehashVerifier as _;
use hex_literal::hex;
use itertools::iproduct;
use once_cell::sync::Lazy;
use p521::ecdsa::Signature;
use p521::elliptic_curve::bigint::ArrayEncoding;
use p521::elliptic_curve::ops::Reduce;
use p521::elliptic_curve::sec1::ToEncodedPoint;
use p521::{FieldBytes, NistP521, Scalar, U576};
use proptest::collection;
use proptest::test_runner::TestRunner;
use proptest::{prelude::*, strategy::Strategy};
use rand::{rngs::StdRng, SeedableRng as _};
use sha2::{Digest as _, Sha512};
use std::cmp::Ordering;
use std::collections::hash_map::DefaultHasher;
use std::fmt::Debug;
use std::hash::{Hash, Hasher};
use std::str::FromStr;
use wycheproof::ecdsa::{TestName, TestSet};
use wycheproof::TestResult;

use crate::encoding::{Base64, Encoding};
use crate::error::FastCryptoError;
use crate::hash::{Blake2b256, HashFunction};
use crate::secp521r1::{
    Secp521r1KeyPair, Secp521r1PrivateKey, Secp521r1PublicKey, Secp521r1PublicKeyAsBytes,
    Secp521r1Signature, Secp521r1SignatureAsBytes, SECP521R1_KEYPAIR_LENGTH,
    SECP521R1_PRIVATE_KEY_LENGTH, SECP521R1_PUBLIC_KEY_LENGTH, SECP521R1_SIGNATURE_LENGTH,
};
use crate::signature_service::SignatureService;
use crate::test_helpers::{self, count, samples, verify_serialization};
use crate::traits::{
    Authenticator, EncodeDecodeBase64, KeyPair, Signer, SigningKey, ToFromBytes, VerifyingKey,
};

//
// Helper functions
//

const MSG: &[u8] = b"Hello, world!";

const PK_LENGTH: usize = SECP521R1_PUBLIC_KEY_LENGTH;
const SIG_LENGTH: usize = SECP521R1_SIGNATURE_LENGTH;
const SK_LENGTH: usize = SECP521R1_PRIVATE_KEY_LENGTH;

/// The length of a field element and of a scalar, so of x and y, of r and s and of a private key.
/// Field elements and scalars have 521 bits, so the top 7 bits of these 66 bytes are zero.
const SCALAR_LENGTH: usize = 66;

/// The length of the uncompressed SEC1 encoding of a point, 0x04 || x || y.
const UNCOMPRESSED_PK_LENGTH: usize = 1 + 2 * SCALAR_LENGTH;

/// The length of the longest ASN.1 DER encoding of a signature: a 3-byte sequence header and two
/// integers of at most 66 bytes, each with a 2-byte header. r and s have 521 bits, so they never
/// need a leading zero byte.
const DER_SIGNATURE_MAX_LENGTH: usize = 3 + 2 * (2 + SCALAR_LENGTH);

/// 2^521 + 1, the smallest value above 2^521 that is not 0 when only its 521 bits are kept, or when
/// reduced modulo n. Accepting it as a scalar means not checking the range.
const TWO_TO_THE_521_PLUS_ONE: [u8; SCALAR_LENGTH] = hex!("020000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001");

/// The order n of the P-521 group, big-endian.
const GROUP_ORDER: [u8; SCALAR_LENGTH] = hex!("01fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffa51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e91386409");

/// floor(n / 2), big-endian. A signature has a low s if s <= floor(n / 2).
const HALF_GROUP_ORDER: [u8; SCALAR_LENGTH] = hex!("00fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffd28c343c1df97cb35bfe600a47b84d2e81ddae4dc44ce23d75db7db8f489c3204");

/// The field modulus p = 2^521 - 1, big-endian.
const FIELD_MODULUS: [u8; SCALAR_LENGTH] = hex!("01ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff");

/// The compressed encoding of the generator, which is the public key of the private key 1. Its y is
/// even.
const GENERATOR_COMPRESSED: [u8; PK_LENGTH] = hex!("0200c6858e06b70404e9cd9e3ecb662395b4429c648139053fb521f828af606b4d3dbaa14b5e77efe75928fe1dc127a2ffa8de3348b3c1856a429bf97e7e31c2e5bd66");

/// The compressed encoding of a point with x = 0, the smallest x-coordinate on the curve.
const X_ZERO_COMPRESSED: [u8; PK_LENGTH] = hex!("02000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000");

/// `X_ZERO_COMPRESSED` with x = p = 2^521 - 1 instead of 0, that is, the same field element not
/// reduced modulo p.
const X_ZERO_UNREDUCED: [u8; PK_LENGTH] = hex!("0201ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff");

/// A compressed encoding with x = 3, the smallest value that is not the x-coordinate of a point on
/// the curve.
const X_THREE_COMPRESSED: [u8; PK_LENGTH] = hex!("02000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000003");

/// The x-coordinate of the points (x, 9) and (x, p - 9). In SEC1, 0x02 || x is (x, p - 9), whose y
/// is even, and 0x03 || x is (x, 9). p521 0.13 decodes them the other way round, since it takes the
/// parity of y from a representation that is not reduced modulo p, which happens for small y.
/// aws-lc-rs decodes them as SEC1 does.
const X_SMALL_Y: [u8; SCALAR_LENGTH] = hex!("01483d34adb8a0212de563e4004013d44010adeb25fa54c418ea9c4e5bd1e2a00294e3b1d25daf5864b8b75dd5fda07d293b68a445d4a2472840af3431dbb1540e92");

/// The private key of RFC 6979, A.2.7, its public key (Ux, Uy) in the uncompressed encoding
/// 0x04 || Ux || Uy, and its compressed encoding: Uy is odd, so the tag is 0x03.
const RFC6979_PRIVATE_KEY: [u8; SK_LENGTH] = hex!("00fad06daa62ba3b25d2fb40133da757205de67f5bb0018fee8c86e1b68c7e75caa896eb32f1f47c70855836a6d16fcc1466f6d8fbec67db89ec0c08b0e996b83538");
const RFC6979_PUBLIC_KEY_UNCOMPRESSED: [u8; UNCOMPRESSED_PK_LENGTH] = hex!("0401894550d0785932e00eaa23b694f213f8c3121f86dc97a04e5a7167db4e5bcd371123d46e45db6b5d5370a7f20fb633155d38ffa16d2bd761dcac474b9a2f5023a400493101c962cd4d2fddf782285e64584139c2f91b47f87ff82354d6630f746a28a0db25741b5b34a828008b22acc23f924faafbd4d33f81ea66956dfeaa2bfdfcf5");
const RFC6979_PUBLIC_KEY: [u8; PK_LENGTH] = hex!("0301894550d0785932e00eaa23b694f213f8c3121f86dc97a04e5a7167db4e5bcd371123d46e45db6b5d5370a7f20fb633155d38ffa16d2bd761dcac474b9a2f5023a4");

/// The messages and signatures r || s with SHA-512 of RFC 6979, A.2.7. The first has a low s and
/// the second a high s.
const RFC6979_SHA512_SIGNATURES: [(&[u8], [u8; SIG_LENGTH]); 2] = [
    (
        b"sample",
        hex!("00c328fafcbd79dd77850370c46325d987cb525569fb63c5d3bc53950e6d4c5f174e25a1ee9017b5d450606add152b534931d7d4e8455cc91f9b15bf05ec36e377fa00617cce7cf5064806c467f678d3b4080d6f1cc50af26ca209417308281b68af282623eaa63e5b5c0723d8b8c37ff0777b1a20f8ccb1dccc43997f1ee0e44da4a67a"),
    ),
    (
        b"test",
        hex!("013e99020abf5cee7525d16b69b229652ab6bdf2affcaef38773b4b7d08725f10cdb93482fdcc54edcee91eca4166b2a7c6265ef0ce2bd7051b7cef945babd47ee6d01fbd0013c674aa79cb39849527916ce301c66ea7ce8b80682786ad60f98f7e78a19ca69eff5c57400e3b3a0ad66ce0978214d13baf4e9ac60752f7b155e2de4dce3"),
    ),
];

/// The ES512 example of RFC 7515 (JSON Web Signature), A.4, as given there: the JWK key pair
/// (x, y, d), the JWS Signing Input and the JWS Signature r || s, in unpadded Base64url. The
/// signature was made by a JOSE implementation with a random nonce.
const JWS_X: &str =
    "AekpBQ8ST8a8VcfVOTNl353vSrDCLLJXmPk06wTjxrrjcBpXp5EOnYG_NjFZ6OvLFV1jSfS9tsz4qUxcWceqwQGk";
const JWS_Y: &str =
    "ADSmRA43Z1DSNx_RvcLI87cdL07l6jQyyBXMoxVg_l2Th-x3S1WDhjDly79ajL4Kkd0AZMaZmh9ubmf63e3kyMj2";
const JWS_D: &str =
    "AY5pb7A0UFiB3RELSD64fTLOSV_jazdF7fLYyuTw8lOfRhWg6Y6rUrPAxerEzgdRhajnu0ferB0d53vM9mE15j2C";
const JWS_SIGNING_INPUT: &[u8] = b"eyJhbGciOiJFUzUxMiJ9.UGF5bG9hZA";
const JWS_SIGNATURE: &str = "AdwMgeerwtHoh-l192l60hp9wAHZFVJbLfD_UxMi70cwnZOYaRI1bKPWROc-mZZqwqT2SI-KGDKB34XO0aw_7XdtAG8GaSwFKdCAPZgoXD2YBJZCPEX3xKpRwcdOO8KpEHwJjyqOgzDO7iKvU8vcnwNrmxYbSW9ERBXukOXolLzeO_Jn";

/// The messages that the proptests sign.
const MESSAGES: [&[u8]; 3] = [b"", MSG, b"Another message"];

/// The key pairs that the proptests sign with, and their signatures on [MESSAGES]:
/// `HONEST_SIGNATURES[i][j]` is the signature of `HONEST_KEYS[i]` on `MESSAGES[j]`.
static HONEST_KEYS: Lazy<Vec<Secp521r1KeyPair>> = Lazy::new(keys);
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

fn keys() -> Vec<Secp521r1KeyPair> {
    test_helpers::keys(4)
}

/// Three public keys and their signatures on [MSG].
fn signature_test_inputs() -> (Vec<Secp521r1PublicKey>, Vec<Secp521r1Signature>) {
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

/// Decodes unpadded Base64url (RFC 4648, sec. 5), as used by JOSE.
fn base64url(encoded: &str) -> Vec<u8> {
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(encoded)
        .unwrap()
}

/// Checks that BCS and bincode encode a value as the given bytes, without a length prefix, and JSON
/// as their Base64, and that the three formats decode these encodings to the value.
fn check_encodings<T>(value: &T, expected: &[u8])
where
    T: serde::Serialize + serde::de::DeserializeOwned + PartialEq + Debug,
{
    let json = json_of(expected);
    assert_eq!(bcs::to_bytes(value).unwrap(), expected);
    assert_eq!(bincode::serialize(value).unwrap(), expected);
    assert_eq!(serde_json::to_string(value).unwrap(), json);
    assert_eq!(&bcs::from_bytes::<T>(expected).unwrap(), value);
    assert_eq!(&bincode::deserialize::<T>(expected).unwrap(), value);
    assert_eq!(&serde_json::from_str::<T>(&json).unwrap(), value);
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

/// A 66-byte big-endian integer as a U576.
fn to_uint(bytes: &[u8]) -> U576 {
    let mut padded = [0; U576::BYTES];
    padded[U576::BYTES - SCALAR_LENGTH..].copy_from_slice(bytes);
    U576::from_be_slice(&padded)
}

/// The low 66 bytes of a U576, big-endian, so the integer modulo 2^528.
fn from_uint(x: U576) -> [u8; SCALAR_LENGTH] {
    x.to_be_byte_array()[U576::BYTES - SCALAR_LENGTH..]
        .try_into()
        .unwrap()
}

/// Adds a small signed integer to a 66-byte big-endian integer, modulo 2^528.
fn add_small(bytes: &[u8; SCALAR_LENGTH], delta: i64) -> [u8; SCALAR_LENGTH] {
    let x = to_uint(bytes);
    let d = U576::from_u64(delta.unsigned_abs());
    from_uint(match delta >= 0 {
        true => x.wrapping_add(&d),
        false => x.wrapping_sub(&d),
    })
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
    let s = to_uint(&signature[SCALAR_LENGTH..SIG_LENGTH]);
    let negated = to_uint(&GROUP_ORDER).wrapping_sub(&s);
    [&signature[..SCALAR_LENGTH], &from_uint(negated)].concat()
}

/// Whether bytes are a compressed public key: 67 bytes with the tag 0x02 or 0x03 and the
/// x-coordinate of a point, as p521 checks. p521 gets the parity of y wrong for the keys with
/// X_SMALL_Y, but they are valid either way.
fn is_valid_public_key(bytes: &[u8]) -> bool {
    bytes.len() == PK_LENGTH
        && matches!(bytes[0], 0x02 | 0x03)
        && p521::PublicKey::from_sec1_bytes(bytes).is_ok()
}

/// The uncompressed encoding 0x04 || x || y of a compressed public key, decoded by p521, which gives
/// the negated point for the keys with X_SMALL_Y.
fn uncompressed(compressed: &[u8]) -> Vec<u8> {
    let pk = p521::PublicKey::from_sec1_bytes(compressed).unwrap();
    pk.to_encoded_point(false).as_bytes().to_vec()
}

/// The compressed encoding of an uncompressed public key.
fn compressed(uncompressed: &[u8]) -> Vec<u8> {
    let tag = 0x02 | (uncompressed[UNCOMPRESSED_PK_LENGTH - 1] & 1);
    [&[tag], &uncompressed[1..1 + SCALAR_LENGTH]].concat()
}

/// The X.509 encoding that aws-lc-rs, the backend of secp521r1, gives a public key it decoded.
fn aws_lc_x509(public_key: &[u8]) -> Vec<u8> {
    let parsed = UnparsedPublicKey::new(&ECDSA_P521_SHA512_FIXED, public_key)
        .parse()
        .unwrap();
    parsed.as_der().unwrap().as_ref().to_vec()
}

/// Verification with p521, an independent implementation, of an r || s signature on the message
/// hashed with SHA-512, given the uncompressed public key. Unlike verify, p521 accepts a high s.
fn p521_verify(uncompressed_pk: &[u8], msg: &[u8], signature: &[u8]) -> bool {
    match (
        ecdsa::VerifyingKey::<NistP521>::from_sec1_bytes(uncompressed_pk),
        Signature::from_slice(signature),
    ) {
        (Ok(pk), Ok(signature)) => pk.verify_prehash(&Sha512::digest(msg), &signature).is_ok(),
        _ => false,
    }
}

/// Whether p521 accepts a private key and derives the uncompressed public key from it.
fn p521_derives(sk: &[u8], uncompressed_pk: &[u8]) -> bool {
    ecdsa::SigningKey::<NistP521>::from_slice(sk)
        .is_ok_and(|sk| sk.verifying_key().to_encoded_point(false).as_bytes() == uncompressed_pk)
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
    // The encodings are the standard ones, here for the key and signatures of RFC 6979, A.2.7: the
    // private key and a key pair are the 66-byte big-endian scalar (SEC1, sec. 2.3.7), the public
    // key is the 67-byte compressed point (SEC1, sec. 2.3.3) and a signature is r || s in 132 bytes
    // (IEEE 1363, as in JOSE and COSE ES512). Binary formats use these bytes without a length
    // prefix, and JSON uses their Base64. The *AsBytes types encode the same way.
    // The compressed key is the RFC's point (Ux, Uy), with the tag given by the parity of Uy.
    assert_eq!(
        uncompressed(&RFC6979_PUBLIC_KEY),
        RFC6979_PUBLIC_KEY_UNCOMPRESSED
    );
    let kp = Secp521r1KeyPair::from_bytes(&RFC6979_PRIVATE_KEY).unwrap();
    let pk = kp.public().clone();
    let rfc_signature = RFC6979_SHA512_SIGNATURES[0].1;
    let signature = Secp521r1Signature::from_bytes(&rfc_signature).unwrap();
    check_encodings(&pk, &RFC6979_PUBLIC_KEY);
    check_encodings(&Secp521r1PublicKeyAsBytes::from(&pk), &RFC6979_PUBLIC_KEY);
    check_encodings(&signature, &rfc_signature);
    check_encodings(&Secp521r1SignatureAsBytes::from(&signature), &rfc_signature);
    check_encodings(&kp, &RFC6979_PRIVATE_KEY);
    check_encodings(&kp.private(), &RFC6979_PRIVATE_KEY);

    // Deserialization validates like from_bytes, so public keys are only accepted compressed.
    let mut compact = RFC6979_PUBLIC_KEY;
    compact[0] = 0x05;
    for other_encoding in [&RFC6979_PUBLIC_KEY_UNCOMPRESSED[..], &compact] {
        assert!(bcs::from_bytes::<Secp521r1PublicKey>(other_encoding).is_err());
        assert!(serde_json::from_str::<Secp521r1PublicKey>(&json_of(other_encoding)).is_err());
    }
    assert!(bcs::from_bytes::<Secp521r1Signature>(&[0; SIG_LENGTH]).is_err());
    assert!(serde_json::from_str::<Secp521r1Signature>(&json_of(&[0; SIG_LENGTH])).is_err());
    assert!(bcs::from_bytes::<Secp521r1PublicKey>(&X_THREE_COMPRESSED).is_err());
    assert!(serde_json::from_str::<Secp521r1PublicKey>(&json_of(&X_THREE_COMPRESSED)).is_err());
    assert!(bcs::from_bytes::<Secp521r1PrivateKey>(&[0; SK_LENGTH]).is_err());
    assert!(bcs::from_bytes::<Secp521r1KeyPair>(&GROUP_ORDER).is_err());
    assert!(serde_json::from_str::<Secp521r1KeyPair>(&json_of(&GROUP_ORDER)).is_err());

    // The *AsBytes types hold any bytes of the right length, and converting them validates.
    let pk_bytes: Secp521r1PublicKeyAsBytes = bcs::from_bytes(&X_THREE_COMPRESSED).unwrap();
    assert!(Secp521r1PublicKey::try_from(&pk_bytes).is_err());
    let signature_bytes: Secp521r1SignatureAsBytes = bcs::from_bytes(&[0; SIG_LENGTH]).unwrap();
    assert!(Secp521r1Signature::try_from(&signature_bytes).is_err());
    let pk_bytes = Secp521r1PublicKeyAsBytes::from(&pk);
    assert_eq!(Secp521r1PublicKey::try_from(&pk_bytes).unwrap(), pk);
    let signature_bytes = Secp521r1SignatureAsBytes::from(&signature);
    assert_eq!(
        Secp521r1Signature::try_from(&signature_bytes).unwrap(),
        signature
    );
}

#[test]
fn import_export_public_key() {
    let kp = keys().pop().unwrap();
    let public_key = kp.public();
    let export = public_key.encode_base64();
    let import = Secp521r1PublicKey::decode_base64(&export).unwrap();
    assert_eq!(&import, public_key);
}

#[test]
fn public_key_from_bytes() {
    // Only the 67-byte compressed encoding is accepted, and a key keeps the bytes it was decoded
    // from.
    assert_eq!(<Secp521r1PublicKey as VerifyingKey>::LENGTH, PK_LENGTH);
    let mut pks: Vec<_> = keys().iter().map(|kp| kp.public().clone()).collect();
    for bytes in [GENERATOR_COMPRESSED, X_ZERO_COMPRESSED] {
        pks.push(Secp521r1PublicKey::from_bytes(&bytes).unwrap());
    }
    for pk in pks {
        let compressed = pk.as_bytes().to_vec();
        let uncompressed = uncompressed(&compressed);
        assert_eq!(
            Secp521r1PublicKey::from_bytes(&compressed)
                .unwrap()
                .as_bytes(),
            compressed
        );

        // aws-lc-rs also accepts the uncompressed encoding (0x04) of the point and X.509; the loops
        // below check that only the tags 0x02 and 0x03 with 67 bytes are accepted.
        let x509 = aws_lc_x509(&compressed);
        for other_encoding in [&uncompressed, &x509] {
            assert!(
                UnparsedPublicKey::new(&ECDSA_P521_SHA512_FIXED, other_encoding)
                    .parse()
                    .is_ok()
            );
            assert!(Secp521r1PublicKey::from_bytes(other_encoding).is_err());
        }
        for tag in 0..=u8::MAX {
            let mut tagged = compressed.clone();
            tagged[0] = tag;
            assert_eq!(
                Secp521r1PublicKey::from_bytes(&tagged).is_ok(),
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
                Secp521r1PublicKey::from_bytes(&bytes),
                Err(FastCryptoError::InvalidInput)
            );
        }
    }

    // An x-coordinate that is not on the curve or not reduced modulo p, and the identity (a single
    // zero byte in SEC1) are rejected. Reduced modulo p, the x-coordinate of X_ZERO_UNREDUCED is on
    // the curve. An x-coordinate has 521 bits, so one with any of the top 7 bits set is not reduced.
    let mut x_three_odd = X_THREE_COMPRESSED;
    x_three_odd[0] = 0x03;
    let mut x_zero_high_bit = X_ZERO_COMPRESSED;
    x_zero_high_bit[1] = 0x80;
    for bytes in [
        &X_THREE_COMPRESSED[..],
        &x_three_odd,
        &X_ZERO_UNREDUCED,
        &x_zero_high_bit,
        &[0x00],
        &[0; PK_LENGTH],
    ] {
        assert_eq!(
            Secp521r1PublicKey::from_bytes(bytes),
            Err(FastCryptoError::InvalidInput)
        );
    }

    // Both encodings with X_SMALL_Y are accepted, and aws-lc-rs decodes them to the points of SEC1,
    // which p521 swaps. Its X.509 encoding ends with the uncompressed point.
    let nine = add_small(&[0; SCALAR_LENGTH], 9);
    for (tag, y) in [(0x02, add_small(&FIELD_MODULUS, -9)), (0x03, nine)] {
        let bytes = [&[tag], &X_SMALL_Y[..]].concat();
        let point = [&[0x04], &X_SMALL_Y[..], &y[..]].concat();
        assert!(Secp521r1PublicKey::from_bytes(&bytes).is_ok());
        assert!(aws_lc_x509(&bytes).ends_with(&point));
        assert_ne!(uncompressed(&bytes), point);
    }
}

#[test]
fn import_export_secret_key() {
    let kp = keys().pop().unwrap();
    let secret_key = kp.private();
    let export = secret_key.encode_base64();
    let import = Secp521r1PrivateKey::decode_base64(&export).unwrap();
    assert_eq!(import, secret_key);
}

#[test]
fn private_key_from_bytes() {
    let kp = keys().pop().unwrap();
    let sk = kp.private();
    let rebuilt = Secp521r1PrivateKey::from_bytes(sk.as_bytes()).unwrap();
    assert_eq!(rebuilt, sk);
    assert_eq!(rebuilt.as_bytes(), sk.as_bytes());
    // Other lengths and values are checked in non_canonical_secret_key.
    assert_eq!(<Secp521r1PrivateKey as SigningKey>::LENGTH, SK_LENGTH);
}

#[test]
fn non_canonical_secret_key() {
    // Private keys are integers in [1, n - 1], and key pairs are decoded from their private key.
    // n has 521 bits, so the first byte of a private key is 0x00 or 0x01.
    let one = add_small(&[0; SK_LENGTH], 1);
    let order_minus_one = add_small(&GROUP_ORDER, -1);
    for (bytes, valid) in [
        ([0; SK_LENGTH], false),
        (one, true),
        (order_minus_one, true),
        (GROUP_ORDER, false),
        (add_small(&GROUP_ORDER, 1), false),
        (TWO_TO_THE_521_PLUS_ONE, false),
        ([0xff; SK_LENGTH], false),
    ] {
        let expected = match valid {
            true => Ok(()),
            false => Err(FastCryptoError::InvalidInput),
        };
        assert_eq!(
            Secp521r1PrivateKey::from_bytes(&bytes).map(|_| ()),
            expected
        );
        assert_eq!(Secp521r1KeyPair::from_bytes(&bytes).map(|_| ()), expected);
    }

    // The public key of 1 is the generator, and the public key of n - 1 is its negation.
    let mut negated_generator = GENERATOR_COMPRESSED;
    negated_generator[0] = 0x03;
    for (sk, pk) in [
        (one, GENERATOR_COMPRESSED),
        (order_minus_one, negated_generator),
    ] {
        let kp = Secp521r1KeyPair::from_bytes(&sk).unwrap();
        assert_eq!(kp.public().as_bytes(), pk);
        assert_eq!(kp.as_bytes(), sk);
    }

    // Only 66 bytes are accepted.
    for len in 0..=2 * SK_LENGTH {
        let bytes = vec![1; len];
        let expected = match len == SK_LENGTH {
            true => Ok(()),
            false => Err(FastCryptoError::InputLengthWrong(SK_LENGTH)),
        };
        assert_eq!(
            Secp521r1PrivateKey::from_bytes(&bytes).map(|_| ()),
            expected
        );
        assert_eq!(Secp521r1KeyPair::from_bytes(&bytes).map(|_| ()), expected);
    }
}

#[test]
fn key_pair_from_string_roundtrip() {
    let kp = keys().pop().unwrap();
    let kp_str = Base64::encode(kp.as_ref());
    let recovered = Secp521r1KeyPair::from_str(&kp_str).unwrap();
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
        assert_eq!(serialized_kp.len(), SECP521R1_KEYPAIR_LENGTH);
        let sk = kp.private();
        let serialized_sk = bincode::serialize(&sk).unwrap();
        assert_eq!(serialized_sk, serialized_kp);
    }
}

#[test]
fn to_from_bytes_signature() {
    let kp = keys().pop().unwrap();
    let signature = kp.sign(MSG);
    let rebuilt = <Secp521r1Signature as ToFromBytes>::from_bytes(signature.as_ref()).unwrap();
    assert_eq!(rebuilt, signature);
    assert_eq!(rebuilt.as_bytes(), signature.as_bytes());
    // Sui splits flag || signature || public key by the LENGTH of the traits.
    assert_eq!(<Secp521r1Signature as Authenticator>::LENGTH, SIG_LENGTH);

    // Only 132 bytes r || s are accepted, so DER encoded signatures are rejected.
    for len in [
        0,
        1,
        SCALAR_LENGTH,
        SIG_LENGTH - 1,
        SIG_LENGTH + 1,
        DER_SIGNATURE_MAX_LENGTH,
    ] {
        let mut bytes = signature.as_ref().to_vec();
        bytes.resize(len, 0);
        assert_eq!(
            <Secp521r1Signature as ToFromBytes>::from_bytes(&bytes),
            Err(FastCryptoError::InputLengthWrong(SIG_LENGTH))
        );
    }

    // r and s must be in [1, n - 1], and accepted values are encoded as given.
    for (value, valid) in [
        ([0; SCALAR_LENGTH], false),
        (add_small(&[0; SCALAR_LENGTH], 1), true),
        (add_small(&GROUP_ORDER, -1), true),
        (GROUP_ORDER, false),
        (TWO_TO_THE_521_PLUS_ONE, false),
        ([0xff; SCALAR_LENGTH], false),
    ] {
        for offset in [0, SCALAR_LENGTH] {
            let mut bytes = signature.as_ref().to_vec();
            bytes[offset..offset + SCALAR_LENGTH].copy_from_slice(&value);
            let decoded = <Secp521r1Signature as ToFromBytes>::from_bytes(&bytes);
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
    let high_s = <Secp521r1Signature as ToFromBytes>::from_bytes(&high_s).unwrap();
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
    // x-coordinate. The 64-byte hash is shorter than n, so z is the hash as an integer.
    let kp = keys().pop().unwrap();
    let d = <Scalar as Reduce<U576>>::reduce_bytes(FieldBytes::from_slice(kp.as_bytes()));
    let digest = Sha512::digest(MSG);
    let mut hash = FieldBytes::default();
    hash[SCALAR_LENGTH - digest.len()..].copy_from_slice(&digest);
    let z = <Scalar as Reduce<U576>>::reduce_bytes(&hash);
    let r = -(z * d.invert().unwrap());
    let bytes = Signature::from_scalars(r, Scalar::ONE)
        .unwrap()
        .to_bytes()
        .to_vec();
    let signature = <Secp521r1Signature as ToFromBytes>::from_bytes(&bytes).unwrap();
    assert_eq!(
        kp.public().verify(MSG, &signature),
        Err(FastCryptoError::InvalidSignature)
    );
}

#[test]
fn sign_and_verify_with_small_keys() {
    // The private keys 1, 2, 3, n - 1 and n - 2, whose public keys are small multiples of the
    // generator. p521 derives the same public keys and accepts the signatures.
    for sk in [
        add_small(&[0; SK_LENGTH], 1),
        add_small(&[0; SK_LENGTH], 2),
        add_small(&[0; SK_LENGTH], 3),
        add_small(&GROUP_ORDER, -1),
        add_small(&GROUP_ORDER, -2),
    ] {
        let kp = Secp521r1KeyPair::from_bytes(&sk).unwrap();
        let uncompressed_pk = uncompressed(kp.public().as_bytes());
        assert!(p521_derives(&sk, &uncompressed_pk));
        let signature = kp.sign(MSG);
        assert!(p521_verify(&uncompressed_pk, MSG, signature.as_ref()));
        assert!(kp.public().verify(MSG, &signature).is_ok());
    }
}

#[test]
fn rfc6979_test_vectors() {
    // RFC 6979, A.2.7: signatures with P-521 and SHA-512 by a known key. The first has a low s, so
    // verify accepts it, and the second a high s, so only verify_also_high_s does. Signing uses a
    // random nonce, so it does not give these signatures, and signing twice gives two signatures.
    let kp = Secp521r1KeyPair::from_bytes(&RFC6979_PRIVATE_KEY).unwrap();
    assert_eq!(kp.public().as_bytes(), RFC6979_PUBLIC_KEY);
    assert_eq!(
        RFC6979_SHA512_SIGNATURES.map(|(_, signature)| is_high_s(&signature)),
        [false, true]
    );
    for (msg, expected) in RFC6979_SHA512_SIGNATURES {
        let high_s = is_high_s(&expected);
        let expected = <Secp521r1Signature as ToFromBytes>::from_bytes(&expected).unwrap();
        assert_eq!(kp.public().verify(msg, &expected).is_ok(), !high_s);
        assert!(kp.public().verify_also_high_s(msg, &expected).is_ok());
        let (first, second) = (kp.sign(msg), kp.sign(msg));
        assert_ne!(first, second);
        assert_ne!(first, expected);
        assert!(kp.public().verify(msg, &first).is_ok());
        assert!(kp.public().verify(msg, &second).is_ok());
    }
}

#[test]
fn wycheproof_test() {
    // Wycheproof follows plain ECDSA, where both (r, s) and (r, n - s) are valid, so
    // verify_also_high_s accepts exactly its valid signatures, and verify those with a low s. The
    // P1363 suite encodes signatures as r || s, like from_bytes. Its keys are uncompressed.
    let (mut accepted, mut valid_high_s) = (0, 0);
    for test_group in TestSet::load(TestName::EcdsaSecp521r1Sha512P1363)
        .unwrap()
        .test_groups
    {
        let pk = Secp521r1PublicKey::from_bytes(&compressed(&test_group.key.key)).unwrap();
        for test in test_group.tests {
            let valid = test.result == TestResult::Valid;
            let high_s = is_valid_signature(&test.sig) && is_high_s(&test.sig);
            let signature = <Secp521r1Signature as ToFromBytes>::from_bytes(&test.sig);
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
    assert_eq!((accepted, valid_high_s), (124, 107));
}

#[test]
fn verify_real_jws_signature() {
    // The ES512 example of RFC 7515, A.4: a JWS signed by a JOSE implementation. The private key d
    // of the JWK derives its public key (x, y). The signature has a low s, so both verify and
    // verify_also_high_s accept it, and its high-s twin only passes verify_also_high_s.
    let (x, y, d) = (base64url(JWS_X), base64url(JWS_Y), base64url(JWS_D));
    let pk =
        Secp521r1PublicKey::from_bytes(&compressed(&[&[0x04], &x[..], &y[..]].concat())).unwrap();
    assert_eq!(Secp521r1KeyPair::from_bytes(&d).unwrap().public(), &pk);
    let signature = base64url(JWS_SIGNATURE);
    assert!(!is_high_s(&signature));
    let low_s = <Secp521r1Signature as ToFromBytes>::from_bytes(&signature).unwrap();
    assert!(pk.verify(JWS_SIGNING_INPUT, &low_s).is_ok());
    assert!(pk.verify_also_high_s(JWS_SIGNING_INPUT, &low_s).is_ok());
    let high_s = <Secp521r1Signature as ToFromBytes>::from_bytes(&negate_s(&signature)).unwrap();
    assert!(pk.verify_also_high_s(JWS_SIGNING_INPUT, &high_s).is_ok());
    assert_eq!(
        pk.verify(JWS_SIGNING_INPUT, &high_s),
        Err(FastCryptoError::InvalidSignature)
    );
}

#[test]
fn verify_valid_batch() {
    let (pubkeys, signatures) = signature_test_inputs();
    assert!(Secp521r1PublicKey::verify_batch_empty_fail(MSG, &pubkeys, &signatures).is_ok());
}

#[test]
fn verify_invalid_batch() {
    let (pubkeys, mut signatures) = signature_test_inputs();
    signatures.swap(0, 1);
    assert_eq!(
        Secp521r1PublicKey::verify_batch_empty_fail(MSG, &pubkeys, &signatures),
        Err(FastCryptoError::InvalidSignature)
    );
}

#[test]
fn verify_empty_batch() {
    assert_eq!(
        Secp521r1PublicKey::verify_batch_empty_fail(MSG, &[], &[]),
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
            Secp521r1PublicKey::verify_batch_empty_fail(MSG, pks, sigs),
            Err(FastCryptoError::InvalidInput)
        );
    }
}

#[test]
fn verify_valid_batch_different_msg() {
    let inputs = test_helpers::signature_test_inputs_different_msg::<Secp521r1KeyPair>();
    assert!(Secp521r1PublicKey::verify_batch_empty_fail_different_msg(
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
    let mut inputs = test_helpers::signature_test_inputs_different_msg::<Secp521r1KeyPair>();
    let (msgs, pks, sigs) = (&inputs.digests, &inputs.pubkeys, &inputs.signatures);
    for (m, p, s) in iproduct!([0, 2, 3], [0, 2, 3], [0, 2, 3]) {
        let expected = match m == p && p == s && s > 0 {
            true => Ok(()),
            false => Err(FastCryptoError::InvalidInput),
        };
        assert_eq!(
            Secp521r1PublicKey::verify_batch_empty_fail_different_msg(
                &msgs[..m],
                &pks[..p],
                &sigs[..s]
            ),
            expected
        );
    }

    inputs.signatures.swap(0, 1);
    assert_eq!(
        Secp521r1PublicKey::verify_batch_empty_fail_different_msg(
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
    // has an even y, so it is smaller than its negation.
    let generator = Secp521r1PublicKey::from_bytes(&GENERATOR_COMPRESSED).unwrap();
    let mut negated_bytes = GENERATOR_COMPRESSED;
    negated_bytes[0] = 0x03;
    let negated = Secp521r1PublicKey::from_bytes(&negated_bytes).unwrap();
    assert_eq!(generator.cmp(&negated), Ordering::Less);

    // Ord, Eq and Hash agree with each other and with the bytes.
    let mut pks: Vec<_> = keys().iter().map(|kp| kp.public().clone()).collect();
    pks.extend([
        generator,
        negated,
        Secp521r1PublicKey::from_bytes(&X_ZERO_COMPRESSED).unwrap(),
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
    // The memory of a private key holds the secret as bytes, which are wiped on drop. AWS-LC keeps
    // its own copy on the heap and wipes it when it frees it.
    let kp = keys().pop().unwrap();
    let sk_bytes = kp.as_bytes().to_vec();

    let ptr: *const u8;
    {
        let sk = kp.private();
        ptr = &sk as *const Secp521r1PrivateKey as *const u8;
        assert!(contains(&memory_of(&sk), &sk_bytes));
    }

    let len = std::mem::size_of::<Secp521r1PrivateKey>();
    let memory = unsafe { std::slice::from_raw_parts(ptr, len) };
    assert!(!contains(memory, &sk_bytes));
}

#[test]
fn dont_display_secrets() {
    let kp = keys().pop().unwrap();
    let secret_encodings = [Base64::encode(kp.as_bytes()), hex::encode(kp.as_bytes())];
    let kp_debug = format!("{:?}", kp);
    assert!(kp_debug.contains(&Base64::encode(kp.public().as_bytes())));
    let sk = kp.private();
    assert_eq!(format!("{}", sk), "<elided secret for Secp521r1PrivateKey>");
    assert_eq!(
        format!("{:?}", sk),
        "<elided secret for Secp521r1PrivateKey>"
    );
    for encoding in &secret_encodings {
        assert!(!kp_debug.contains(encoding));
    }
}

//
// Proptests
//

/// Key pairs from a seed.
fn arb_keypair() -> impl Strategy<Value = Secp521r1KeyPair> {
    any::<[u8; 32]>()
        .prop_map(|seed| Secp521r1KeyPair::generate(&mut StdRng::from_seed(seed)))
        .no_shrink()
}

/// 66 arbitrary bytes with the top 7 bits cleared, so an integer below 2^521: almost always a field
/// element, and a scalar in [1, n - 1].
fn arb_521_bits() -> impl Strategy<Value = [u8; SCALAR_LENGTH]> {
    any::<[u8; SCALAR_LENGTH]>().prop_map(|mut bytes| {
        bytes[0] &= 1;
        bytes
    })
}

/// One of the honest public keys.
fn arb_honest_public_key() -> impl Strategy<Value = Vec<u8>> {
    (0..HONEST_KEYS.len()).prop_map(|i| HONEST_KEYS[i].public().as_bytes().to_vec())
}

/// Public keys: honest keys, random x-coordinates below 2^521 (about half of them are on the
/// curve), bit flips, other lengths and arbitrary bytes. Other tags and encodings and edge-case
/// x-coordinates are checked exhaustively in public_key_from_bytes.
fn arb_public_key_bytes() -> impl Strategy<Value = Vec<u8>> {
    prop_oneof![
        arb_honest_public_key(),
        (prop_oneof![Just(0x02), Just(0x03)], arb_521_bits())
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
/// twins, signatures for another key or message, bit flips, other lengths, r || s below 2^521 and
/// arbitrary bytes.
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
        1 => (0..HONEST_KEYS.len(), 0..MESSAGES.len(), arb_521_bits(), arb_521_bits())
            .prop_map(|(i, j, r, s)| (i, j, [r, s].concat())),
        1 => (
            0..HONEST_KEYS.len(),
            0..MESSAGES.len(),
            collection::vec(any::<u8>(), SIG_LENGTH)
        ),
    ]
}

/// Private keys: 66 bytes below 2^521 (almost all valid), arbitrary 66 bytes (almost all at least
/// 2^521), values near 0, n and 2^528 and other lengths.
fn arb_private_key_bytes() -> impl Strategy<Value = Vec<u8>> {
    prop_oneof![
        3 => arb_521_bits().prop_map(|bytes| bytes.to_vec()),
        1 => any::<[u8; SK_LENGTH]>().prop_map(|bytes| bytes.to_vec()),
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
        let decoded: Secp521r1KeyPair =
            bincode::deserialize(&bincode::serialize(&kp).unwrap()).unwrap();
        prop_assert_eq!(decoded, kp);
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(32))]

    #[test]
    fn test_decode_adversarial_private_keys(bytes in arb_private_key_bytes()) {
        // Exactly 66 bytes encoding an integer in [1, n - 1] are accepted.
        let valid = is_valid_scalar(&bytes);
        let sk = Secp521r1PrivateKey::from_bytes(&bytes);
        prop_assert_eq!(sk.is_ok(), valid);
        let kp = Secp521r1KeyPair::from_bytes(&bytes);
        prop_assert_eq!(kp.is_ok(), valid);
        let (Ok(sk), Ok(kp)) = (sk, kp) else {
            return Ok(());
        };
        prop_assert_eq!(sk.as_bytes(), &bytes[..]);
        prop_assert_eq!(kp.as_bytes(), &bytes[..]);

        // p521 derives the same public key, and the signature verifies here and under p521.
        let uncompressed_pk = uncompressed(kp.public().as_bytes());
        prop_assert!(p521_derives(&bytes, &uncompressed_pk));
        let signature = kp.sign(MSG);
        prop_assert!(kp.public().verify(MSG, &signature).is_ok());
        prop_assert!(p521_verify(&uncompressed_pk, MSG, signature.as_ref()));
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    #[test]
    fn test_decode_adversarial_public_keys(bytes in arb_public_key_bytes()) {
        // from_bytes accepts exactly the compressed encodings of points.
        let decoded = Secp521r1PublicKey::from_bytes(&bytes);
        prop_assert_eq!(decoded.is_ok(), is_valid_public_key(&bytes));
        let Ok(pk) = decoded else {
            return Ok(());
        };
        prop_assert_eq!(pk.as_bytes(), &bytes[..]);
    }

    #[test]
    fn test_decode_and_verify_adversarial_signatures(
        (i, j, bytes) in arb_signature_input()
    ) {
        let (pk, msg) = (HONEST_KEYS[i].public(), MESSAGES[j]);

        // Decoding accepts exactly r || s with r and s in [1, n - 1].
        let decoded = <Secp521r1Signature as ToFromBytes>::from_bytes(&bytes);
        prop_assert_eq!(decoded.is_ok(), is_valid_signature(&bytes));
        let Ok(signature) = decoded else {
            return Ok(());
        };
        prop_assert_eq!(signature.as_bytes(), &bytes[..]);

        // verify_also_high_s is ECDSA verification, as in p521, and verify also rejects a high s.
        let p521_verified = p521_verify(&uncompressed(pk.as_bytes()), msg, &bytes);
        prop_assert_eq!(pk.verify_also_high_s(msg, &signature).is_ok(), p521_verified);
        let verified = pk.verify(msg, &signature).is_ok();
        prop_assert_eq!(verified, p521_verified && !is_high_s(&bytes));

        // The inputs never sign with the honest keys, so only the honest signature and its high-s
        // twin verify.
        if p521_verified {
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
        count(&public_keys, |bytes| is_valid_public_key(bytes)),
        count(&signature_inputs, |(_, _, bytes)| is_valid_signature(bytes)),
        count(&signature_inputs, |(i, j, bytes)| {
            let pk = uncompressed(HONEST_KEYS[*i].public().as_bytes());
            is_valid_signature(bytes) && p521_verify(&pk, MESSAGES[*j], bytes)
        }),
        count(&signature_inputs, |(i, j, bytes)| {
            let pk = uncompressed(HONEST_KEYS[*i].public().as_bytes());
            is_valid_signature(bytes) && !is_high_s(bytes) && p521_verify(&pk, MESSAGES[*j], bytes)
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
    // Some signatures verify only with a high s.
    assert!(counts[2] > counts[3], "{counts:?}");
}

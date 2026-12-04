// Copyright (c) 2022, Mysten Labs, Inc.
// SPDX-License-Identifier: Apache-2.0

//! Tests for the fastcrypto trait layer over ML-DSA-44: decoding, serialization, key handling, the
//! empty context and the error mapping. FIPS 204 itself (signature encoding, norm and hint bounds,
//! byte-exact signing, agreement of the portable and assembly backends) is tested in
//! mysten-mldsa-native-rs.

use std::cmp::Ordering;
use std::collections::hash_map::DefaultHasher;
use std::collections::BTreeSet;
use std::fmt::Debug;
use std::hash::{Hash, Hasher};
use std::str::FromStr;

use mysten_mldsa_native_rs::mldsa44 as mldsa;
use mysten_mldsa_native_rs::{RND_LENGTH, SEED_LENGTH};
use once_cell::sync::Lazy;
use proptest::prelude::*;
use rand::rngs::StdRng;
use rand::{RngCore, SeedableRng as _};
use serde::de::DeserializeOwned;
use serde::Serialize;

use fastcrypto::encoding::{Base64, Encoding, Hex};
use fastcrypto::error::FastCryptoError;
use fastcrypto::traits::{
    Authenticator, EncodeDecodeBase64, InsecureDefault, KeyPair, Signer, SigningKey, ToFromBytes,
    VerifyingKey,
};

use crate::mldsa44::{
    MLDSA44KeyPair, MLDSA44PrivateKey, MLDSA44PublicKey, MLDSA44PublicKeyAsBytes, MLDSA44Signature,
    MLDSA44SignatureAsBytes, MLDSA44_KEYPAIR_LENGTH, MLDSA44_PRIVATE_KEY_LENGTH,
    MLDSA44_PUBLIC_KEY_LENGTH, MLDSA44_SIGNATURE_LENGTH,
};

//
// Helper functions
//

const MSG: &[u8] = b"Hello, world!";

const SK_LENGTH: usize = MLDSA44_PRIVATE_KEY_LENGTH;
const PK_LENGTH: usize = MLDSA44_PUBLIC_KEY_LENGTH;
const SIG_LENGTH: usize = MLDSA44_SIGNATURE_LENGTH;

/// The start of the hints in a signature.
const HINTS: usize = 2336;

/// The start of each part of a public key, a 32-byte message and a signature, concatenated. The parts
/// of a signature are the commitment hash, z, the hint positions and the hint counts.
const PARTS: [usize; 7] = [
    0,
    MSG_OFFSET,
    SIG_OFFSET,
    SIG_OFFSET + 32,
    SIG_OFFSET + HINTS,
    SIG_OFFSET + 2416,
    SIG_OFFSET + SIG_LENGTH,
];
const MSG_OFFSET: usize = PK_LENGTH;
const SIG_OFFSET: usize = MSG_OFFSET + 32;

fn keys() -> Vec<MLDSA44KeyPair> {
    let mut rng = StdRng::from_seed([0u8; 32]);
    (0..4).map(|_| MLDSA44KeyPair::generate(&mut rng)).collect()
}

/// A key pair from a fixed seed
fn keypair_from_seed(byte: u8) -> MLDSA44KeyPair {
    MLDSA44KeyPair::from_bytes(&[byte; SK_LENGTH]).unwrap()
}

fn json(bytes: &[u8]) -> String {
    format!("\"{}\"", Base64::encode(bytes))
}

fn hash(value: &impl Hash) -> u64 {
    let mut hasher = DefaultHasher::new();
    value.hash(&mut hasher);
    hasher.finish()
}

/// Mirrors `fastcrypto::tests::test_helpers::verify_serialization`. The binary formats are the raw
/// bytes and JSON is their base64 form.
fn verify_serialization<T>(obj: &T, expected: &[u8])
where
    T: Serialize + DeserializeOwned + PartialEq + Debug,
{
    assert_eq!(bincode::serialize(obj).unwrap(), expected);
    assert_eq!(*obj, bincode::deserialize(expected).unwrap());
    assert_eq!(bcs::to_bytes(obj).unwrap(), expected);
    assert_eq!(*obj, bcs::from_bytes(expected).unwrap());
    assert_eq!(serde_json::to_string(obj).unwrap(), json(expected));
    assert_eq!(*obj, serde_json::from_str(&json(expected)).unwrap());
}

/// Every way to decode `T` accepts `bytes` if and only if there are `N` of them, and keeps them.
fn check_decoding<T, const N: usize>(bytes: &[u8])
where
    T: ToFromBytes + Serialize + DeserializeOwned + PartialEq + Debug,
{
    let from_bytes = T::from_bytes(bytes);
    let from_base64 = T::decode_base64(&Base64::encode(bytes));
    let from_bcs = bcs::from_bytes::<T>(bytes);
    let from_json = serde_json::from_str::<T>(&json(bytes));
    if bytes.len() == N {
        let decoded = from_bytes.unwrap();
        assert_eq!(decoded.as_ref(), bytes);
        assert_eq!(decoded, from_base64.unwrap());
        assert_eq!(decoded, from_bcs.unwrap());
        assert_eq!(decoded, from_json.unwrap());
        verify_serialization(&decoded, bytes);
    } else {
        assert_eq!(from_bytes.unwrap_err(), FastCryptoError::InvalidInput);
        assert!(from_base64.is_err());
        assert!(from_bcs.is_err());
        assert!(from_json.is_err());
    }
}

/// [check_decoding] for all types, including the `*AsBytes` ones.
fn check_decoding_all(bytes: &[u8]) {
    check_decoding::<MLDSA44PrivateKey, SK_LENGTH>(bytes);
    check_decoding::<MLDSA44KeyPair, SK_LENGTH>(bytes);
    check_decoding::<MLDSA44PublicKey, PK_LENGTH>(bytes);
    check_decoding::<MLDSA44Signature, SIG_LENGTH>(bytes);
    assert_eq!(
        MLDSA44KeyPair::from_str(&Base64::encode(bytes)).ok(),
        MLDSA44KeyPair::from_bytes(bytes).ok()
    );

    let pk = bcs::from_bytes::<MLDSA44PublicKeyAsBytes>(bytes);
    let pk_json = serde_json::from_str::<MLDSA44PublicKeyAsBytes>(&json(bytes));
    assert_eq!(pk.is_ok(), bytes.len() == PK_LENGTH);
    assert_eq!(pk.clone().ok(), pk_json.ok());
    if let Ok(pk) = pk {
        verify_serialization(&pk, bytes);
        let decoded = MLDSA44PublicKey::try_from(&pk).unwrap();
        assert_eq!(decoded.as_ref(), bytes);
        assert_eq!(MLDSA44PublicKeyAsBytes::from(&decoded), pk);
    }

    let sig = bcs::from_bytes::<MLDSA44SignatureAsBytes>(bytes);
    let sig_json = serde_json::from_str::<MLDSA44SignatureAsBytes>(&json(bytes));
    assert_eq!(sig.is_ok(), bytes.len() == SIG_LENGTH);
    assert_eq!(sig.clone().ok(), sig_json.ok());
    if let Ok(sig) = sig {
        verify_serialization(&sig, bytes);
        let decoded = MLDSA44Signature::try_from(&sig).unwrap();
        assert_eq!(decoded.as_ref(), bytes);
        assert_eq!(MLDSA44SignatureAsBytes::from(&decoded), sig);
    }
}

/// Values are equal if and only if all of their bytes are.
fn check_equality<T: ToFromBytes + PartialEq, const N: usize>() {
    let value = T::from_bytes(&[7; N]).unwrap();
    assert_eq!(value, T::from_bytes(&[7; N]).unwrap());
    for i in 0..N {
        let mut bytes = [7; N];
        bytes[i] ^= 1;
        assert_ne!(value, T::from_bytes(&bytes).unwrap(), "byte {i} is ignored");
    }
}

/// The result of verifying raw bytes.
fn verify(pk: &[u8], msg: &[u8], sig: &[u8]) -> Result<(), FastCryptoError> {
    MLDSA44PublicKey::from_bytes(pk)?.verify(msg, &MLDSA44Signature::from_bytes(sig)?)
}

//
// Serialization tests
//

#[test]
fn lengths_match_the_scheme() {
    assert_eq!(MLDSA44_PRIVATE_KEY_LENGTH, 32);
    assert_eq!(MLDSA44_KEYPAIR_LENGTH, 32);
    assert_eq!(MLDSA44_PUBLIC_KEY_LENGTH, 1312);
    assert_eq!(MLDSA44_SIGNATURE_LENGTH, 2420);
    assert_eq!(<MLDSA44PrivateKey as SigningKey>::LENGTH, 32);
    assert_eq!(<MLDSA44PublicKey as VerifyingKey>::LENGTH, 1312);
    assert_eq!(<MLDSA44Signature as Authenticator>::LENGTH, 2420);
}

#[test]
fn decoding_accepts_exactly_one_length() {
    for len in [SK_LENGTH, PK_LENGTH, SIG_LENGTH] {
        for len in [0, len - 1, len, len + 1, 2 * len] {
            // All values of the right length are accepted, also when they aren't valid encodings of
            // a signature: those are only rejected by verify.
            check_decoding_all(&vec![0; len]);
            check_decoding_all(&vec![0xff; len]);
        }
    }

    // Other forms of a private key: with the public key, expanded (as in FIPS 204), and both.
    for len in [SK_LENGTH + PK_LENGTH, 2560, SK_LENGTH + 2560] {
        check_decoding_all(&vec![1; len]);
    }

    // The encodings of a public key and a signature don't decode as one, in either order.
    let keypair = keypair_from_seed(1);
    let sig = keypair.sign(MSG);
    check_decoding_all(&[keypair.public().as_ref(), sig.as_ref()].concat());
    check_decoding_all(&[sig.as_ref(), keypair.public().as_ref()].concat());
}

#[test]
fn generated_keys_and_signatures_round_trip() {
    let keypair = keys().pop().unwrap();
    let signature = keypair.sign(MSG);

    verify_serialization(keypair.public(), keypair.public().as_ref());
    verify_serialization(&signature, signature.as_ref());
    verify_serialization(&keypair, keypair.as_ref());
    verify_serialization(&keypair.copy().private(), keypair.as_ref());
    for bytes in [
        keypair.as_ref(),
        keypair.public().as_ref(),
        signature.as_ref(),
    ] {
        check_decoding_all(bytes);
    }

    // The signature and the public key still work after they are sent as bytes.
    assert_eq!(
        verify(keypair.public().as_ref(), MSG, signature.as_ref()),
        Ok(())
    );
}

#[test]
fn base64_is_strict() {
    // The last byte is encoded as "+w==", where the lowest four bits of "w" are unused.
    let encoded = Base64::encode([0xfb; PK_LENGTH]);
    let public = MLDSA44PublicKey::decode_base64(&encoded).unwrap();
    assert_eq!(public.as_ref(), [0xfb; PK_LENGTH]);
    assert_eq!(public.encode_base64(), encoded);

    let without_end = encoded.strip_suffix("w==").unwrap();
    for invalid in [
        "not base64!".to_string(),
        format!("{without_end}w="),
        format!("{without_end}x=="),
        format!("{encoded}="),
        format!("{encoded}\n"),
        format!(" {encoded}"),
        encoded.replace('+', "-"),
        encoded.replace('/', "_"),
    ] {
        assert!(MLDSA44PublicKey::decode_base64(&invalid).is_err());
        assert!(serde_json::from_value::<MLDSA44PublicKey>(invalid.into()).is_err());
    }

    // Hex isn't accepted instead.
    assert!(MLDSA44KeyPair::from_str(&Hex::encode([1; SK_LENGTH])).is_err());
}

#[test]
fn equality_follows_the_bytes() {
    check_equality::<MLDSA44PrivateKey, SK_LENGTH>();
    check_equality::<MLDSA44KeyPair, SK_LENGTH>();
    check_equality::<MLDSA44PublicKey, PK_LENGTH>();
    check_equality::<MLDSA44Signature, SIG_LENGTH>();
}

#[test]
fn public_key_ordering_and_hashing_follow_the_bytes() {
    let mut keypairs = keys();
    keypairs.sort_by(|a, b| a.public().as_ref().cmp(b.public().as_ref()));
    let sorted: BTreeSet<_> = keypairs.iter().map(|kp| kp.public().clone()).collect();
    assert!(sorted.iter().eq(keypairs.iter().map(|kp| kp.public())));

    // Keys that differ only in the last byte
    let pk = MLDSA44PublicKey::from_bytes(&[0; PK_LENGTH]).unwrap();
    let mut bytes = [0; PK_LENGTH];
    bytes[PK_LENGTH - 1] = 1;
    let next = MLDSA44PublicKey::from_bytes(&bytes).unwrap();
    assert!(pk < next);
    assert_ne!(pk, next);
    assert_ne!(hash(&pk), hash(&next));

    for pk in [&pk, &next, keypairs[0].public()] {
        let same = MLDSA44PublicKey::from_bytes(pk.as_ref()).unwrap();
        assert_eq!(hash(pk), hash(&same));
        assert_eq!(pk.cmp(&same), Ordering::Equal);
        assert_eq!(pk.partial_cmp(&same), Some(Ordering::Equal));
    }
}

#[test]
fn debug_output_is_redacted_for_secrets() {
    let keypair = keys().pop().unwrap();
    let signature = keypair.sign(MSG);

    // Public types print their base64 form, which assertion failures rely on.
    let public = Base64::encode(keypair.public().as_ref());
    assert_eq!(format!("{:?}", keypair.public()), public);
    assert_eq!(format!("{}", keypair.public()), public);
    assert_eq!(format!("{signature:?}"), Base64::encode(signature.as_ref()));
    assert_eq!(format!("{signature}"), Base64::encode(signature.as_ref()));

    // Secret material must never appear in formatted output.
    let elided = "<elided secret for MLDSA44PrivateKey>";
    assert_eq!(
        format!("{keypair:?}"),
        format!("MLDSA44KeyPair {{ public: {public}, private: {elided} }}")
    );
    let private = keypair.private();
    assert_eq!(format!("{private:?}"), elided);
    assert_eq!(format!("{private}"), elided);
}

//
// Key tests
//

#[test]
fn generate_is_random() {
    let generated: BTreeSet<_> = keys().iter().map(|kp| kp.public().clone()).collect();
    assert_eq!(generated.len(), keys().len());

    // All of the seed comes from the given RNG.
    let mut seed = [0; SK_LENGTH];
    StdRng::from_seed([0; 32]).fill_bytes(&mut seed);
    assert_eq!(keys()[0].as_ref(), seed);
}

/// The private key is the 32-byte FIPS 204 seed and the public key is always derived from it: the
/// same recovery phrase must yield the same account everywhere.
#[test]
fn key_pairs_are_determined_by_the_seed() {
    let keypair = keys().pop().unwrap();
    let seed: [u8; SK_LENGTH] = keypair.as_ref().try_into().unwrap();
    let private = MLDSA44PrivateKey::from_bytes(&seed).unwrap();
    assert_eq!(private.as_ref(), &seed);
    assert_eq!(&MLDSA44PublicKey::from(&private), keypair.public());

    for other in [
        keypair.copy(),
        MLDSA44KeyPair::from_bytes(&seed).unwrap(),
        MLDSA44KeyPair::from(private),
        MLDSA44KeyPair::from_str(&keypair.encode_base64()).unwrap(),
        bcs::from_bytes(&bcs::to_bytes(&keypair).unwrap()).unwrap(),
        serde_json::from_str(&serde_json::to_string(&keypair).unwrap()).unwrap(),
        // A private key that has already been used to sign
        {
            let used = keypair.copy();
            used.sign(MSG);
            used.private().into()
        },
    ] {
        assert_eq!(other, keypair);
        assert_eq!(other.as_ref(), &seed);
        assert_eq!(keypair.public().verify(MSG, &other.sign(MSG)), Ok(()));
        assert_eq!(
            other.private(),
            MLDSA44PrivateKey::from_bytes(&seed).unwrap()
        );
    }
}

//
// Signature verification tests
//

#[test]
fn signing_is_hedged() {
    // Signing draws fresh randomness per call (the FIPS 204 default), so two signatures over
    // the same message differ while both verify.
    let keypair = keys().pop().unwrap();
    for msg in [b"", MSG, &[1; 32], &[1; 4096]] {
        let first = keypair.sign(msg);
        let second = keypair.sign(msg);
        assert_ne!(first, second);
        assert_eq!(keypair.public().verify(msg, &first), Ok(()));
        assert_eq!(keypair.public().verify(msg, &second), Ok(()));
    }
}

#[test]
fn verify_rejects_wrong_message_and_wrong_key() {
    let keypair = keys().pop().unwrap();
    let other = keypair_from_seed(9);
    let signature = keypair.sign(MSG);

    assert_eq!(
        keypair.public().verify(b"Hello, world?", &signature),
        Err(FastCryptoError::InvalidSignature)
    );
    assert_eq!(
        other.public().verify(MSG, &signature),
        Err(FastCryptoError::InvalidSignature)
    );

    // Shorter and longer messages
    for msg in [MSG, &[0; 32]] {
        let signature = keypair.sign(msg);
        for other in [
            b"",
            &msg[1..],
            &msg[..msg.len() - 1],
            &[msg, &[0]].concat(),
            &[&[0], msg].concat(),
        ] {
            assert_eq!(
                keypair.public().verify(other, &signature),
                Err(FastCryptoError::InvalidSignature)
            );
        }
    }
}

#[test]
fn verify_rejects_tampered_and_extreme_inputs() {
    let keypair = keys().pop().unwrap();
    let signature = keypair.sign(MSG);

    // The first and last byte of each part of the encoding, and one in the middle of z
    let offsets = PARTS[2..]
        .windows(2)
        .flat_map(|part| [part[0] - SIG_OFFSET, part[1] - SIG_OFFSET - 1]);
    for offset in offsets.chain([SIG_LENGTH / 2]) {
        let mut bytes = signature.as_ref().to_vec();
        bytes[offset] ^= 1;
        assert_eq!(
            verify(keypair.public().as_ref(), MSG, &bytes),
            Err(FastCryptoError::InvalidSignature),
            "tampering at offset {offset} was accepted"
        );
    }

    // Extreme signatures and public keys
    for byte in [0, 0xff] {
        let (extreme_pk, extreme_sig) = ([byte; PK_LENGTH], [byte; SIG_LENGTH]);
        for (pk, sig) in [
            (keypair.public().as_ref(), &extreme_sig[..]),
            (&extreme_pk, signature.as_ref()),
            (&extreme_pk, &extreme_sig),
        ] {
            assert_eq!(verify(pk, MSG, sig), Err(FastCryptoError::InvalidSignature));
        }
    }
}

#[test]
fn insecure_default_is_all_zeros() {
    let default = MLDSA44PublicKey::insecure_default();
    assert_eq!(default.as_ref(), &[0u8; PK_LENGTH]);
    assert_eq!(
        default.verify(MSG, &keypair_from_seed(1).sign(MSG)),
        Err(FastCryptoError::InvalidSignature)
    );
}

/// Wycheproof's ML-DSA-44 verify set through the trait layer, which fixes the context to
/// empty: a case verifies here only if it is valid and carries no context. The wrapper
/// crate runs the same set with explicit contexts; this checks the fastcrypto parsing and
/// error mapping on top of it.
#[test]
fn wycheproof_verify_vectors() {
    use wycheproof::mldsa_verify::{TestName, TestSet};
    use wycheproof::TestResult;

    let set = TestSet::load(TestName::MlDsa44Verify).unwrap();
    assert_eq!(set.number_of_tests, 180, "the vector set changed shape");
    let mut accepted = 0;

    for group in &set.test_groups {
        let Ok(public) = MLDSA44PublicKey::from_bytes(&group.pubkey) else {
            // Only wrong-length keys may fail to parse, and every case under them is invalid.
            assert_ne!(group.pubkey.len(), MLDSA44_PUBLIC_KEY_LENGTH);
            assert!(group.tests.iter().all(|t| t.result == TestResult::Invalid));
            continue;
        };
        for t in &group.tests {
            let label = format!("tc {} ({})", t.tc_id, t.comment);
            let Ok(sig) = MLDSA44Signature::from_bytes(&t.sig) else {
                assert_ne!(t.sig.len(), MLDSA44_SIGNATURE_LENGTH, "{label}: parse");
                assert_eq!(t.result, TestResult::Invalid, "{label}: parse");
                continue;
            };
            let no_ctx = t.ctx.as_ref().is_none_or(|c| c.is_empty());
            let expect_ok = t.result == TestResult::Valid && no_ctx;
            let got = public.verify(&t.msg, &sig);
            assert_eq!(got.is_ok(), expect_ok, "{label}: {:?} -> {got:?}", t.flags);
            if !expect_ok {
                assert_eq!(got, Err(FastCryptoError::InvalidSignature), "{label}");
            }
            accepted += usize::from(expect_ok);
        }
    }
    assert_eq!(
        accepted, 75,
        "valid empty-context cases changed; re-check the set"
    );
}

/// Wycheproof's ML-DSA-44 sign-from-seed set: the seed is the private key here, so every
/// group checks seed -> public key, and every valid empty-context signature verifies.
/// Byte-exact signing is covered in the wrapper crate, which takes the vector's rnd.
#[test]
fn wycheproof_sign_seed_vectors() {
    use wycheproof::mldsa_sign::{TestName, TestSet};
    use wycheproof::TestResult;

    let set = TestSet::load(TestName::MlDsa44SignSeed).unwrap();
    assert_eq!(set.number_of_tests, 86, "the vector set changed shape");
    let (mut keys, mut verified) = (0, 0);

    for group in &set.test_groups {
        let seed = group.privseed.as_ref().expect("seed set");
        let Ok(private) = MLDSA44PrivateKey::from_bytes(seed) else {
            assert_ne!(seed.len(), MLDSA44_PRIVATE_KEY_LENGTH);
            assert!(group.tests.iter().all(|t| t.result == TestResult::Invalid));
            continue;
        };
        let public = MLDSA44PublicKey::from(&private);
        assert_eq!(
            public.as_ref(),
            &group.pubkey.as_ref().expect("seed set")[..]
        );
        keys += 1;

        for t in &group.tests {
            // Skip mu-only (`Internal`) cases and anything signed under a context.
            let (Some(msg), true) = (&t.msg, t.ctx.as_ref().is_none_or(|c| c.is_empty())) else {
                continue;
            };
            if t.result != TestResult::Valid {
                continue;
            }
            let sig = MLDSA44Signature::from_bytes(&t.sig).unwrap();
            assert!(
                public.verify(msg, &sig).is_ok(),
                "tc {} ({}): vector signature rejected",
                t.tc_id,
                t.comment
            );
            verified += 1;
        }
    }
    assert_eq!((keys, verified), (25, 71), "the vector set changed shape");
}

//
// Proptests
//

/// A valid public key, 32-byte message (like the digests that Sui signs) and signature with the
/// empty context.
struct Valid {
    pk: Vec<u8>,
    msg: Vec<u8>,
    sig: Vec<u8>,
}

static VALID: Lazy<Valid> = Lazy::new(|| {
    let (sk, pk) = mldsa::SigningKeySeed::from([1; SEED_LENGTH]).expand();
    let msg = vec![2; 32];
    let sig = sk.sign(&msg, b"", &[3; RND_LENGTH]).unwrap();
    Valid {
        pk: pk.as_ref().to_vec(),
        msg,
        sig: sig.as_ref().to_vec(),
    }
});

/// Arbitrary bytes, most of the time with a length that one of the types accepts or that is off by
/// one.
fn arb_bytes() -> impl Strategy<Value = Vec<u8>> {
    let near = (
        prop::sample::select(vec![SK_LENGTH, PK_LENGTH, SIG_LENGTH]),
        0..4usize,
    )
        .prop_map(|(len, i)| [len, len, len - 1, len + 1][i]);
    let len = prop_oneof![4 => near, 1 => 0..2 * SIG_LENGTH];
    (len, any::<u64>()).prop_map(|(len, seed)| {
        let mut bytes = vec![0; len];
        StdRng::seed_from_u64(seed).fill_bytes(&mut bytes);
        bytes
    })
}

/// A change to a byte string.
#[derive(Clone, Debug)]
enum Edit {
    FlipBit(usize, u8),
    SetByte(usize, u8),
    Swap(usize, usize),
    Fill(usize, usize, u8),
}

impl Edit {
    fn apply(&self, bytes: &mut [u8]) {
        match *self {
            Edit::FlipBit(i, bit) => bytes[i] ^= 1 << bit,
            Edit::SetByte(i, value) => bytes[i] = value,
            Edit::Swap(i, j) => bytes.swap(i, j),
            Edit::Fill(i, j, value) => bytes[i.min(j)..=i.max(j)].fill(value),
        }
    }
}

/// Byte values, with a higher chance for the extreme ones and for small ones.
fn arb_byte() -> impl Strategy<Value = u8> {
    prop_oneof![Just(0), Just(0xff), 0..64u8, any::<u8>()]
}

/// An edit of the bytes in `start..end`.
fn arb_edit(start: usize, end: usize) -> impl Strategy<Value = Edit> {
    prop_oneof![
        (start..end, 0..8u8).prop_map(|(i, bit)| Edit::FlipBit(i, bit)),
        (start..end, arb_byte()).prop_map(|(i, value)| Edit::SetByte(i, value)),
        (start..end, start..end).prop_map(|(i, j)| Edit::Swap(i, j)),
        (start..end, start..end, arb_byte()).prop_map(|(i, j, value)| Edit::Fill(i, j, value)),
    ]
}

/// An edit of one of the [PARTS].
fn arb_part_edit() -> impl Strategy<Value = Edit> {
    prop::sample::select(PARTS.windows(2).collect::<Vec<_>>())
        .prop_flat_map(|part| arb_edit(part[0], part[1]))
}

proptest! {
    #[test]
    fn decoding_agrees_on_arbitrary_bytes(bytes in arb_bytes()) {
        check_decoding_all(&bytes);
    }

    /// Nobody can turn a signature into another one, or into one for another message or public key.
    #[test]
    fn verify_accepts_only_the_original(edits in prop::collection::vec(arb_part_edit(), 1..4)) {
        let valid = [VALID.pk.as_slice(), &VALID.msg, &VALID.sig].concat();
        let mut edited = valid.clone();
        edits.iter().for_each(|edit| edit.apply(&mut edited));

        let expected = if edited == valid {
            Ok(())
        } else {
            Err(FastCryptoError::InvalidSignature)
        };
        let (pk, rest) = edited.split_at(MSG_OFFSET);
        let (msg, sig) = rest.split_at(SIG_OFFSET - MSG_OFFSET);
        prop_assert_eq!(verify(pk, msg, sig), expected);
    }

    /// Verification never panics, for any public key, message and signature. Without valid hints, a
    /// signature is rejected before it is hashed.
    #[test]
    fn verify_rejects_arbitrary_bytes(
        seed in any::<u64>(),
        msg in prop::collection::vec(any::<u8>(), 0..100),
        valid_hints in any::<bool>(),
        edits in prop::collection::vec(arb_edit(0, SIG_LENGTH), 0..4),
    ) {
        let (mut pk, mut sig) = (vec![0; PK_LENGTH], vec![0; SIG_LENGTH]);
        let mut rng = StdRng::seed_from_u64(seed);
        rng.fill_bytes(&mut pk);
        rng.fill_bytes(&mut sig);
        if valid_hints {
            sig[HINTS..].copy_from_slice(&VALID.sig[HINTS..]);
        }
        edits.iter().for_each(|edit| edit.apply(&mut sig));
        prop_assert_eq!(verify(&pk, &msg, &sig), Err(FastCryptoError::InvalidSignature));
    }

    #[test]
    fn any_seed_is_a_private_key(
        seed in any::<[u8; SK_LENGTH]>(),
        msg in prop::collection::vec(any::<u8>(), 0..100),
        other_msg in prop::collection::vec(any::<u8>(), 0..100),
    ) {
        let keypair = MLDSA44KeyPair::from_bytes(&seed).unwrap();
        let private = MLDSA44PrivateKey::from_bytes(&seed).unwrap();
        prop_assert_eq!(&MLDSA44PublicKey::from(&private), keypair.public());

        let signature = keypair.sign(&msg);
        prop_assert_eq!(keypair.public().verify(&msg, &signature), Ok(()));
        if msg != other_msg {
            prop_assert_eq!(
                keypair.public().verify(&other_msg, &signature),
                Err(FastCryptoError::InvalidSignature)
            );
        }
    }
}

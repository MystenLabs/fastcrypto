// Copyright (c) 2022, Mysten Labs, Inc.
// SPDX-License-Identifier: Apache-2.0

//! Tests for the fastcrypto trait layer over FN-DSA-512: decoding, validation of keys,
//! serialization, the empty context and the error mapping, and agreement with the C implementation
//! of the same draft. The scheme itself is tested in `fn-dsa`.

use std::collections::hash_map::DefaultHasher;
use std::collections::BTreeSet;
use std::fmt::Debug;
use std::hash::{Hash, Hasher};
use std::str::FromStr;

use once_cell::sync::Lazy;
use proptest::prelude::*;
use rand::rngs::StdRng;
use rand::{RngCore, SeedableRng as _};
use serde::de::DeserializeOwned;
use serde::Serialize;

use fastcrypto::encoding::{Base64, Encoding, Hex};
use fastcrypto::error::FastCryptoError;
use fastcrypto::traits::{
    Authenticator, EncodeDecodeBase64, KeyPair, Signer, SigningKey, ToFromBytes, VerifyingKey,
};

use crate::fndsa512::{
    FNDSA512KeyPair, FNDSA512PrivateKey, FNDSA512PublicKey, FNDSA512PublicKeyAsBytes,
    FNDSA512Signature, FNDSA512SignatureAsBytes, FNDSA512_KEYPAIR_LENGTH,
    FNDSA512_PRIVATE_KEY_LENGTH, FNDSA512_PUBLIC_KEY_LENGTH, FNDSA512_SIGNATURE_LENGTH,
};

//
// Helper functions
//

const MSG: &[u8] = b"Hello, world!";

const SK_LENGTH: usize = FNDSA512_PRIVATE_KEY_LENGTH;
const PK_LENGTH: usize = FNDSA512_PUBLIC_KEY_LENGTH;
const SIG_LENGTH: usize = FNDSA512_SIGNATURE_LENGTH;

/// Where F starts in an encoded private key: a header byte, then f and g at 6 bits per coefficient.
const SK_BIG_F: usize = 1 + 2 * 384;

/// Where the hash of the public key starts in an encoded private key.
const SK_PK_HASH: usize = SK_LENGTH - 64;

/// A case of the vectors produced by c-fn-dsa, Pornin's C implementation of the same draft, with
/// `fndsa_keygen_seeded` and `fndsa_sign_seeded`. The seeds are kept so the file can be regenerated.
#[derive(serde::Deserialize)]
struct CCase {
    name: String,
    #[serde(deserialize_with = "hex_bytes")]
    msg: Vec<u8>,
    #[serde(deserialize_with = "hex_bytes")]
    sk: Vec<u8>,
    #[serde(deserialize_with = "hex_bytes")]
    pk: Vec<u8>,
    #[serde(deserialize_with = "hex_bytes")]
    sig: Vec<u8>,
}

static C_CASES: Lazy<Vec<CCase>> = Lazy::new(|| {
    #[derive(serde::Deserialize)]
    struct Vectors {
        scheme: String,
        producer: String,
        cases: Vec<CCase>,
    }
    let vectors: Vectors = serde_json::from_str(include_str!("fndsa512_vectors.json")).unwrap();
    assert_eq!(vectors.scheme, "FN-DSA-512");
    assert!(vectors.producer.starts_with("c-fn-dsa "));
    assert_eq!(vectors.cases.len(), 3, "the vector file changed shape");
    vectors.cases
});

fn hex_bytes<'de, D: serde::Deserializer<'de>>(deserializer: D) -> Result<Vec<u8>, D::Error> {
    let s = <String as serde::Deserialize>::deserialize(deserializer)?;
    Hex::decode(&s).map_err(serde::de::Error::custom)
}

/// Key generation is slow in debug builds, so the tests share a few key pairs.
static KEYS: Lazy<Vec<FNDSA512KeyPair>> = Lazy::new(|| {
    let mut rng = StdRng::from_seed([0u8; 32]);
    (0..3)
        .map(|_| FNDSA512KeyPair::generate(&mut rng))
        .collect()
});

fn keypair(i: usize) -> FNDSA512KeyPair {
    KEYS[i].copy()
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

/// Every way to decode `T` agrees on `bytes`, and a decoded value keeps them. Returns whether they
/// decoded.
fn check_decoding<T>(bytes: &[u8]) -> bool
where
    T: ToFromBytes + Serialize + DeserializeOwned + PartialEq + Debug,
{
    let from_bytes = T::from_bytes(bytes);
    let from_base64 = T::decode_base64(&Base64::encode(bytes));
    let from_bcs = bcs::from_bytes::<T>(bytes);
    let from_json = serde_json::from_str::<T>(&json(bytes));
    match from_bytes {
        Ok(decoded) => {
            assert_eq!(decoded.as_ref(), bytes);
            assert_eq!(decoded, from_base64.unwrap());
            assert_eq!(decoded, from_bcs.unwrap());
            assert_eq!(decoded, from_json.unwrap());
            verify_serialization(&decoded, bytes);
            true
        }
        Err(e) => {
            assert_eq!(e, FastCryptoError::InvalidInput);
            assert!(from_base64.is_err());
            assert!(from_bcs.is_err());
            assert!(from_json.is_err());
            false
        }
    }
}

/// [check_decoding] for all types, including the `*AsBytes` ones. Keys decode only if they are
/// valid; a signature decodes if it has the right length.
fn check_decoding_all(bytes: &[u8]) {
    let private = check_decoding::<FNDSA512PrivateKey>(bytes);
    assert_eq!(check_decoding::<FNDSA512KeyPair>(bytes), private);
    assert!(!private || bytes.len() == SK_LENGTH);
    assert_eq!(
        FNDSA512KeyPair::from_str(&Base64::encode(bytes)).ok(),
        FNDSA512KeyPair::from_bytes(bytes).ok()
    );

    let public = check_decoding::<FNDSA512PublicKey>(bytes);
    assert!(!public || bytes.len() == PK_LENGTH);
    let pk = bcs::from_bytes::<FNDSA512PublicKeyAsBytes>(bytes);
    let pk_json = serde_json::from_str::<FNDSA512PublicKeyAsBytes>(&json(bytes));
    assert_eq!(pk.is_ok(), bytes.len() == PK_LENGTH);
    assert_eq!(pk.clone().ok(), pk_json.ok());
    if let Ok(pk) = pk {
        verify_serialization(&pk, bytes);
        assert_eq!(FNDSA512PublicKey::try_from(&pk).is_ok(), public);
    }

    assert_eq!(
        check_decoding::<FNDSA512Signature>(bytes),
        bytes.len() == SIG_LENGTH
    );
    let sig = bcs::from_bytes::<FNDSA512SignatureAsBytes>(bytes);
    let sig_json = serde_json::from_str::<FNDSA512SignatureAsBytes>(&json(bytes));
    assert_eq!(sig.is_ok(), bytes.len() == SIG_LENGTH);
    assert_eq!(sig.clone().ok(), sig_json.ok());
    if let Ok(sig) = sig {
        verify_serialization(&sig, bytes);
        let decoded = FNDSA512Signature::try_from(&sig).unwrap();
        assert_eq!(decoded.as_ref(), bytes);
        assert_eq!(FNDSA512SignatureAsBytes::from(&decoded), sig);
    }
}

/// The result of verifying raw bytes.
fn verify(pk: &[u8], msg: &[u8], sig: &[u8]) -> Result<(), FastCryptoError> {
    let pk = FNDSA512PublicKey::from_bytes(pk).map_err(|_| FastCryptoError::InvalidSignature)?;
    pk.verify(msg, &FNDSA512Signature::from_bytes(sig)?)
}

//
// Serialization tests
//

#[test]
fn lengths_match_the_scheme() {
    assert_eq!(FNDSA512_PRIVATE_KEY_LENGTH, 1345);
    assert_eq!(FNDSA512_KEYPAIR_LENGTH, 1345);
    assert_eq!(FNDSA512_PUBLIC_KEY_LENGTH, 897);
    assert_eq!(FNDSA512_SIGNATURE_LENGTH, 666);
    assert_eq!(<FNDSA512PrivateKey as SigningKey>::LENGTH, 1345);
    assert_eq!(<FNDSA512PublicKey as VerifyingKey>::LENGTH, 897);
    assert_eq!(<FNDSA512Signature as Authenticator>::LENGTH, 666);
}

#[test]
fn decoding_rejects_wrong_lengths_and_invalid_keys() {
    let keypair = keypair(0);
    let signature = keypair.sign(MSG);
    for valid in [
        keypair.as_ref(),
        keypair.public().as_ref(),
        signature.as_ref(),
    ] {
        check_decoding_all(valid);
        for len in [0, valid.len() - 1, valid.len() + 1, 2 * valid.len()] {
            let mut bytes = valid.repeat(2);
            bytes.truncate(len);
            check_decoding_all(&bytes);
        }
    }

    // Constant bytes of the right length are never a valid key, but are a signature.
    for len in [SK_LENGTH, PK_LENGTH, SIG_LENGTH] {
        for byte in [0, 0xff] {
            check_decoding_all(&vec![byte; len]);
            assert!(FNDSA512PrivateKey::from_bytes(&vec![byte; len]).is_err());
            assert!(FNDSA512PublicKey::from_bytes(&vec![byte; len]).is_err());
        }
    }

    // The encodings of a public key and a signature don't decode as one, in either order.
    check_decoding_all(&[keypair.public().as_ref(), signature.as_ref()].concat());
    check_decoding_all(&[signature.as_ref(), keypair.public().as_ref()].concat());
}

#[test]
fn generated_keys_and_signatures_round_trip() {
    let keypair = keypair(0);
    let signature = keypair.sign(MSG);

    verify_serialization(keypair.public(), keypair.public().as_ref());
    verify_serialization(&signature, signature.as_ref());
    verify_serialization(&keypair, keypair.as_ref());
    verify_serialization(&keypair.copy().private(), keypair.as_ref());

    // The signature and the public key still work after they are sent as bytes.
    assert_eq!(
        verify(keypair.public().as_ref(), MSG, signature.as_ref()),
        Ok(())
    );
}

#[test]
fn equality_ordering_and_hashing_follow_the_bytes() {
    let mut publics: Vec<_> = KEYS.iter().map(|kp| kp.public().clone()).collect();
    publics.sort_by(|a, b| a.as_ref().cmp(b.as_ref()));
    let sorted: BTreeSet<_> = publics.iter().cloned().collect();
    assert!(sorted.iter().eq(publics.iter()));

    for pk in &publics {
        let same = FNDSA512PublicKey::from_bytes(pk.as_ref()).unwrap();
        assert_eq!(*pk, same);
        assert_eq!(hash(pk), hash(&same));
    }
    assert_ne!(publics[0], publics[1]);
    assert_ne!(hash(&publics[0]), hash(&publics[1]));

    assert_eq!(keypair(0), keypair(0));
    assert_ne!(keypair(0), keypair(1));
    assert_eq!(keypair(0).private(), keypair(0).private());
    assert_ne!(keypair(0).private(), keypair(1).private());
}

#[test]
fn debug_output_is_redacted_for_secrets() {
    let keypair = keypair(0);
    let signature = keypair.sign(MSG);

    // Public types print their base64 form, which assertion failures rely on.
    let public = Base64::encode(keypair.public().as_ref());
    assert_eq!(format!("{:?}", keypair.public()), public);
    assert_eq!(format!("{}", keypair.public()), public);
    assert_eq!(format!("{signature:?}"), Base64::encode(signature.as_ref()));
    assert_eq!(format!("{signature}"), Base64::encode(signature.as_ref()));

    // Secret material must never appear in formatted output.
    let elided = "<elided secret for FNDSA512PrivateKey>";
    assert_eq!(
        format!("{keypair:?}"),
        format!("FNDSA512KeyPair {{ public: {public}, private: {elided} }}")
    );
    let private = keypair.private();
    assert_eq!(format!("{private:?}"), elided);
    assert_eq!(format!("{private}"), elided);
}

//
// Key tests
//

#[test]
fn generate_is_random_and_follows_the_rng() {
    let publics: BTreeSet<_> = KEYS.iter().map(|kp| kp.public().clone()).collect();
    assert_eq!(publics.len(), KEYS.len());

    let again = FNDSA512KeyPair::generate(&mut StdRng::from_seed([0u8; 32]));
    assert_eq!(again, keypair(0));
}

/// The public key is always derived from the private key, whichever way it is decoded.
#[test]
fn private_keys_determine_their_public_keys() {
    let keypair = keypair(0);
    let private = FNDSA512PrivateKey::from_bytes(keypair.as_ref()).unwrap();
    assert_eq!(&FNDSA512PublicKey::from(&private), keypair.public());
    assert_eq!(FNDSA512KeyPair::from(private), keypair);
    assert_eq!(
        FNDSA512KeyPair::from_bytes(keypair.as_ref()).unwrap(),
        keypair
    );
    assert_eq!(
        FNDSA512KeyPair::from_str(&keypair.encode_base64()).unwrap(),
        keypair
    );
}

/// A private key that fn-dsa can decode but that does not belong to its public key hash is
/// rejected, as is one with a corrupted F: neither could make signatures that verify.
#[test]
fn private_keys_are_validated() {
    let valid = keypair(0).as_ref().to_vec();
    let flip = |i: usize| {
        let mut sk = valid.clone();
        sk[i] ^= 1;
        sk
    };
    let other_hash = [&valid[..SK_PK_HASH], &KEYS[1].as_ref()[SK_PK_HASH..]].concat();

    for (what, sk) in [
        ("header", flip(0)),
        ("coefficient of F", flip(SK_BIG_F + 7)),
        ("last byte of F", flip(SK_PK_HASH - 1)),
        ("public key hash", flip(SK_PK_HASH)),
        ("public key hash, to another key's", other_hash),
    ] {
        assert_eq!(
            FNDSA512PrivateKey::from_bytes(&sk),
            Err(FastCryptoError::InvalidInput),
            "a private key with a changed {what} was accepted"
        );
        assert!(FNDSA512KeyPair::from_bytes(&sk).is_err());
    }
}

//
// Signing and verification tests
//

/// Pins the wire format to the C implementation of the same draft: its private keys decode to its
/// public keys, its signatures verify, and our signatures under its keys verify.
#[test]
fn matches_c_fn_dsa_vectors() {
    for case in C_CASES.iter() {
        let keypair = FNDSA512KeyPair::from_bytes(&case.sk).unwrap();
        assert_eq!(keypair.public().as_ref(), case.pk, "{}", case.name);
        assert_eq!(
            verify(&case.pk, &case.msg, &case.sig),
            Ok(()),
            "{}",
            case.name
        );

        let mut other = case.msg.clone();
        other.push(0);
        assert_eq!(
            verify(&case.pk, &other, &case.sig),
            Err(FastCryptoError::InvalidSignature)
        );

        let signature = keypair.sign(&case.msg);
        assert_eq!(keypair.public().verify(&case.msg, &signature), Ok(()));
    }
}

#[test]
fn signing_is_hedged() {
    // Signing draws fresh randomness per call, so two signatures over the same message differ while
    // both verify.
    let keypair = keypair(0);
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
    let other = keypair(1);
    let keypair = keypair(0);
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

/// A signature has one valid encoding: changing any byte, the zero padding at the end included,
/// makes it invalid.
#[test]
fn verify_rejects_every_changed_byte() {
    let case = &C_CASES[1];
    for i in 0..SIG_LENGTH {
        let mut sig = case.sig.clone();
        sig[i] ^= 1 << (i % 8);
        assert_eq!(
            verify(&case.pk, &case.msg, &sig),
            Err(FastCryptoError::InvalidSignature),
            "a change at byte {i} of the signature was accepted"
        );
    }
    for i in 0..PK_LENGTH {
        let mut pk = case.pk.clone();
        pk[i] ^= 1 << (i % 8);
        assert_eq!(
            verify(&pk, &case.msg, &case.sig),
            Err(FastCryptoError::InvalidSignature),
            "a change at byte {i} of the public key was accepted"
        );
    }
}

//
// Property tests
//

/// Arbitrary bytes, most of the time with a length that one of the types accepts or that is off by
/// one.
fn arb_bytes() -> impl Strategy<Value = Vec<u8>> {
    let near = (
        prop::sample::select(vec![SK_LENGTH, PK_LENGTH, SIG_LENGTH]),
        0..4usize,
    )
        .prop_map(|(len, i)| [len, len, len - 1, len + 1][i]);
    let len = prop_oneof![4 => near, 1 => 0..2 * SK_LENGTH];
    (len, any::<u64>()).prop_map(|(len, seed)| {
        let mut bytes = vec![0; len];
        StdRng::seed_from_u64(seed).fill_bytes(&mut bytes);
        bytes
    })
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    #[test]
    fn decoding_agrees_on_arbitrary_bytes(bytes in arb_bytes()) {
        check_decoding_all(&bytes);
    }

    /// Nobody can turn a signature into another one, or into one for another message or public key.
    #[test]
    fn verify_accepts_only_the_original(
        edits in prop::collection::vec((0..PK_LENGTH + 13 + SIG_LENGTH, 0..8u8), 1..4),
    ) {
        let case = &C_CASES[1];
        let valid = [case.pk.as_slice(), &case.msg, &case.sig].concat();
        let mut edited = valid.clone();
        edits.iter().for_each(|&(i, bit)| edited[i] ^= 1 << bit);

        let expected = if edited == valid {
            Ok(())
        } else {
            Err(FastCryptoError::InvalidSignature)
        };
        let (pk, rest) = edited.split_at(PK_LENGTH);
        let (msg, sig) = rest.split_at(case.msg.len());
        prop_assert_eq!(verify(pk, msg, sig), expected);
    }

    /// Verification never panics, for any message and signature.
    #[test]
    fn verify_rejects_arbitrary_signatures(
        seed in any::<u64>(),
        msg in prop::collection::vec(any::<u8>(), 0..100),
    ) {
        let mut sig = vec![0; SIG_LENGTH];
        StdRng::seed_from_u64(seed).fill_bytes(&mut sig);
        prop_assert_eq!(
            verify(&C_CASES[0].pk, &msg, &sig),
            Err(FastCryptoError::InvalidSignature)
        );
    }
}

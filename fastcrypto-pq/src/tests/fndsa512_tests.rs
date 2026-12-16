// Copyright (c) 2022, Mysten Labs, Inc.
// SPDX-License-Identifier: Apache-2.0

//! Tests for the fastcrypto trait layer over FN-DSA-512: decoding, validation of keys,
//! serialization, the domain separation tag and the error mapping. The scheme itself is tested in
//! `fn-dsa`, but `fn-dsa` may change it between versions. So the keys and signatures it makes are
//! compared byte for byte with those of the C implementation of the same scheme, and the rules for
//! which signatures are valid are tested at their limits.

use std::collections::hash_map::DefaultHasher;
use std::collections::BTreeSet;
use std::fmt::Debug;
use std::hash::{Hash, Hasher};
use std::str::FromStr;
use std::sync::Arc;
use std::thread;

use once_cell::sync::Lazy;
use proptest::prelude::*;
use rand::rngs::StdRng;
use rand::{CryptoRng, Rng as _, RngCore, SeedableRng as _};
use serde::de::DeserializeOwned;
use serde::Serialize;

use fastcrypto::encoding::{Base64, Encoding, Hex};
use fastcrypto::error::FastCryptoError;
use fastcrypto::hash::{HashFunction, Sha256};
use fastcrypto::traits::{
    AllowedRng, Authenticator, EncodeDecodeBase64, KeyPair, Signer, SigningKey, ToFromBytes,
    VerifyingKey,
};
use fn_dsa_comm::{codec, DomainContext, DOMAIN_NONE, HASH_ID_RAW};
use fn_dsa_sign::{SigningKey as _, SigningKey512};
use fn_dsa_vrfy::{VerifyingKey as _, VerifyingKey512};

use crate::fndsa512::{
    FNDSA512KeyPair, FNDSA512PooledSigner, FNDSA512PrivateKey, FNDSA512PublicKey,
    FNDSA512PublicKeyAsBytes, FNDSA512Signature, FNDSA512SignatureAsBytes, FNDSA512_DST,
    FNDSA512_KEYPAIR_LENGTH, FNDSA512_PRIVATE_KEY_LENGTH, FNDSA512_PUBLIC_KEY_LENGTH,
    FNDSA512_SIGNATURE_LENGTH,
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

/// A case of the vectors produced by c-fn-dsa, Pornin's C implementation of the same scheme, with
/// `fndsa_keygen_seeded` and `fndsa_sign_seeded`.
#[derive(serde::Deserialize)]
struct CCase {
    name: String,
    #[serde(deserialize_with = "hex_bytes")]
    keygen_seed: Vec<u8>,
    #[serde(deserialize_with = "hex_bytes")]
    sign_seed: Vec<u8>,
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
        context: String,
        cases: Vec<CCase>,
    }
    let vectors: Vectors = serde_json::from_str(include_str!("fndsa512_vectors.json")).unwrap();
    assert_eq!(vectors.scheme, "FN-DSA-512");
    assert!(vectors.producer.starts_with("c-fn-dsa "));
    assert_eq!(vectors.context.as_bytes(), FNDSA512_DST);
    assert_eq!(vectors.cases.len(), 7, "the vector file changed shape");
    vectors.cases
});

fn hex_bytes<'de, D: serde::Deserializer<'de>>(deserializer: D) -> Result<Vec<u8>, D::Error> {
    let s = <String as serde::Deserialize>::deserialize(deserializer)?;
    Hex::decode(&s).map_err(serde::de::Error::custom)
}

/// Signatures at the limits that verification checks.
#[derive(serde::Deserialize)]
struct LimitSignatures {
    #[serde(deserialize_with = "hex_bytes")]
    pk: Vec<u8>,
    cases: Vec<LimitSignature>,
}

#[derive(serde::Deserialize)]
struct LimitSignature {
    name: String,
    #[serde(deserialize_with = "hex_bytes")]
    msg: Vec<u8>,
    #[serde(deserialize_with = "hex_bytes")]
    sig: Vec<u8>,
    valid: bool,
}

static LIMITS: Lazy<LimitSignatures> =
    Lazy::new(|| serde_json::from_str(include_str!("fndsa512_limits.json")).unwrap());

/// Gives the seed as its random bytes, once and all at a time, as the `_seeded` functions of c-fn-dsa
/// use it.
struct SeedRng<'a>(&'a [u8]);

impl RngCore for SeedRng<'_> {
    fn next_u32(&mut self) -> u32 {
        unreachable!("fn-dsa only calls fill_bytes")
    }

    fn next_u64(&mut self) -> u64 {
        unreachable!("fn-dsa only calls fill_bytes")
    }

    fn fill_bytes(&mut self, dest: &mut [u8]) {
        dest.copy_from_slice(std::mem::take(&mut self.0));
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand::Error> {
        self.fill_bytes(dest);
        Ok(())
    }
}

impl CryptoRng for SeedRng<'_> {}
impl AllowedRng for SeedRng<'_> {}

/// Signs with a fixed seed, which makes signing deterministic. [Signer::sign] makes the same call with
/// the randomness of the operating system.
fn sign_seeded(sk: &[u8], msg: &[u8], seed: &[u8]) -> [u8; SIG_LENGTH] {
    sign_seeded_with(&mut SigningKey512::decode(sk).unwrap(), msg, seed)
}

/// [sign_seeded] with a decoded key.
fn sign_seeded_with(key: &mut SigningKey512, msg: &[u8], seed: &[u8]) -> [u8; SIG_LENGTH] {
    let mut sig = [0; SIG_LENGTH];
    key.sign(
        &mut SeedRng(seed),
        &DomainContext(FNDSA512_DST),
        &HASH_ID_RAW,
        msg,
        &mut sig,
    )
    .unwrap();
    sig
}

/// A few key pairs from a fixed seed, generated once per process since key generation is slow in debug
/// builds.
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

    // Bytes that are all 0x00 or all 0xff are not a valid key, but are a signature.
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

/// Checks every way to encode and decode `T` against fixed bytes and their fixed base64 form.
fn check_fixed_encodings<T>(bytes: &[u8], base64: &str)
where
    T: ToFromBytes + Serialize + DeserializeOwned + PartialEq,
{
    let value = T::from_bytes(bytes).unwrap();
    assert_eq!(value.as_ref(), bytes);
    assert_eq!(value.as_bytes(), bytes);
    assert_eq!(value.encode_base64(), base64);
    assert_eq!(T::decode_base64(base64).unwrap(), value);
    check_fixed_serialization(&value, bytes, base64);
}

/// Checks the binary formats, which are the raw bytes, and JSON, which is their base64 form.
fn check_fixed_serialization<T>(value: &T, bytes: &[u8], base64: &str)
where
    T: Serialize + DeserializeOwned + PartialEq + Debug,
{
    let json = format!("\"{base64}\"");
    assert_eq!(bincode::serialize(value).unwrap(), bytes);
    assert_eq!(bincode::deserialize::<T>(bytes).unwrap(), *value);
    assert_eq!(bcs::to_bytes(value).unwrap(), bytes);
    assert_eq!(bcs::from_bytes::<T>(bytes).unwrap(), *value);
    assert_eq!(serde_json::to_string(value).unwrap(), json);
    assert_eq!(serde_json::from_str::<T>(&json).unwrap(), *value);
}

/// Pins every encoding of every type. The bytes come from c-fn-dsa and their base64 form from Python.
#[test]
fn encodings_are_stable() {
    #[derive(serde::Deserialize)]
    struct Base64Forms {
        sk: String,
        pk: String,
        sig: String,
    }
    let base64: Base64Forms = serde_json::from_str(include_str!("fndsa512_base64.json")).unwrap();
    let case = C_CASES.iter().find(|c| c.name == "short message").unwrap();

    check_fixed_encodings::<FNDSA512PrivateKey>(&case.sk, &base64.sk);
    check_fixed_encodings::<FNDSA512KeyPair>(&case.sk, &base64.sk);
    check_fixed_encodings::<FNDSA512PublicKey>(&case.pk, &base64.pk);
    check_fixed_encodings::<FNDSA512Signature>(&case.sig, &base64.sig);

    let keypair = FNDSA512KeyPair::from_str(&base64.sk).unwrap();
    assert_eq!(keypair.as_ref(), case.sk);
    let public = FNDSA512PublicKey::from_bytes(&case.pk).unwrap();
    assert_eq!(keypair.public(), &public);
    assert_eq!(public.to_string(), base64.pk);
    let signature = FNDSA512Signature::from_bytes(&case.sig).unwrap();
    assert_eq!(signature.to_string(), base64.sig);

    let public_as_bytes = FNDSA512PublicKeyAsBytes::from(&public);
    check_fixed_serialization(&public_as_bytes, &case.pk, &base64.pk);
    assert_eq!(FNDSA512PublicKey::try_from(&public_as_bytes), Ok(public));
    let signature_as_bytes = FNDSA512SignatureAsBytes::from(&signature);
    check_fixed_serialization(&signature_as_bytes, &case.sig, &base64.sig);
    assert_eq!(
        FNDSA512Signature::try_from(&signature_as_bytes),
        Ok(signature)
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
    let signer = FNDSA512PooledSigner::from(keypair.copy());
    signer.sign(MSG);
    let elided_signer = "<elided secret for FNDSA512PooledSigner>";
    assert_eq!(format!("{signer:?}"), elided_signer);
    assert_eq!(format!("{signer}"), elided_signer);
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

/// A public key has one encoding, since its coefficients must be less than q = 12289.
#[test]
fn public_key_coefficients_are_below_q() {
    for (coefficient, valid) in [(12288u16, true), (12289, false), (0x3fff, false)] {
        let [low, high] = coefficient.to_le_bytes();
        let mut first = keypair(0).public().as_ref().to_vec();
        first[1] = low;
        first[2] = first[2] & 0xc0 | high;

        let [low, high] = (coefficient << 2).to_le_bytes();
        let mut last = keypair(0).public().as_ref().to_vec();
        last[PK_LENGTH - 2] = last[PK_LENGTH - 2] & 0x03 | low;
        last[PK_LENGTH - 1] = high;

        for pk in [first, last] {
            match FNDSA512PublicKey::from_bytes(&pk) {
                Ok(decoded) => assert!(valid && decoded.as_ref() == pk),
                Err(e) => assert!(!valid && e == FastCryptoError::InvalidInput),
            }
        }
    }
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

/// A corrupted private key is rejected, also where fn-dsa accepts it: if F is all zeros or the hash of
/// the public key is wrong.
#[test]
fn private_keys_are_validated() {
    let valid = keypair(0).as_ref().to_vec();
    let flip = |i: usize| {
        let mut sk = valid.clone();
        sk[i] ^= 1;
        sk
    };
    let other_hash = [&valid[..SK_PK_HASH], &KEYS[1].as_ref()[SK_PK_HASH..]].concat();
    let mut zero_big_f = valid.clone();
    zero_big_f[SK_BIG_F..SK_PK_HASH].fill(0);

    for (what, sk) in [
        ("header", flip(0)),
        ("coefficient of f", flip(1)),
        ("coefficient of g", flip(1 + 384)),
        ("coefficient of F", flip(SK_BIG_F + 7)),
        ("last byte of F", flip(SK_PK_HASH - 1)),
        ("F, to all zeros", zero_big_f),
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

/// Pins key generation, signing and the wire format to the C implementation of the same scheme: the
/// same seeds give the same keys and signatures, and its signatures verify. The cases cover each limit
/// that makes signing start over.
#[test]
fn matches_c_fn_dsa_vectors() {
    for case in C_CASES.iter() {
        let keypair = FNDSA512KeyPair::from_bytes(&case.sk).unwrap();
        assert_eq!(keypair.public().as_ref(), case.pk, "{}", case.name);
        assert_eq!(
            FNDSA512KeyPair::generate(&mut SeedRng(&case.keygen_seed)),
            keypair,
            "{}",
            case.name
        );
        assert_eq!(
            sign_seeded(&case.sk, &case.msg, &case.sign_seed)[..],
            case.sig,
            "{}",
            case.name
        );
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

/// Pins many more keys and signatures, for messages of different lengths, through one hash of them. The
/// hash was computed from the output of c-fn-dsa for the same seeds and messages.
#[test]
fn matches_c_fn_dsa_on_many_seeds() {
    let mut hash = Sha256::default();
    for i in 0..50 {
        let keypair = FNDSA512KeyPair::generate(&mut SeedRng(&[100 + i; 32]));
        hash.update(keypair.as_ref());
        hash.update(keypair.public().as_ref());
        for j in 0..20 {
            let msg = vec![i; j as usize * 17];
            let sig = sign_seeded(keypair.as_ref(), &msg, &[j; 40]);
            hash.update(sig);
            let sig = FNDSA512Signature::from_bytes(&sig).unwrap();
            assert_eq!(keypair.public().verify(&msg, &sig), Ok(()));
        }
    }
    assert_eq!(
        Hex::encode(hash.finalize()),
        "07e3b8c969a07ed46872f9b99861c7d909e1cc331fd4c239e6d8ffd81355566c"
    );
}

/// Signatures are only valid with the domain separation tag, which is part of the scheme.
#[test]
fn signatures_are_bound_to_the_domain_separation_tag() {
    assert_eq!(FNDSA512_DST, b"SUI_FNDSA512_V1");
    let keypair = keypair(0);
    let public = VerifyingKey512::decode(keypair.public().as_ref()).unwrap();
    let signature = keypair.sign(MSG);
    let verify = |context| public.verify(signature.as_ref(), &context, &HASH_ID_RAW, MSG);
    assert!(verify(DomainContext(FNDSA512_DST)));
    assert!(!verify(DOMAIN_NONE));

    // A plain FN-DSA signature, also of a message that starts with the tag
    for msg in [MSG.to_vec(), [FNDSA512_DST, MSG].concat()] {
        let mut plain = [0; SIG_LENGTH];
        SigningKey512::decode(keypair.as_ref())
            .unwrap()
            .sign(
                &mut StdRng::from_seed([2; 32]),
                &DOMAIN_NONE,
                &HASH_ID_RAW,
                &msg,
                &mut plain,
            )
            .unwrap();
        assert!(public.verify(&plain, &DOMAIN_NONE, &HASH_ID_RAW, &msg));
        let plain = FNDSA512Signature::from_bytes(&plain).unwrap();
        for signed in [MSG, &msg] {
            assert_eq!(
                keypair.public().verify(signed, &plain),
                Err(FastCryptoError::InvalidSignature)
            );
        }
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

/// Signing leaves data in the buffers of a decoded key. The next signature must not depend on it, also
/// when signing starts over, as some of the vectors make it do.
#[test]
fn decoded_keys_can_be_used_again() {
    for case in C_CASES.iter() {
        let mut key = SigningKey512::decode(&case.sk).unwrap();
        for i in 0..10 {
            let msg = vec![i; i as usize * 17];
            assert_eq!(
                sign_seeded_with(&mut key, &msg, &[i; 40]),
                sign_seeded(&case.sk, &msg, &[i; 40])
            );
            assert_eq!(
                sign_seeded_with(&mut key, &case.msg, &case.sign_seed)[..],
                case.sig,
                "{}",
                case.name
            );
        }
    }
}

#[test]
fn pooled_signer_uses_decoded_keys_again() {
    let signer = FNDSA512PooledSigner::from(keypair(0));
    assert_eq!(signer.public(), keypair(0).public());
    let first = signer.sign(MSG);
    let second = signer.sign(MSG);
    assert_ne!(first, second);
    for signature in [first, second] {
        assert_eq!(signer.public().verify(MSG, &signature), Ok(()));
    }
    assert_eq!(signer.pool.lock().unwrap().len(), 1);
}

/// Threads can share a signer, as they do in a validator.
#[test]
fn pooled_signer_can_be_shared() {
    const THREADS: usize = 4;
    let pooled = Arc::new(FNDSA512PooledSigner::from(keypair(0)));
    let signer: Arc<dyn Signer<FNDSA512Signature> + Send + Sync> = pooled.clone();
    thread::scope(|scope| {
        for i in 0..THREADS {
            let signer = signer.clone();
            scope.spawn(move || {
                for j in 0..20 {
                    let msg = [i as u8, j];
                    assert_eq!(keypair(0).public().verify(&msg, &signer.sign(&msg)), Ok(()));
                }
            });
        }
    });
    let decoded = pooled.pool.lock().unwrap().len();
    assert!((1..=THREADS).contains(&decoded));
}

/// A short message can be signed while a long one is. If one waited for the other, they would use the
/// same decoded key.
#[test]
fn pooled_signatures_do_not_wait_for_each_other() {
    let signer = FNDSA512PooledSigner::from(keypair(0));
    let long = vec![0; 1 << 22];
    // The scheduler may run one thread after the other, so this tries again until they overlap.
    let overlapped = (0..5).any(|_| {
        thread::scope(|scope| {
            let signing = scope.spawn(|| signer.sign(&long));
            while !signing.is_finished() {
                signer.sign(MSG);
            }
        });
        signer.pool.lock().unwrap().len() == 2
    });
    assert!(overlapped);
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

/// The coefficients of s1 and s2 may be at most 840, and the squared norm of both together at most
/// 34034726. Signatures exactly at each limit are valid, and those one past it are not.
#[test]
fn verify_is_exact_at_the_limits() {
    let LimitSignatures { pk, cases } = &*LIMITS;
    assert_eq!(cases.iter().filter(|case| case.valid).count(), 5);
    assert_eq!(cases.iter().filter(|case| !case.valid).count(), 5);
    for case in cases {
        assert_eq!(
            verify(pk, &case.msg, &case.sig).is_ok(),
            case.valid,
            "{}",
            case.name
        );
    }
}

/// A signature has one valid encoding: changing any bit makes it invalid. That includes the sign of a
/// coefficient that is 0, which this signature has one of, and the zero padding at the end.
#[test]
fn verify_rejects_every_changed_bit() {
    let case = &C_CASES[1];
    let pk = FNDSA512PublicKey::from_bytes(&case.pk).unwrap();
    for i in 0..8 * SIG_LENGTH {
        let mut sig = case.sig.clone();
        sig[i / 8] ^= 1 << (i % 8);
        assert_eq!(
            pk.verify(&case.msg, &FNDSA512Signature::from_bytes(&sig).unwrap()),
            Err(FastCryptoError::InvalidSignature),
            "a change of bit {i} of the signature was accepted"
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

    /// Verification never panics, for any message and signature. Half of the signatures have an s2 that
    /// decodes, so that verification gets past decoding.
    #[test]
    fn verify_rejects_arbitrary_signatures(
        seed in any::<u64>(),
        msg in prop::collection::vec(any::<u8>(), 0..100),
        decodes in any::<bool>(),
    ) {
        let mut rng = StdRng::seed_from_u64(seed);
        let mut sig = vec![0; SIG_LENGTH];
        rng.fill_bytes(&mut sig);
        sig[0] = 0x39;
        if decodes {
            let s2: Vec<i16> = (0..512).map(|_| rng.gen_range(-127..=127)).collect();
            prop_assert!(codec::comp_encode(&s2, &mut sig[41..]));
            let mut decoded = [0; 512];
            prop_assert!(codec::comp_decode(&sig[41..], &mut decoded));
            prop_assert_eq!(&decoded[..], &s2[..]);
        }
        prop_assert_eq!(
            verify(&C_CASES[0].pk, &msg, &sig),
            Err(FastCryptoError::InvalidSignature)
        );
    }
}

// Copyright (c) 2022, Mysten Labs, Inc.
// SPDX-License-Identifier: Apache-2.0

//! Tests for WOTS+C. The chains are the WOTS+ of FIPS 205, so NIST's vectors for
//! SLH-DSA-SHA2-192f check them: key generation must rebuild NIST's public keys, and the WOTS+
//! signatures inside NIST's signatures must sit on the same chains. Nothing published covers the
//! target sum, so those tests check properties, and one pinned case guards the bytes against
//! regressions. The pinned case is this code's own output and says nothing about correctness.

use std::fmt::Debug;

use once_cell::sync::Lazy;
use proptest::prelude::*;
use rand::rngs::StdRng;
use rand::{RngCore, SeedableRng};
use serde::de::DeserializeOwned;
use serde::Serialize;

use fastcrypto::encoding::{Base64, Encoding, Hex};
use fastcrypto::error::FastCryptoError;
use fastcrypto::hash::{Digest, HashFunction, Sha256, Sha512};
use fastcrypto::traits::{EncodeDecodeBase64, ToFromBytes};

use crate::wots_c::hash::{Adrs, SeedHasher, N};
use crate::wots_c::{
    grind, wots_public_key, wots_public_key_from_signature, wots_sign, KeyPairAdrs,
    WotsCKeyAddress, WotsCPublicKey, WotsCPublicSeed, WotsCSecretSeed, WotsCSignature,
    WOTS_C_DIGEST_LENGTH, WOTS_C_PUBLIC_KEY_LENGTH, WOTS_C_SEED_LENGTH, WOTS_C_SIGNATURE_LENGTH,
    WOTS_C_TARGET_SUM,
};

//
// Helper functions
//

const PK_LENGTH: usize = WOTS_C_PUBLIC_KEY_LENGTH;
const SIG_LENGTH: usize = WOTS_C_SIGNATURE_LENGTH;

const KEY: WotsCKeyAddress = WotsCKeyAddress {
    start: 1000,
    index: 5,
};

/// SLH-DSA-SHA2-192f (FIPS 205, Table 2) has 51 WOTS+ chains, 48 for the message and 3 for the
/// checksum, and its top tree holds 2^3 keys on layer d - 1 = 21.
const SLH_LEN: usize = 51;
const SLH_TOP_LAYER: u8 = 21;
const SLH_TOP_KEYS: u32 = 8;

/// A case of NIST's key generation vectors (ACVP-Server, SLH-DSA-keyGen-FIPS205).
#[derive(serde::Deserialize)]
struct KeyGenCase {
    tc_id: u32,
    #[serde(deserialize_with = "hex_array")]
    sk_seed: [u8; N],
    #[serde(deserialize_with = "hex_array")]
    pk_seed: [u8; N],
    #[serde(deserialize_with = "hex_array")]
    pk_root: [u8; N],
}

/// A case of NIST's signature vectors (ACVP-Server, SLH-DSA-sigGen-FIPS205), cut down to the WOTS+
/// signature of the top tree, which is the last one in an SLH-DSA signature.
#[derive(serde::Deserialize)]
struct SigGenCase {
    tc_id: u32,
    #[serde(deserialize_with = "hex_array")]
    sk_seed: [u8; N],
    #[serde(deserialize_with = "hex_array")]
    pk_seed: [u8; N],
    #[serde(deserialize_with = "hex_array")]
    top_wots_signature: [u8; SLH_LEN * N],
}

#[derive(serde::Deserialize)]
struct AcvpVectors {
    scheme: String,
    producer: String,
    keygen: Vec<KeyGenCase>,
    siggen: Vec<SigGenCase>,
}

static ACVP: Lazy<AcvpVectors> = Lazy::new(|| {
    let vectors: AcvpVectors =
        serde_json::from_str(include_str!("slh_dsa_sha2_192f_acvp_vectors.json")).unwrap();
    assert_eq!(vectors.scheme, "SLH-DSA-SHA2-192f");
    assert_eq!(vectors.producer, "NIST ACVP-Server");
    assert_eq!(vectors.keygen.len(), 10, "the vector file changed shape");
    assert_eq!(vectors.siggen.len(), 10, "the vector file changed shape");
    vectors
});

fn hex_array<'de, D: serde::Deserializer<'de>, const L: usize>(
    deserializer: D,
) -> Result<[u8; L], D::Error> {
    let s = <String as serde::Deserialize>::deserialize(deserializer)?;
    let bytes = Hex::decode(&s).map_err(serde::de::Error::custom)?;
    bytes
        .try_into()
        .map_err(|_| serde::de::Error::custom("wrong length"))
}

fn top_key(keypair: u32) -> KeyPairAdrs {
    KeyPairAdrs {
        layer: SLH_TOP_LAYER,
        tree: 0,
        keypair,
    }
}

/// The root of the top tree as xmss_node of FIPS 205 (Algorithm 9) builds it: H over two nodes,
/// under the TREE address (type 2) with the height and index of the node.
fn xmss_root(hasher: &SeedHasher, leaves: Vec<[u8; N]>) -> [u8; N] {
    let mut nodes = leaves;
    let mut height = 0u32;
    while nodes.len() > 1 {
        height += 1;
        nodes = nodes
            .chunks(2)
            .enumerate()
            .map(|(index, pair)| {
                let mut adrs = [0u8; 22];
                adrs[0] = SLH_TOP_LAYER;
                adrs[9] = 2;
                adrs[14..18].copy_from_slice(&height.to_be_bytes());
                adrs[18..22].copy_from_slice(&(index as u32).to_be_bytes());
                hasher.th512(&Adrs(adrs), &[&pair[0], &pair[1]])
            })
            .collect();
    }
    nodes[0]
}

/// The step at which each chain of the key at `at` holds the matching value of `signature`, or
/// None if some value is on no step of its chain.
fn opened_steps(
    hasher: &SeedHasher,
    sk_seed: &[u8; N],
    at: KeyPairAdrs,
    signature: &[[u8; N]; SLH_LEN],
) -> Option<[u8; SLH_LEN]> {
    let levels: Vec<[[u8; N]; SLH_LEN]> = (0..16u8)
        .map(|step| wots_sign(hasher, sk_seed, at, &[step; SLH_LEN]))
        .collect();
    let mut steps = [0u8; SLH_LEN];
    for (i, step) in steps.iter_mut().enumerate() {
        *step = levels.iter().position(|level| level[i] == signature[i])? as u8;
    }
    Some(steps)
}

fn public_seed(byte: u8) -> WotsCPublicSeed {
    WotsCPublicSeed::from_bytes(&[byte; WOTS_C_SEED_LENGTH]).unwrap()
}

fn secret_seed(byte: u8) -> WotsCSecretSeed {
    WotsCSecretSeed::from_seeds([byte; N], [!byte; N])
}

fn digest(msg: &[u8]) -> Digest<WOTS_C_DIGEST_LENGTH> {
    Sha512::digest(msg)
}

fn json(bytes: &[u8]) -> String {
    format!("\"{}\"", Base64::encode(bytes))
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

/// Every way to decode `T` accepts `bytes` if and only if there are `L` of them, and keeps them.
fn check_decoding<T, const L: usize>(bytes: &[u8])
where
    T: ToFromBytes + Serialize + DeserializeOwned + PartialEq + Debug,
{
    let from_bytes = T::from_bytes(bytes);
    let from_base64 = T::decode_base64(&Base64::encode(bytes));
    let from_bcs = bcs::from_bytes::<T>(bytes);
    let from_json = serde_json::from_str::<T>(&json(bytes));
    if bytes.len() == L {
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

//
// FIPS 205 vectors
//

/// Key generation uses every hash call of the chains: PRF for the chain starts, F for all 15
/// steps, and T_len over the ends. The SLH-DSA public key is the root over the 8 WOTS+ keys of
/// the top tree, so it comes out right only if all of them do.
#[test]
fn chains_rebuild_nist_public_keys() {
    for case in &ACVP.keygen {
        let hasher = SeedHasher::new(&case.pk_seed);
        let leaves = (0..SLH_TOP_KEYS)
            .map(|keypair| wots_public_key::<SLH_LEN>(&hasher, &case.sk_seed, top_key(keypair)))
            .collect();
        assert_eq!(
            xmss_root(&hasher, leaves),
            case.pk_root,
            "tc {}",
            case.tc_id
        );
    }
}

/// The top tree signs with chains that start from SK.seed alone, so its WOTS+ signature can be
/// checked without the rest of SLH-DSA: all 51 values must be steps of the chains of one of the
/// 8 keys, and the steps must carry the checksum of FIPS 205 (Algorithm 7). This covers chains
/// that stop or start part of the way, which is what signing and verifying do.
#[test]
fn nist_signatures_sit_on_our_chains() {
    for case in &ACVP.siggen {
        let label = format!("tc {}", case.tc_id);
        let hasher = SeedHasher::new(&case.pk_seed);
        let signature: [[u8; N]; SLH_LEN] = std::array::from_fn(|i| {
            case.top_wots_signature[i * N..(i + 1) * N]
                .try_into()
                .unwrap()
        });

        let (at, steps) = (0..SLH_TOP_KEYS)
            .map(top_key)
            .find_map(|at| Some((at, opened_steps(&hasher, &case.sk_seed, at, &signature)?)))
            .unwrap_or_else(|| panic!("{label}: not on the chains of any key"));

        let (message, checksum) = steps.split_at(SLH_LEN - 3);
        let sum: u32 = message.iter().map(|&step| 15 - u32::from(step)).sum();
        let expected = [(sum >> 8) as u8, (sum >> 4 & 0xf) as u8, (sum & 0xf) as u8];
        assert_eq!(checksum, expected, "{label}");

        assert_eq!(
            wots_public_key_from_signature(&hasher, at, &steps, &signature),
            wots_public_key::<SLH_LEN>(&hasher, &case.sk_seed, at),
            "{label}"
        );
    }
}

//
// Serialization tests
//

#[test]
fn lengths_match_the_parameters() {
    assert_eq!(WOTS_C_SEED_LENGTH, 24);
    assert_eq!(PK_LENGTH, 24);
    assert_eq!(SIG_LENGTH, 1176);
    assert_eq!(WOTS_C_TARGET_SUM, 392);
}

#[test]
fn decoding_accepts_exactly_one_length() {
    let lengths = [
        0,
        1,
        PK_LENGTH - 1,
        PK_LENGTH,
        PK_LENGTH + 1,
        SIG_LENGTH - 1,
        SIG_LENGTH,
        SIG_LENGTH + 1,
    ];
    for length in lengths {
        let bytes = vec![0x5a; length];
        check_decoding::<WotsCPublicKey, PK_LENGTH>(&bytes);
        check_decoding::<WotsCSignature, SIG_LENGTH>(&bytes);
        let seed = WotsCPublicSeed::from_bytes(&bytes);
        if length == WOTS_C_SEED_LENGTH {
            let seed = seed.unwrap();
            assert_eq!(seed.as_ref(), bytes);
            // Seeds compare by their bytes. The hash states inside are derived from them.
            assert_eq!(seed, WotsCPublicSeed::from_bytes(&bytes).unwrap());
            assert_ne!(seed, public_seed(7));
        } else {
            assert_eq!(seed.unwrap_err(), FastCryptoError::InvalidInput);
        }
    }
}

#[test]
fn debug_output_is_redacted_for_secrets() {
    // Public types print their base64 form, which assertion failures rely on.
    let public_seed = public_seed(7);
    let seed = Base64::encode(public_seed.as_ref());
    assert_eq!(format!("{public_seed:?}"), seed);
    let public_key = Base64::encode(VALID.public_key.as_ref());
    assert_eq!(format!("{:?}", VALID.public_key), public_key);
    assert_eq!(format!("{}", VALID.public_key), public_key);
    let signature = Base64::encode(VALID.signature.as_ref());
    assert_eq!(format!("{:?}", VALID.signature), signature);
    assert_eq!(format!("{}", VALID.signature), signature);

    // Secret material must never appear in formatted output.
    let secret = secret_seed(1);
    assert_eq!(format!("{secret:?}"), "<elided secret for WotsCSecretSeed>");
    assert_eq!(format!("{secret}"), "<elided secret for WotsCSecretSeed>");
}

/// All of the secret comes from the given RNG: 24 bytes for the chains, then 24 for the
/// randomizers.
#[test]
fn generate_draws_both_seeds_from_the_rng() {
    let mut seeds = [[0u8; N]; 2];
    let mut rng = StdRng::from_seed([0; 32]);
    seeds.iter_mut().for_each(|seed| rng.fill_bytes(seed));
    let expected = WotsCSecretSeed::from_seeds(seeds[0], seeds[1]);

    let mut rng = StdRng::from_seed([0; 32]);
    let generated = WotsCSecretSeed::generate(&mut rng);
    let public_seed = public_seed(7);
    let digest = digest(b"Hello, world!");
    // The public key depends on the first seed only, the signature on both.
    let public_key = expected.public_key(&public_seed, KEY);
    assert_eq!(generated.public_key(&public_seed, KEY), public_key);
    assert_eq!(
        generated.sign(&public_seed, KEY, &digest),
        expected.sign(&public_seed, KEY, &digest)
    );

    let next = WotsCSecretSeed::generate(&mut rng);
    assert_ne!(next.public_key(&public_seed, KEY), public_key);
}

//
// Signing and verification tests
//

#[test]
fn sign_then_verify_round_trips() {
    let public_seed = public_seed(7);
    let secret_seed = secret_seed(1);
    for index in [0, 1, 4095] {
        let key = WotsCKeyAddress { start: 1000, index };
        let public_key = secret_seed.public_key(&public_seed, key);
        for msg in [&b""[..], b"Hello, world!"] {
            let digest = digest(msg);
            let signature = secret_seed.sign(&public_seed, key, &digest);
            assert_eq!(signature.as_ref().len(), SIG_LENGTH);
            assert!(public_key
                .verify(&public_seed, key, &digest, &signature)
                .is_ok());
            assert_eq!(
                signature.recover_public_key(&public_seed, key, &digest),
                Ok(public_key.clone())
            );
        }
    }
}

#[test]
fn signing_is_deterministic() {
    let digest = digest(b"Hello, world!");
    let first = secret_seed(1).sign(&public_seed(7), KEY, &digest);
    let second = secret_seed(1).sign(&public_seed(7), KEY, &digest);
    assert_eq!(first, second);
}

/// Each key has its own chains, and a signature is bound to the public seed, the batch, the key
/// and the digest.
#[test]
fn verify_rejects_wrong_digest_key_seed_and_public_key() {
    let public_seed = public_seed(7);
    let secret_seed = secret_seed(1);
    let digest = digest(b"Hello, world!");
    let public_key = secret_seed.public_key(&public_seed, KEY);
    let signature = secret_seed.sign(&public_seed, KEY, &digest);
    let invalid = Err(FastCryptoError::InvalidSignature);

    let other_digest = self::digest(b"Hello, world?");
    assert_eq!(
        public_key.verify(&public_seed, KEY, &other_digest, &signature),
        invalid
    );
    for other_key in [
        WotsCKeyAddress { index: 6, ..KEY },
        WotsCKeyAddress { start: 1001, ..KEY },
    ] {
        assert_ne!(secret_seed.public_key(&public_seed, other_key), public_key);
        assert_eq!(
            public_key.verify(&public_seed, other_key, &digest, &signature),
            invalid
        );
    }
    let other_seed = self::public_seed(8);
    assert_ne!(secret_seed.public_key(&other_seed, KEY), public_key);
    assert_eq!(
        public_key.verify(&other_seed, KEY, &digest, &signature),
        invalid
    );
    let other_public_key = self::secret_seed(2).public_key(&public_seed, KEY);
    assert_eq!(
        other_public_key.verify(&public_seed, KEY, &digest, &signature),
        invalid
    );
}

/// The digits of a signed digest add up to the target, and finding such a digest takes about as
/// many tries as the chance of a hit says: 131.97 on average for 48 uniform base-16 digits and a
/// target of 392.
#[test]
fn grinding_hits_the_target_at_the_expected_rate() {
    let public_seed = public_seed(7);
    let cases = 400u64;
    let mut tries = 0;
    for case in 0..cases {
        let digest = digest(&case.to_be_bytes());
        let (randomizer, digits, tried) = grind(&[3; N], &public_seed, KEY.into(), &digest);
        assert_eq!(
            digits.iter().map(|&digit| u32::from(digit)).sum::<u32>(),
            WOTS_C_TARGET_SUM
        );
        assert!(digits.iter().all(|&digit| digit < 16));
        assert_ne!(randomizer, [0; N]);
        tries += tried;
    }
    // The count is geometric, so the mean of 400 has a standard deviation of about 6.6.
    let mean = tries as f64 / cases as f64;
    assert!((105.0..160.0).contains(&mean), "mean tries: {mean}");
}

/// Guards the bytes against regressions. These values are this implementation's own output.
#[test]
fn pinned_case() {
    let public_seed = public_seed(7);
    let secret_seed = secret_seed(1);
    let digest = digest(b"Hello, world!");
    let public_key = secret_seed.public_key(&public_seed, KEY);
    let signature = secret_seed.sign(&public_seed, KEY, &digest);
    assert_eq!(
        Hex::encode(public_key.as_ref()),
        "bd5b7f6267b59872618b86b09c5e195211f33a794282d1ea"
    );
    assert_eq!(
        Hex::encode(Sha256::digest(signature.as_ref()).digest),
        "81b09797cb4296cbbe29f050b9d296e8c6a57cd40545e077cdecf739ff607199"
    );
}

//
// Proptests
//

/// A valid signature with its public seed, public key and digest.
struct Valid {
    public_seed: WotsCPublicSeed,
    public_key: WotsCPublicKey,
    digest: Digest<WOTS_C_DIGEST_LENGTH>,
    signature: WotsCSignature,
}

static VALID: Lazy<Valid> = Lazy::new(|| {
    let public_seed = public_seed(7);
    let secret_seed = secret_seed(1);
    let digest = digest(b"Hello, world!");
    Valid {
        public_key: secret_seed.public_key(&public_seed, KEY),
        signature: secret_seed.sign(&public_seed, KEY, &digest),
        public_seed,
        digest,
    }
});

fn verify_valid(signature: &WotsCSignature) -> Result<(), FastCryptoError> {
    VALID
        .public_key
        .verify(&VALID.public_seed, KEY, &VALID.digest, signature)
}

proptest! {
    #[test]
    fn decoding_agrees_on_arbitrary_bytes(bytes in prop::collection::vec(any::<u8>(), 0..2 * SIG_LENGTH)) {
        check_decoding::<WotsCPublicKey, PK_LENGTH>(&bytes);
        check_decoding::<WotsCSignature, SIG_LENGTH>(&bytes);
    }

    /// Nobody can turn a signature into another one: a changed randomizer misses the target or
    /// moves the digits, and a changed chain value ends its chain somewhere else.
    #[test]
    fn verify_rejects_any_changed_bit(bit in 0..8 * SIG_LENGTH) {
        let mut bytes = VALID.signature.as_ref().to_vec();
        bytes[bit / 8] ^= 1 << (bit % 8);
        let changed = WotsCSignature::from_bytes(&bytes).unwrap();
        prop_assert_eq!(verify_valid(&changed), Err(FastCryptoError::InvalidSignature));
    }

    #[test]
    fn verify_rejects_arbitrary_signatures(bytes in prop::collection::vec(any::<u8>(), SIG_LENGTH)) {
        let signature = WotsCSignature::from_bytes(&bytes).unwrap();
        prop_assert_eq!(verify_valid(&signature), Err(FastCryptoError::InvalidSignature));
    }
}

proptest! {
    // Signing grinds through about 132 digests, so fewer cases than the default.
    #![proptest_config(ProptestConfig::with_cases(32))]

    #[test]
    fn any_key_signs_any_digest(
        seeds in any::<[u8; 3]>(),
        start in any::<u64>(),
        index in any::<u32>(),
        msg in prop::collection::vec(any::<u8>(), 0..64),
    ) {
        let public_seed = public_seed(seeds[0]);
        let secret_seed = WotsCSecretSeed::from_seeds([seeds[1]; N], [seeds[2]; N]);
        let key = WotsCKeyAddress { start, index };
        let digest = digest(&msg);
        let public_key = secret_seed.public_key(&public_seed, key);
        let signature = secret_seed.sign(&public_seed, key, &digest);
        prop_assert!(public_key.verify(&public_seed, key, &digest, &signature).is_ok());
    }
}

// Copyright (c) 2022, Mysten Labs, Inc.
// SPDX-License-Identifier: Apache-2.0

use crate::ed25519::Ed25519KeyPair;
use crate::error::FastCryptoError;
use crate::hash::{HashFunction, Keccak256, ReverseWrapper, Sha3_256};
use crate::hash_tests::{keccak_reference, random_bytes, SHA3_PADDING};
use crate::hmac::{hkdf_generate_from_ikm, hkdf_sha3_256, hmac_sha3_256, HkdfIkm, HmacKey};
use crate::secp256k1_group_tests::{count, samples};
use crate::traits::{FromUniformBytes, KeyPair, ToFromBytes};
use digest::{
    block_buffer::Eager,
    consts::U256,
    core_api::{BufferKindUser, CoreProxy, FixedOutputCore, UpdateCore},
    crypto_common::BlockSizeUser,
    typenum::{IsLess, Le, NonZero},
    HashMarker,
};
use hex_literal::hex;
use hkdf::hmac::Hmac;
use proptest::collection::vec;
use proptest::prelude::*;
use proptest::test_runner::TestRunner;
use rand::{rngs::StdRng, RngCore, SeedableRng};
use rust_secp256k1::hashes::{sha256, Hash as _};
use std::collections::BTreeSet;
use wycheproof::TestResult;
use zeroize::{Zeroize, ZeroizeOnDrop};

//
// Helper functions
//

/// The block size (rate) of SHA3-256 in bytes. Longer HMAC keys are hashed first.
const BLOCK_SIZE: usize = 136;

/// HKDF-SHA3-256 outputs at most 255 blocks of 32 bytes.
const MAX_OKM_LENGTH: usize = 255 * 32;

/// A hash function for the references, and its block size.
type HashSpec = (fn(&[u8]) -> Vec<u8>, usize);
const SHA3_256: HashSpec = (|m| keccak_reference(m, 32, SHA3_PADDING), BLOCK_SIZE);
const SHA256: HashSpec = (|m| sha256::Hash::hash(m).to_byte_array().to_vec(), 64);

/// HMAC as in RFC 2104: keys longer than a block are hashed, then padded with zeros to a block.
fn hmac_reference((hash, block_size): HashSpec, key: &[u8], message: &[u8]) -> Vec<u8> {
    let mut key = if key.len() > block_size {
        hash(key)
    } else {
        key.to_vec()
    };
    key.resize(block_size, 0);
    let pad = |byte: u8| key.iter().map(|k| k ^ byte).collect::<Vec<_>>();
    hash(&[pad(0x5c), hash(&[pad(0x36), message.to_vec()].concat())].concat())
}

/// HKDF as in RFC 5869, or None if the output is longer than 255 blocks. The salt is the HMAC key
/// of the extract step, so an empty salt is the same as the RFC's default of HashLen zeros.
fn hkdf_reference(
    hash: HashSpec,
    ikm: &[u8],
    salt: &[u8],
    info: &[u8],
    length: usize,
) -> Option<Vec<u8>> {
    let hash_len = (hash.0)(&[]).len();
    if length > 255 * hash_len {
        return None;
    }
    let prk = hmac_reference(hash, salt, ikm);
    let mut okm = Vec::new();
    let mut block = Vec::new();
    for i in 1..=length.div_ceil(hash_len) {
        block = hmac_reference(hash, &prk, &[&block, info, &[i as u8]].concat());
        okm.extend_from_slice(&block);
    }
    okm.truncate(length);
    Some(okm)
}

fn hmac(key: &[u8], message: &[u8]) -> Vec<u8> {
    hmac_sha3_256(&HmacKey::from_bytes(key).unwrap(), message).to_vec()
}

fn hkdf(ikm: &[u8], salt: &[u8], info: &[u8], length: usize) -> Result<Vec<u8>, FastCryptoError> {
    hkdf_sha3_256(&HkdfIkm::from_bytes(ikm).unwrap(), salt, info, length)
}

/// The HKDF of the hkdf crate, with the hash function given through [ReverseWrapper] as in
/// [hkdf_generate_from_ikm].
fn hkdf_wrapper<H>(salt: Option<&[u8]>) -> Vec<u8>
where
    H: ReverseWrapper,
    <<H as ReverseWrapper>::Variant as CoreProxy>::Core: HashMarker
        + UpdateCore
        + FixedOutputCore
        + BufferKindUser<BufferKind = Eager>
        + Default
        + Clone,
    <<<H as ReverseWrapper>::Variant as CoreProxy>::Core as BlockSizeUser>::BlockSize: IsLess<U256>,
    Le<<<<H as ReverseWrapper>::Variant as CoreProxy>::Core as BlockSizeUser>::BlockSize, U256>:
        NonZero,
{
    let ikm = &[
        0, 0, 1, 1, 2, 2, 4, 4, 8, 2, 0, 9, 3, 2, 4, 1, 1, 1, 2, 0, 1, 1, 3, 4, 1, 2, 9, 8, 7, 6,
        5, 4,
    ];

    let hk = hkdf::Hkdf::<H::Variant, Hmac<H::Variant>>::new(salt, ikm);
    let mut okm = vec![0u8; 1024];
    hk.expand(&[], &mut okm).unwrap();
    okm
}

/// Byte strings of up to three blocks.
fn arb_bytes() -> impl Strategy<Value = Vec<u8>> {
    vec(any::<u8>(), 0..=3 * BLOCK_SIZE)
}

/// HKDF output lengths: short ones, the ones around the maximum, and any.
fn arb_okm_length() -> impl Strategy<Value = usize> {
    prop_oneof![
        3 => 0..=1000usize,
        1 => MAX_OKM_LENGTH - 1..=MAX_OKM_LENGTH + 1,
        1 => any::<usize>(),
    ]
}

//
// Reference tests
//

#[test]
fn test_references_on_wycheproof() {
    // The references are generic over the hash function, so Wycheproof's SHA-256 test sets check
    // them, including the HKDF length limit.
    let mut results = Vec::new();
    let test_set = wycheproof::mac::TestSet::load(wycheproof::mac::TestName::HmacSha256).unwrap();
    for test_group in test_set.test_groups {
        for test in test_group.tests {
            let tag = hmac_reference(SHA256, &test.key, &test.msg);
            assert_eq!(
                tag[..test_group.tag_size / 8] == *test.tag,
                test.result == TestResult::Valid
            );
            results.push(test.result);
        }
    }
    let test_set = wycheproof::hkdf::TestSet::load(wycheproof::hkdf::TestName::HkdfSha256).unwrap();
    for test_group in test_set.test_groups {
        for test in test_group.tests {
            let okm = hkdf_reference(SHA256, &test.ikm, &test.salt, &test.info, test.size);
            match test.result {
                TestResult::Valid => assert_eq!(okm.unwrap(), *test.okm),
                _ => assert!(okm.is_none() && test.size == MAX_OKM_LENGTH + 1),
            }
            results.push(test.result);
        }
    }
    assert_eq!(count(&results, |r| *r == TestResult::Valid), 66 + 83);
    assert_eq!(count(&results, |r| *r == TestResult::Invalid), 108 + 3);
}

//
// HMAC tests
//

#[test]
fn test_hmac_wycheproof() {
    let test_set = wycheproof::mac::TestSet::load(wycheproof::mac::TestName::HmacSha3_256).unwrap();
    let mut results = Vec::new();
    let mut key_lengths = BTreeSet::new();
    let mut tag_sizes = BTreeSet::new();
    for test_group in test_set.test_groups {
        for test in test_group.tests {
            let tag = hmac(&test.key, &test.msg);
            assert_eq!(tag, hmac_reference(SHA3_256, &test.key, &test.msg));
            assert_eq!(
                tag[..test_group.tag_size / 8] == *test.tag,
                test.result == TestResult::Valid
            );
            results.push(test.result);
            key_lengths.insert(test.key.len());
            tag_sizes.insert(test_group.tag_size);
        }
    }
    // The tags are truncated to 128 or 256 bits, the invalid ones are modified tags, and none of
    // the keys is longer than a block.
    assert_eq!(count(&results, |r| *r == TestResult::Valid), 66);
    assert_eq!(count(&results, |r| *r == TestResult::Invalid), 108);
    assert_eq!(key_lengths, BTreeSet::from([16, 32, 65]));
    assert_eq!(tag_sizes, BTreeSet::from([128, 256]));
}

#[test]
fn test_hmac_vectors() {
    const RFC_4231_KEY: &[u8] = &[0xaa; 131];
    const RFC_4231_MESSAGE: &[u8] = b"Test Using Larger Than Block-Size Key - Hash Key First";
    // (key, message, tag).
    let vectors: [(&[u8], &[u8], [u8; 32]); 9] = [
        // The inputs of test cases 1 to 4, 6 and 7 of RFC 4231 with SHA3-256. The keys of the last
        // two are shorter than a block of SHA3-256, so they aren't hashed.
        (
            &[0x0b; 20],
            b"Hi There",
            hex!("ba85192310dffa96e2a3a40e69774351140bb7185e1202cdcc917589f95e16bb"),
        ),
        (
            b"Jefe",
            b"what do ya want for nothing?",
            hex!("c7d4072e788877ae3596bbb0da73b887c9171f93095b294ae857fbe2645e1ba5"),
        ),
        (
            &[0xaa; 20],
            &[0xdd; 50],
            hex!("84ec79124a27107865cedd8bd82da9965e5ed8c37b0ac98005a7f39ed58a4207"),
        ),
        (
            &hex!("0102030405060708090a0b0c0d0e0f10111213141516171819"),
            &[0xcd; 50],
            hex!("57366a45e2305321a4bc5aa5fe2ef8a921f6af8273d7fe7be6cfedb3f0aea6d7"),
        ),
        (
            RFC_4231_KEY,
            RFC_4231_MESSAGE,
            hex!("ed73a374b96c005235f948032f09674a58c0ce555cfc1f223b02356560312c3b"),
        ),
        (
            RFC_4231_KEY,
            b"This is a test using a larger than block-size key and a larger than block-size data. The key needs to be hashed before being used by the HMAC algorithm.",
            hex!("65c5b06d4c3de32a7aef8763261e49adb6e2293ec8e7c61e8de61701fc63e123"),
        ),
        // A key of one block, and one byte longer, which is hashed (computed with OpenSSL).
        (
            &[0xaa; BLOCK_SIZE],
            RFC_4231_MESSAGE,
            hex!("42d1f43a089b0bc9dd1299a184ce3c36db5bf398c54a21c81328df79d3a76003"),
        ),
        (
            &[0xaa; BLOCK_SIZE + 1],
            RFC_4231_MESSAGE,
            hex!("5fe2b7d30d2579f9081aad680db4975e48ccf54ad7c296cabcc4f831010c60fd"),
        ),
        // The test of the Sui framework.
        (
            b"my key!",
            b"hello world!",
            hex!("f6d6ae02f426eb9664e89e3c6d86c60e6103ce22b916819219c26e34e8d236dc"),
        ),
    ];
    for (key, message, tag) in vectors {
        assert_eq!(hmac(key, message), tag);
        assert_eq!(hmac_reference(SHA3_256, key, message), tag);
    }
}

#[test]
fn test_seal_hmac_ctr_vectors() {
    // Seal's HMAC-CTR mode (crates/crypto/src/dem.rs and move/seal/sources/hmac256ctr.move):
    // block i of the key stream is HMAC(key, "HMAC-CTR-ENC" ‖ le64(i)), and the MAC is
    // HMAC(key, "HMAC-CTR-MAC" ‖ le64(len(aad)) ‖ aad ‖ ciphertext). These are the vectors of its
    // tests: (key, aad, ciphertext, mac, message).
    let vectors: [(_, &[u8], &[u8], _, &[u8]); 2] = [
        (
            hex!("76532ed510f487739f775afe6b64bc506e0097b9709f33fc5a18cb1c57fac66d"),
            b"something",
            &hex!("711ec5be4348c6194475dd2a45"),
            hex!("a94c5de42a5a0219fcd6871d379df4870c35e6406ebdfb7a51594fc18a1192bd"),
            b"Hello, world!",
        ),
        (
            hex!("5bfdfd7c814903f1311bebacfffa3c001cbeb1cbb3275baa9aafe21fadd9f396"),
            b"Mark Twain",
            &hex!("feadb8c8f781036f86b6a9f436cac6f9f68ba8fc8b8444f0331a5820f78580f32034f698f7ce15f25defae1749f0131c0a8b8c5e751b96aacf507d0dbd4d7790440d196a339fcb8498ca7dd236014e353729b7aa2cf524284a8d2305d2378494eadd6f"),
            hex!("85d498365972c3dc7a53f94232f9cb10dcc94eff064d6835d41d7a7536b47b51"),
            b"The difference between a Miracle and a Fact is exactly the difference between a mermaid and a seal.",
        ),
    ];
    for (key, aad, ciphertext, mac, message) in vectors {
        let aad_length = (aad.len() as u64).to_le_bytes();
        assert_eq!(
            hmac(
                &key,
                &[b"HMAC-CTR-MAC", &aad_length[..], aad, ciphertext].concat()
            ),
            mac
        );
        let key_stream = (0..ciphertext.len().div_ceil(32) as u64)
            .flat_map(|i| hmac(&key, &[&b"HMAC-CTR-ENC"[..], &i.to_le_bytes()].concat()));
        let decrypted: Vec<u8> = ciphertext
            .iter()
            .zip(key_stream)
            .map(|(c, k)| c ^ k)
            .collect();
        assert_eq!(decrypted, message);
    }
}

#[test]
fn test_hmac_lengths() {
    // Keys and messages of every length up to two blocks, and longer keys, against the reference.
    let bytes = random_bytes(4, 10_000);
    let messages = [0, 1, BLOCK_SIZE, BLOCK_SIZE + 1].map(|len| &bytes[5000..5000 + len]);
    for key_length in (0..=2 * BLOCK_SIZE + 1).chain([1000, 5000]) {
        let key = &bytes[..key_length];
        for message in messages {
            assert_eq!(hmac(key, message), hmac_reference(SHA3_256, key, message));
        }
    }
    let key = &bytes[..32];
    for message_length in 0..=2 * BLOCK_SIZE + 1 {
        let message = &bytes[5000..5000 + message_length];
        assert_eq!(hmac(key, message), hmac_reference(SHA3_256, key, message));
    }
    // A long message, and empty inputs.
    let message = vec![11u8; 1_000_000];
    assert_eq!(
        hmac(&[0], &message),
        hmac_reference(SHA3_256, &[0], &message)
    );
    assert_eq!(hmac(&[], &[]), hmac_reference(SHA3_256, &[], &[]));
}

#[test]
fn test_hmac_keys() {
    let message = [1u8; 30];

    // Keys of up to a block are padded with zeros, so trailing zeros don't change the tag...
    let tag = hmac(&[], &message);
    for key in [&[0u8][..], &[0; 32], &[0; BLOCK_SIZE]] {
        assert_eq!(hmac(key, &message), tag);
    }
    let key = random_bytes(5, BLOCK_SIZE - 1);
    assert_eq!(
        hmac(&key, &message),
        hmac(&[&key[..], &[0]].concat(), &message)
    );
    // ...and longer keys are replaced by their SHA3-256 digest.
    for key in [vec![0; BLOCK_SIZE + 1], vec![0; 200], random_bytes(6, 1000)] {
        assert_ne!(hmac(&key, &message), tag);
        assert_eq!(
            hmac(&key, &message),
            hmac(Sha3_256::digest(&key).as_ref(), &message)
        );
    }
    let key = random_bytes(7, BLOCK_SIZE);
    assert_ne!(
        hmac(&key, &message),
        hmac(Sha3_256::digest(&key).as_ref(), &message)
    );

    // The message isn't padded.
    let key = [11u8; 30];
    assert_ne!(hmac(&key, &[0]), hmac(&key, &[]));
}

//
// HKDF tests
//

#[test]
fn test_hkdf_vectors() {
    let range = |first: u8, last: u8| (first..=last).collect::<Vec<u8>>();
    let generator_x = hex!("79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798");
    // (ikm, salt, info, okm).
    let vectors = [
        // The inputs of test cases 1 to 3 of RFC 5869 with SHA3-256 (also checked with OpenSSL).
        (
            vec![0x0b; 22],
            range(0x00, 0x0c),
            range(0xf0, 0xf9),
            hex!("0c5160501d65021deaf2c14f5abce04c5bd2635abceeba61c2edb6e8ed72674900557728f2c9f2c4c179").to_vec(),
        ),
        (
            range(0x00, 0x4f),
            range(0x60, 0xaf),
            range(0xb0, 0xff),
            hex!("3dc251e66c75da6560405ec5ac10e17d851eedfbfdc13feafbec16964c25d021bd971465a3e9c615f27769019e3f0407d84986fb0ba24e729c99834624baa21cb623dc0098f430d52e18bbdf694df4edd8b2").to_vec(),
        ),
        (
            vec![0x0b; 22],
            vec![],
            vec![],
            hex!("bc1342cdd75c05e8b0c3ae609ce4410684d197232875073499b30cdfe2de2853c1c1bed63d725e885e78").to_vec(),
        ),
        // The derivation of keys in threshold_schnorr::key_derivation: 64 bytes from the
        // x-coordinate of the key and a 32-byte address (here the generator of secp256k1 and
        // 0, ..., 31), with no salt and no info (computed with OpenSSL).
        (
            [&generator_x[..], &range(0, 31)].concat(),
            vec![],
            vec![],
            hex!("62cb3c023740b2d8b64f658b6c2c42fdb4f4ef159fd1e719a8e2a1e2f917722911784b5dc195b945bd106b52a922ae728c695fa26d9dccbe854f4b2c3ea1914e").to_vec(),
        ),
        // The derivation of master keys in Seal: 64 bytes from a 32-byte seed, with the index as
        // big-endian info (here 0, ..., 31 and 1, computed with OpenSSL).
        (
            range(0, 31),
            vec![],
            1u64.to_be_bytes().to_vec(),
            hex!("bd14fe4e60fcb3394c8b16cc598cefba62641a80da7efc7be8c02dfc45677a060f354a4a79d298c53aacf057adc21fabc7a1568fd3eeef79b6da04aa13e48445").to_vec(),
        ),
    ];
    for (ikm, salt, info, okm) in vectors {
        assert_eq!(hkdf(&ikm, &salt, &info, okm.len()).unwrap(), okm);
        assert_eq!(
            hkdf_reference(SHA3_256, &ikm, &salt, &info, okm.len()).unwrap(),
            okm
        );
    }
}

#[test]
fn test_hkdf_output_lengths() {
    // Up to 255 blocks, and shorter outputs are prefixes of longer ones.
    let (ikm, salt, info) = ([1, 2, 3], [4, 5, 6], [7, 8, 9]);
    let okm = hkdf(&ikm, &salt, &info, MAX_OKM_LENGTH).unwrap();
    assert_eq!(
        okm,
        hkdf_reference(SHA3_256, &ikm, &salt, &info, MAX_OKM_LENGTH).unwrap()
    );
    for length in [0, 1, 31, 32, 33, 64, 100, MAX_OKM_LENGTH - 1] {
        assert_eq!(hkdf(&ikm, &salt, &info, length).unwrap(), okm[..length]);
    }
    assert!(hkdf(&[], &[], &[], 0).unwrap().is_empty());
    // Longer outputs are rejected before anything is allocated.
    for length in [MAX_OKM_LENGTH + 1, 255 * 1000, usize::MAX] {
        assert_eq!(
            hkdf(&ikm, &salt, &info, length),
            Err(FastCryptoError::InputTooLong(MAX_OKM_LENGTH))
        );
    }
}

#[test]
fn test_hkdf_input_lengths() {
    // ikm, salt and info of every length up to two blocks, against the reference.
    let bytes = random_bytes(8, 2 * BLOCK_SIZE + 2);
    for length in 0..bytes.len() {
        let input = &bytes[..length];
        for (ikm, salt, info) in [
            (input, &[1][..], &[2][..]),
            (&[1], input, &[2]),
            (&[1], &[2], input),
        ] {
            assert_eq!(
                hkdf(ikm, salt, info, 40).unwrap(),
                hkdf_reference(SHA3_256, ikm, salt, info, 40).unwrap()
            );
        }
    }

    // All inputs are used.
    let okm = hkdf(&[1, 2, 3], &[4, 5, 6], &[7, 8, 9], 100).unwrap();
    assert_ne!(okm, hkdf(&[1, 2, 0], &[4, 5, 6], &[7, 8, 9], 100).unwrap());
    assert_ne!(okm, hkdf(&[1, 2, 3], &[4, 5, 0], &[7, 8, 9], 100).unwrap());
    assert_ne!(okm, hkdf(&[1, 2, 3], &[4, 5, 6], &[7, 8, 0], 100).unwrap());
}

#[test]
fn test_hkdf_salt() {
    // The salt is the HMAC key of the extract step: an empty salt equals zero salts of up to a
    // block, including RFC 5869's default of 32 zeros, and longer salts are replaced by their
    // SHA3-256 digest.
    let okm = |salt: &[u8]| hkdf(&[], salt, &[], 100).unwrap();
    for salt in [&[0u8][..], &[0; 10], &[0; 32], &[0; BLOCK_SIZE]] {
        assert_eq!(okm(salt), okm(&[]));
    }
    assert_ne!(okm(&[0; BLOCK_SIZE + 1]), okm(&[]));
    let salt = random_bytes(9, 200);
    assert_eq!(okm(&salt), okm(Sha3_256::digest(&salt).as_ref()));
}

#[test]
fn test_regression_of_salt_padding() {
    // When HMAC is called, salt is padded with zeros to the internal block size.
    assert_eq!(
        hkdf_wrapper::<Sha3_256>(None),
        hkdf_wrapper::<Sha3_256>(Some(&[]))
    );
    assert_eq!(
        hkdf_wrapper::<Keccak256>(None),
        hkdf_wrapper::<Keccak256>(Some(&[]))
    );
    assert_eq!(
        hkdf_wrapper::<Sha3_256>(None),
        hkdf_wrapper::<Sha3_256>(Some(&[0]))
    );
    // Sha3_256's internal block size is 136.
    assert_eq!(
        hkdf_wrapper::<Sha3_256>(None),
        hkdf_wrapper::<Sha3_256>(Some(&[0u8; 136]))
    );
    assert_ne!(
        hkdf_wrapper::<Sha3_256>(None),
        hkdf_wrapper::<Sha3_256>(Some(&[0u8; 137]))
    );
}

#[test]
fn test_hkdf_generate_from_ikm() {
    // The private key is the HKDF output of the key length.
    let (ikm, salt, info) = (random_bytes(10, 32), [3, 2, 1], *b"my_app");
    let key_pair = hkdf_generate_from_ikm::<Sha3_256, Ed25519KeyPair>(&ikm, &salt, &info).unwrap();
    assert_eq!(
        key_pair.private().as_bytes(),
        hkdf(&ikm, &salt, &info, 32).unwrap()
    );
}

//
// Seed tests
//

#[test]
fn test_seeds() {
    // Any length is accepted. The Move natives of Sui and Seal unwrap the result.
    for length in [0, 1, 31, 32, 33, 1000] {
        let bytes = random_bytes(11, length);
        assert_eq!(HmacKey::from_bytes(&bytes).unwrap().as_bytes(), bytes);
        assert_eq!(HkdfIkm::from_bytes(&bytes).unwrap().as_ref(), bytes);
    }

    // Generated seeds are the next 32 bytes of the RNG.
    let mut rng = StdRng::from_seed([11; 32]);
    let hmac_key = HmacKey::generate(&mut rng);
    let hkdf_ikm = HkdfIkm::generate(&mut rng);
    let mut expected = [0; 64];
    StdRng::from_seed([11; 32]).fill_bytes(&mut expected);
    assert_eq!(hmac_key.as_bytes(), &expected[..32]);
    assert_eq!(hkdf_ikm.as_bytes(), &expected[32..]);

    // Debug doesn't print the secret, and the secret is zeroized on drop.
    assert_eq!(format!("{hmac_key:?}"), "<elided secret for PrivateSeed>");
    assert_eq!(format!("{hkdf_ikm:?}"), "<elided secret for PrivateSeed>");
    fn zeroize_on_drop<T: ZeroizeOnDrop>() {}
    zeroize_on_drop::<HmacKey>();
    zeroize_on_drop::<HkdfIkm>();
    let mut hmac_key = hmac_key;
    hmac_key.zeroize();
    assert!(hmac_key.as_bytes().is_empty());
}

//
// Proptests
//

proptest! {
    #[test]
    fn test_hmac_proptest(key in arb_bytes(), message in arb_bytes()) {
        prop_assert_eq!(hmac(&key, &message), hmac_reference(SHA3_256, &key, &message));
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    #[test]
    fn test_hkdf_proptest(
        ikm in arb_bytes(),
        salt in arb_bytes(),
        info in arb_bytes(),
        length in arb_okm_length(),
    ) {
        let okm = hkdf(&ikm, &salt, &info, length);
        match hkdf_reference(SHA3_256, &ikm, &salt, &info, length) {
            Some(expected) => prop_assert_eq!(okm.unwrap(), expected),
            None => prop_assert_eq!(okm, Err(FastCryptoError::InputTooLong(MAX_OKM_LENGTH))),
        }
    }
}

#[test]
fn test_proptest_strategies_are_not_vacuous() {
    const SAMPLES: usize = 1000;
    let mut runner = TestRunner::deterministic();
    let check = |name: &str, hits: usize, min: usize| {
        println!("{name}: {hits}");
        assert!(hits >= min);
    };

    let bytes = samples(arb_bytes(), SAMPLES, &mut runner);
    check("padded keys", count(&bytes, |b| b.len() <= BLOCK_SIZE), 250);
    check("hashed keys", count(&bytes, |b| b.len() > BLOCK_SIZE), 500);

    let lengths = samples(arb_okm_length(), SAMPLES, &mut runner);
    check("one block", count(&lengths, |l| *l <= 32), 10);
    check(
        "more blocks",
        count(&lengths, |l| (33..=1000).contains(l)),
        400,
    );
    check("maximum", count(&lengths, |l| *l == MAX_OKM_LENGTH), 40);
    check("too long", count(&lengths, |l| *l > MAX_OKM_LENGTH), 200);
}

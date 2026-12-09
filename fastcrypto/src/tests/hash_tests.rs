// Copyright (c) 2022, Mysten Labs, Inc.
// SPDX-License-Identifier: Apache-2.0

use crate::groups::ristretto255::RistrettoPoint;
use crate::groups::HashToGroupElement;
use crate::hash::{
    Blake2b256, Digest, EllipticCurveMultisetHash, HashFunction, Keccak256, LtHashQ32, LtHashQ64,
    MultisetHash, ReverseWrapper, Sha256, Sha3_256, Sha3_512, Sha512,
};
use crate::keccak_reference::{keccak, KECCAK_PADDING, SHA3_PADDING};
use crate::serde_helpers::ToFromByteArray;
use crate::test_helpers::random_bytes;
use digest::core_api::BlockSizeUser;
use digest::OutputSizeUser;
use hex_literal::hex;
use itertools::Itertools;
use proptest::collection::vec;
use proptest::prelude::*;
use rust_secp256k1::hashes::{sha256, sha512, Hash as _};
use std::collections::HashSet;
use std::io::Write;

//
// Helper functions
//

/// What the tests check one hash function against.
struct Spec {
    /// The block size in bytes (the rate for SHA-3 and Keccak).
    block_size: usize,
    /// An independent implementation.
    oracle: fn(&[u8]) -> Vec<u8>,
    /// Known answers: (input, digest).
    vectors: &'static [(&'static [u8], &'static [u8])],
}

/// The input of the per-hash-function regression vectors.
const INPUT: [u8; 32] = hex!("301d56460954541aab6dd7ddc0dd08f8cb3ebd884784a0e797905107533cae62");

/// The two-block example messages of NIST's SHA-256 and SHA-512 examples, and the 1600-bit one of
/// its SHA-3 examples.
const NIST_448: &[u8] = b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
const NIST_896: &[u8] = b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu";
const NIST_1600: &[u8] = &[0xa3; 200];

/// The input of the hash tests of the Sui framework.
const SUI_INPUT: &[u8] = b"hello world!";

// The vectors: NIST's examples ("abc" and the two-block message for SHA-2, the empty and the
// 1600-bit message for SHA-3), Ethereum's Keccak256 of the empty input, the tests of the Sui
// framework (SUI_INPUT), and other well-known values. The digests of INPUT are regression values.
// All of them except the Keccak256 ones agree with OpenSSL.

const SHA256_SPEC: Spec = Spec {
    block_size: 64,
    oracle: |m| sha256::Hash::hash(m).to_byte_array().to_vec(),
    vectors: &[
        (
            b"",
            &hex!("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"),
        ),
        (
            b"abc",
            &hex!("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"),
        ),
        (
            NIST_448,
            &hex!("248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"),
        ),
        (
            &INPUT,
            &hex!("2196d60feda3cd3787885c10a905e11fae911c32a0eb67fd290ade5df7eab140"),
        ),
    ],
};

const SHA512_SPEC: Spec = Spec {
    block_size: 128,
    oracle: |m| sha512::Hash::hash(m).to_byte_array().to_vec(),
    vectors: &[
        (b"", &hex!("cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e")),
        (b"abc", &hex!("ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f")),
        (NIST_896, &hex!("8e959b75dae313da8cf4f72814fc143f8f7779c6eb9f7fa17299aeadb6889018501d289e4900f7e4331b99dec4b5433ac7d329eeb6dd26545e96e55b874be909")),
        (&INPUT, &hex!("cbd83ff929e1b4a72e144b5533e59edba3a90f761e188bd809f994137d67ecd8b87e4c250d461f7f4c64c22f10e9f5c598849f2685f5b828b501e38d2b252d12")),
    ],
};

const SHA3_256_SPEC: Spec = Spec {
    block_size: 136,
    oracle: |m| keccak(m, 32, SHA3_PADDING),
    vectors: &[
        (
            b"",
            &hex!("a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a"),
        ),
        (
            NIST_1600,
            &hex!("79f38adec5c20307a98ef76e8324afbfd46cfd81b22e3973c65fa1bd9de31787"),
        ),
        (
            b"abc",
            &hex!("3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532"),
        ),
        (
            &INPUT,
            &hex!("8fa965f6b63464045e1a8a80e3175fec4e5468d2904f6d7338cf83a65528a8f5"),
        ),
    ],
};

const SHA3_512_SPEC: Spec = Spec {
    block_size: 72,
    oracle: |m| keccak(m, 64, SHA3_PADDING),
    vectors: &[
        (b"", &hex!("a69f73cca23a9ac5c8b567dc185a756e97c982164fe25859e0d1dcc1475c80a615b2123af1f5f94c11e3e9402c3ac558f500199d95b6d3e301758586281dcd26")),
        (NIST_1600, &hex!("e76dfad22084a8b1467fcf2ffa58361bec7628edf5f3fdc0e4805dc48caeeca81b7c13c30adf52a3659584739a2df46be589c51ca1a4a8416df6545a1ce8ba00")),
        (b"abc", &hex!("b751850b1a57168a5693cd924b6b096e08f621827444f70d884f5d0240d2712e10e116e9192af3c91a7ec57647e3934057340b4cf408d5a56592f8274eec53f0")),
        (&INPUT, &hex!("94f0c851d61857a84bc6702a0f997250a2646e3c53951ce684977f0d626362208892e3cce36f18997888887570e5a7529ec4c420a8840567dea91fd3f36eee17")),
    ],
};

/// The original Keccak (Ethereum), not SHA3-256: only the padding differs.
const KECCAK256_SPEC: Spec = Spec {
    block_size: 136,
    oracle: |m| keccak(m, 32, KECCAK_PADDING),
    vectors: &[
        (
            b"",
            &hex!("c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"),
        ),
        (
            SUI_INPUT,
            &hex!("57caa176af1ac0433c5df30e8dabcd2ec1af1e92a26eced5f719b88458777cd6"),
        ),
        (
            b"abc",
            &hex!("4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45"),
        ),
        (
            &INPUT,
            &hex!("efecd3c9e52abd231ce0ce9548f0f9083fe040b291de26a3baa698956a847156"),
        ),
    ],
};

/// BLAKE2b with a 32-byte output, which is a parameter of the hash, so not the first half of
/// BLAKE2b-512.
const BLAKE2B256_SPEC: Spec = Spec {
    block_size: 128,
    oracle: |m| {
        blake2b_simd::Params::new()
            .hash_length(32)
            .hash(m)
            .as_bytes()
            .to_vec()
    },
    vectors: &[
        (
            SUI_INPUT,
            &hex!("4fccfb4d98d069558aa93e9565f997d81c33b080364efd586e77a433ddffc5e2"),
        ),
        (
            b"",
            &hex!("0e5751c026e543b2e8ab2eb06099daa1d1e5df47778f7787faab45cdf12fe3a8"),
        ),
        (
            b"abc",
            &hex!("bddd813c634239723171ef3fee98579b94964e3bb1cb3e427262c8c068d52319"),
        ),
        (
            &INPUT,
            &hex!("cc4e83cd4f030b0aabe27cf65a3ff92d0b5445f6466282e6b83a529b66094ebb"),
        ),
    ],
};

/// Runs `$check::<H, DIGEST_LEN>(&spec, $args...)` for every hash function.
macro_rules! for_each_hash_function {
    ($check:ident $(, $arg:expr)*) => {{
        $check::<Sha256, 32>(&SHA256_SPEC $(, $arg)*);
        $check::<Sha512, 64>(&SHA512_SPEC $(, $arg)*);
        $check::<Sha3_256, 32>(&SHA3_256_SPEC $(, $arg)*);
        $check::<Sha3_512, 64>(&SHA3_512_SPEC $(, $arg)*);
        $check::<Keccak256, 32>(&KECCAK256_SPEC $(, $arg)*);
        $check::<Blake2b256, 32>(&BLAKE2B256_SPEC $(, $arg)*);
    }};
}

fn check_known_answers<H: HashFunction<N>, const N: usize>(spec: &Spec) {
    for (input, expected) in spec.vectors {
        assert_eq!(H::digest(input).as_ref(), *expected);
        assert_eq!((spec.oracle)(input), *expected);
    }
}

fn check_sizes<H, const N: usize>(spec: &Spec)
where
    H: HashFunction<N> + ReverseWrapper,
    H::Variant: BlockSizeUser,
{
    assert_eq!(H::OUTPUT_SIZE, N);
    assert_eq!(H::digest([]).size(), N);
    // The digest length matches the output of the wrapped hash function. A mismatch would panic in
    // finalize.
    assert_eq!(H::Variant::output_size(), N);
    // The block boundaries that the other tests use are the real ones.
    assert_eq!(H::Variant::block_size(), spec.block_size);
}

/// Every length up to three blocks.
fn check_lengths<H: HashFunction<N>, const N: usize>(spec: &Spec) {
    let message = random_bytes(1, 3 * spec.block_size + 2);
    for len in 0..=message.len() {
        let m = &message[..len];
        let expected = (spec.oracle)(m);
        assert_eq!(H::digest(m).to_vec(), expected, "length {len}");
        let mut hash_function = H::new();
        hash_function.update(m);
        assert_eq!(hash_function.finalize().to_vec(), expected);
    }
}

/// `update` and [Write] split at every offset, around the block boundaries.
fn check_incremental<H: HashFunction<N> + Write, const N: usize>(spec: &Spec) {
    let b = spec.block_size;
    let message = random_bytes(2, 2 * b + 1);
    for len in [0, 1, b - 1, b, b + 1, 2 * b + 1] {
        let m = &message[..len];
        let expected = H::digest(m);
        for split in 0..=len {
            let (first, second) = m.split_at(split);
            let mut hash_function = H::default();
            hash_function.update(first);
            hash_function.update([]);
            hash_function.update(second);
            assert_eq!(hash_function.finalize(), expected);

            let mut hash_function = H::default();
            assert_eq!(hash_function.write(first).unwrap(), first.len());
            hash_function.write_all(second).unwrap();
            hash_function.flush().unwrap();
            assert_eq!(hash_function.finalize(), expected);
        }
    }

    // Sui hashes BCS values by serializing them into the hash function, in many small writes.
    let value = (message, "abc", u64::MAX);
    let mut hash_function = H::default();
    bcs::serialize_into(&mut hash_function, &value).unwrap();
    assert_eq!(
        hash_function.finalize(),
        H::digest(bcs::to_bytes(&value).unwrap())
    );
}

fn check_message<H: HashFunction<N>, const N: usize>(spec: &Spec, message: &[u8], split: usize) {
    let expected = (spec.oracle)(message);
    assert_eq!(H::digest(message).to_vec(), expected);
    let mut hash_function = H::default();
    hash_function.update(&message[..split]);
    hash_function.update(&message[split..]);
    assert_eq!(hash_function.finalize().to_vec(), expected);
}

//
// Hash function tests
//

#[test]
fn test_known_answers() {
    for_each_hash_function!(check_known_answers);
}

#[test]
fn test_sizes() {
    for_each_hash_function!(check_sizes);
}

#[test]
fn test_lengths() {
    for_each_hash_function!(check_lengths);
}

#[test]
fn test_incremental_hashing() {
    for_each_hash_function!(check_incremental);
}

#[test]
fn test_digest_iterator() {
    // The items are concatenated without separation, so only their concatenation matters.
    let expected = Sha256::digest(b"abc");
    for items in [
        vec!["abc"],
        vec!["ab", "c"],
        vec!["a", "bc"],
        vec!["", "a", "", "bc", ""],
    ] {
        assert_eq!(Sha256::digest_iterator(items.iter()), expected);
    }
    assert_eq!(
        Sha256::digest_iterator(std::iter::empty::<&[u8]>()),
        Sha256::digest(b"")
    );

    // The order matters.
    let data = [b"00", b"01", b"02"];
    let digest = Sha256::digest_iterator(data.into_iter());
    assert_eq!(digest, Sha256::digest(b"000102"));
    let reverse_digest = Sha256::digest_iterator(data.iter().rev());
    assert_eq!(reverse_digest, Sha256::digest(b"020100"));
    assert_ne!(reverse_digest, digest);
}

//
// Digest tests
//

#[test]
fn test_digest() {
    let digest = Sha256::digest(b"abc");
    let bytes = hex!("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");

    // Conversions.
    assert_eq!(digest, Digest::new(bytes));
    assert_eq!(digest.digest, bytes);
    assert_eq!(<[u8; 32]>::from(digest), bytes);
    assert_eq!(digest.as_ref(), bytes);
    assert_eq!(digest.to_vec(), bytes);
    assert_eq!(digest.size(), 32);

    // Display and Debug print padded standard Base64.
    let base64 = "ungWv48Bz+pBQUDeXa4iI7ADYaOWF3qctBD/YfIAFa0=";
    assert_eq!(digest.to_string(), base64);
    assert_eq!(format!("{digest:?}"), base64);

    // Ord and Hash follow the bytes: lexicographic, first byte first.
    let mut digests = [[1, 0], [0, 255], [0, 1], [255, 0], [0, 1]].map(Digest::<2>::new);
    digests.sort();
    assert_eq!(
        digests.map(|d| d.digest),
        [[0, 1], [0, 1], [0, 255], [1, 0], [255, 0]]
    );
    assert_eq!(digests.iter().collect::<HashSet<_>>().len(), 4);
}

#[test]
fn test_digest_serde() {
    let digest = Sha256::digest(b"abc");
    let bytes = digest.digest;

    // BCS and bincode: the bytes, no length prefix, and only exactly 32 bytes decode.
    assert_eq!(bcs::to_bytes(&digest).unwrap(), bytes);
    assert_eq!(bincode::serialize(&digest).unwrap(), bytes);
    assert_eq!(bcs::from_bytes::<Digest<32>>(&bytes).unwrap(), digest);
    assert_eq!(bincode::deserialize::<Digest<32>>(&bytes).unwrap(), digest);
    assert!(bcs::from_bytes::<Digest<32>>(&bytes[..31]).is_err());
    assert!(bcs::from_bytes::<Digest<32>>(&[&bytes[..], &[0]].concat()).is_err());
    let sha512 = Sha512::digest(b"abc");
    assert_eq!(bcs::to_bytes(&sha512).unwrap(), sha512.digest);

    // JSON: a struct with an array of exactly 32 numbers.
    let json = |bytes: &[u8]| format!("{{\"digest\":[{}]}}", bytes.iter().join(","));
    assert_eq!(serde_json::to_string(&digest).unwrap(), json(&bytes));
    assert_eq!(
        serde_json::from_str::<Digest<32>>(&json(&bytes)).unwrap(),
        digest
    );
    for wrong_length in [&bytes[..31], &[&bytes[..], &[0]].concat()] {
        assert!(serde_json::from_str::<Digest<32>>(&json(wrong_length)).is_err());
    }
    assert!(serde_json::from_str::<Digest<32>>(&format!("\"{digest}\"")).is_err());
}

//
// Multiset hash tests
//

#[test]
fn test_accumulator() {
    let mut accumulator = EllipticCurveMultisetHash::default();

    // Two different multisets should give different hashes
    accumulator.insert(b"Hello");
    let check1 = accumulator.clone();
    accumulator.insert(b"World");
    assert_ne!(check1, accumulator);
    assert_ne!(check1.digest(), accumulator.digest());

    // Test regression
    assert_eq!(
        check1.digest().as_ref(),
        hex::decode("0a8b8511c8c985a4530921933ac82b374ca5230b7e25758c43afe699eb1eec60").unwrap()
    );

    // Hashing the same elements should give the same hash
    let mut accumulator2 = EllipticCurveMultisetHash::default();
    accumulator2.insert_all([b"Hello", b"World"]);
    assert_eq!(accumulator, accumulator2);
    assert_eq!(accumulator.digest(), accumulator2.digest());

    // The order doesn't matter
    let mut accumulator3 = EllipticCurveMultisetHash::default();
    accumulator3.insert_all([b"World", b"Hello"]);
    assert_eq!(accumulator, accumulator3);

    // The union of two accumulators should be equal to if all elements were inserted into a single accumulator
    let mut accumulator3 = EllipticCurveMultisetHash::default();
    accumulator3.insert(b"World");
    accumulator3.union(&check1);
    assert_eq!(accumulator, accumulator3);

    // Adding one more element will make the hash different
    accumulator3.insert(b"!");
    assert_ne!(accumulator, accumulator3);

    // Adding the same element twice should give a different hash
    accumulator2.insert_all([b"!", b"!"]);
    assert_ne!(accumulator2, accumulator3);

    // Removing it again should make the hash equal again
    accumulator3.remove(b"!");
    assert_eq!(accumulator, accumulator3);

    // Removing all added elements will make the hash equal again
    accumulator2.remove_all([b"!", b"!"]);
    assert_eq!(accumulator, accumulator2);

    // Compare with default
    let accumulator4 = EllipticCurveMultisetHash::default();
    assert_ne!(accumulator, accumulator4);
    assert_ne!(accumulator.digest(), accumulator4.digest());
    // Test regression of default
    assert_eq!(
        accumulator4.digest().as_ref(),
        hex::decode("66687aadf862bd776c8fc18b8e9f8e20089714856ee233b3902a591d0d5f2925").unwrap()
    );
}

/// The EllipticCurveMultisetHash digest is the Sha256 hash of the bincode serialization of a
/// RistrettoPoint. This test fails if bincode stops encoding the point as its 32-byte compressed
/// form.
#[test]
fn test_accumulator_bincode_encoding() {
    let point = RistrettoPoint::hash_to_group_element(b"Hello");
    assert_eq!(bincode::serialize(&point).unwrap(), point.to_byte_array());
}

/// Sui persists the whole EllipticCurveMultisetHash, so its encoding must stay the 32-byte
/// compressed point.
#[test]
fn test_ecmh_bcs_encoding() {
    let mut accumulator = EllipticCurveMultisetHash::default();
    accumulator.insert(b"Hello");
    let bytes = bcs::to_bytes(&accumulator).unwrap();
    // The Sha256 hash of these bytes is the pinned "Hello" digest in test_accumulator.
    assert_eq!(
        bytes,
        hex::decode("e03f49c02250e13d068472592edbb9517507b99e954cfca6b79c24311fb7bf6e").unwrap()
    );
    assert_eq!(
        bcs::from_bytes::<EllipticCurveMultisetHash>(&bytes).unwrap(),
        accumulator
    );
}

#[test]
fn test_lthash() {
    let mut accumulator = LtHashQ32::default();

    // Two different multisets should give different hashes
    accumulator.insert(b"Hello");
    let check1 = accumulator.clone();
    accumulator.insert(b"World");
    assert_ne!(check1, accumulator);
    assert_ne!(check1.digest(), accumulator.digest());

    // Test regression
    assert_eq!(
        check1.digest().as_ref(),
        hex::decode("7915290fe1a84ae35d40498fa2a6ded6922a72e90b94ab8952fbf2850d7fd1d60b6e7ef53df9a081322ac9b0eed23e9aed2006eb82a0d12bf84eaccabecf26e9").unwrap()
    );
    assert_eq!(
        accumulator.digest().as_ref(),
        hex::decode("cdc5ff81cd38b60e0840c9ee8885e2b86922c48d60e8c6cf369d0ebdfcdd62d0b7a9c6bfa9faff92af3ff4beb1bd5025f89d890cf82630a5bda2e890c98880c5").unwrap()
    );

    // Hashing the same elements should give the same hash
    let mut accumulator2 = LtHashQ32::default();
    accumulator2.insert_all([b"Hello", b"World"]);
    assert_eq!(accumulator, accumulator2);
    assert_eq!(accumulator.digest(), accumulator2.digest());

    // The order doesn't matter
    let mut accumulator3 = LtHashQ32::default();
    accumulator3.insert_all([b"World", b"Hello"]);
    assert_eq!(accumulator, accumulator3);

    // The union of two accumulators should be equal to if all elements were inserted into a single accumulator
    let mut accumulator3 = LtHashQ32::default();
    accumulator3.insert(b"World");
    accumulator3.union(&check1);
    assert_eq!(accumulator, accumulator3);

    // Adding one more element will make the hash different
    accumulator3.insert(b"!");
    assert_ne!(accumulator, accumulator3);

    // Adding the same element twice should give a different hash
    accumulator2.insert_all([b"!", b"!"]);
    assert_ne!(accumulator2, accumulator3);

    // Removing it again should make the hash equal again
    accumulator3.remove(b"!");
    assert_eq!(accumulator, accumulator3);

    // Removing all added elements will make the hash equal again
    accumulator2.remove_all([b"!", b"!"]);
    assert_eq!(accumulator, accumulator2);

    // Removing all elements gives the empty hash
    accumulator2.remove_all([b"Hello", b"World"]);
    assert_eq!(accumulator2, LtHashQ32::default());

    // Compare with default
    let accumulator4 = LtHashQ32::default();
    assert_ne!(accumulator, accumulator4);
    assert_ne!(accumulator.digest(), accumulator4.digest());
    // The default digest is the Sha3_512 hash of the encoding of the zero vector
    assert_eq!(accumulator4.digest(), Sha3_512::digest([0u8; 4 * 1024]));
    // Test regression of default
    assert_eq!(
        accumulator4.digest().as_ref(),
        hex::decode("a86605e7ef28ed75ea27bc86d402c324ee7c9773a42b689f058cf850c92a3424d29a5d9a58584d18b3a116dc9bf4086227ed45e0ed9b53453ab41a699473a811").unwrap()
    );
}

#[test]
fn test_lthash_serde() {
    let mut accumulator = LtHashQ32::default();
    accumulator.insert_all([b"Hello", b"World"]);
    let bytes = bcs::to_bytes(&accumulator).unwrap();
    assert_eq!(bytes.len(), 4 * 1024);
    let deserialized: LtHashQ32 = bcs::from_bytes(&bytes).unwrap();
    assert_eq!(accumulator, deserialized);
    assert_eq!(accumulator.digest(), deserialized.digest());

    // Elements that are not reduced modulo Q are rejected
    let mut bytes = bytes;
    bytes[..4].copy_from_slice(&u32::MAX.to_le_bytes());
    assert!(bcs::from_bytes::<LtHashQ32>(&bytes).is_err());
}

#[test]
fn test_lthash64() {
    let mut accumulator = LtHashQ64::default();
    accumulator.insert(b"Hello");
    let check1 = accumulator.clone();
    accumulator.insert(b"World");
    assert_ne!(check1, accumulator);

    // Test regression
    assert_eq!(
        check1.digest().as_ref(),
        hex::decode("25b1193384dbce29418b9371a95984dd73a0b312dab7d612ca569e0561e0e7049f1e7a44b9cf7d9f04e54b486bd00cf0dfbce3060f379c049f38d6faeab2aa07").unwrap()
    );
    assert_eq!(
        accumulator.digest().as_ref(),
        hex::decode("ced0a0298d11dbe0ef4f55a670cbdd20535af09070c204b9049109ef02111d189358daa4fc8354012e0fbe88a13839653175b4ac1a81b83823f024ebad348cc0").unwrap()
    );

    // The order doesn't matter, and union and remove are consistent with insert
    let mut accumulator2 = LtHashQ64::default();
    accumulator2.insert(b"World");
    accumulator2.union(&check1);
    assert_eq!(accumulator, accumulator2);
    accumulator2.insert(b"!");
    assert_ne!(accumulator, accumulator2);
    accumulator2.remove(b"!");
    assert_eq!(accumulator, accumulator2);
    accumulator2.remove_all([b"Hello", b"World"]);
    assert_eq!(accumulator2, LtHashQ64::default());

    // The default digest is the Sha3_512 hash of the encoding of the zero vector
    let default = LtHashQ64::default();
    assert_eq!(default.digest(), Sha3_512::digest([0u8; 8 * 1024]));
    assert_eq!(
        default.digest().as_ref(),
        hex::decode("060a4295dd1db7e1969cd8d679082993917c2905a37f6d0edb8e444eb4ce20822a0719ae5105c4a7d8130c2ebb5d867f56d6080a0066ac9c7b1a0c1ba8665283").unwrap()
    );
}

#[test]
fn test_lthash64_serde() {
    let mut accumulator = LtHashQ64::default();
    accumulator.insert_all([b"Hello", b"World"]);
    let bytes = bcs::to_bytes(&accumulator).unwrap();
    assert_eq!(bytes.len(), 8 * 1024);
    let deserialized: LtHashQ64 = bcs::from_bytes(&bytes).unwrap();
    assert_eq!(accumulator, deserialized);

    // Elements that are not reduced modulo Q are rejected
    let mut bytes = bytes;
    bytes[..8].copy_from_slice(&u64::MAX.to_le_bytes());
    assert!(bcs::from_bytes::<LtHashQ64>(&bytes).is_err());
}

#[test]
fn test_accumulator_debug() {
    assert_eq!(
        format!("{:?}", EllipticCurveMultisetHash::default()),
        "Accumulator"
    );
}

//
// Proptests
//

proptest! {
    #[test]
    fn test_hash_functions_proptest(
        message in vec(any::<u8>(), 0..1000),
        split in any::<prop::sample::Index>(),
    ) {
        for_each_hash_function!(check_message, &message, split.index(message.len() + 1));
    }
}

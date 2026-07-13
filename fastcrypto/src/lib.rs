// Copyright (c) 2021, Facebook, Inc. and its affiliates
// Copyright (c) 2022, Mysten Labs, Inc.
// SPDX-License-Identifier: Apache-2.0
#![warn(
    future_incompatible,
    nonstandard_style,
    rust_2018_idioms,
    rust_2021_compatibility
)]

#[cfg(test)]
#[path = "tests/ed25519_tests.rs"]
pub mod ed25519_tests;

#[cfg(test)]
#[path = "tests/secp256k1_tests.rs"]
pub mod secp256k1_tests;

#[cfg(test)]
#[path = "tests/secp256k1_recoverable_tests.rs"]
pub mod secp256k1_recoverable_tests;

#[cfg(test)]
#[path = "tests/secp256r1_tests.rs"]
pub mod secp256r1_tests;

#[cfg(test)]
#[path = "tests/secp256r1_recoverable_tests.rs"]
pub mod secp256r1_recoverable_tests;

#[cfg(all(test, feature = "experimental"))]
#[path = "tests/secp384r1_tests.rs"]
pub mod secp384r1_tests;

#[cfg(test)]
#[path = "tests/bls12381_tests.rs"]
pub mod bls12381_tests;

#[cfg(all(test, feature = "aes"))]
#[path = "tests/aes_tests.rs"]
pub mod aes_tests;

#[cfg(test)]
#[path = "tests/hash_tests.rs"]
pub mod hash_tests;

#[cfg(test)]
#[path = "tests/hmac_tests.rs"]
pub mod hmac_tests;

#[cfg(test)]
#[path = "tests/slip10_tests.rs"]
pub mod slip10_tests;

#[cfg(test)]
#[path = "tests/encoding_tests.rs"]
pub mod encoding_tests;

#[cfg(test)]
#[path = "tests/keccak_reference.rs"]
pub mod keccak_reference;

#[cfg(test)]
#[path = "tests/ristretto255_reference.rs"]
pub mod ristretto255_reference;

#[cfg(test)]
#[path = "tests/ecvrf_reference.rs"]
pub mod ecvrf_reference;

#[cfg(test)]
#[path = "tests/ristretto255_tests.rs"]
pub mod ristretto255_tests;

#[cfg(test)]
#[path = "tests/bls12381_group_tests.rs"]
pub mod bls12381_group_tests;

#[cfg(test)]
#[path = "tests/vrf_tests.rs"]
pub mod vrf_tests;

#[cfg(test)]
#[path = "tests/signature_service_tests.rs"]
pub mod signature_service_tests;

#[cfg(test)]
#[path = "tests/test_helpers.rs"]
pub mod test_helpers;

#[cfg(test)]
#[path = "tests/utils_tests.rs"]
pub mod utils_tests;

#[cfg(test)]
#[path = "tests/secp256r1_group_tests.rs"]
pub mod secp256r1_group_tests;

#[cfg(test)]
#[path = "tests/secp256k1_group_tests.rs"]
pub mod secp256k1_group_tests;

#[cfg(test)]
#[path = "tests/merkle_tests.rs"]
pub mod merkle_tests;

#[cfg(test)]
#[path = "tests/falcon512_verify_tests.rs"]
pub mod falcon512_verify_tests;

#[cfg(all(test, feature = "falcon-sign"))]
#[path = "tests/falcon512_tests.rs"]
pub mod falcon512_tests;

#[cfg(all(test, feature = "falcon-sign"))]
#[path = "tests/falcon512_sign_tests.rs"]
pub mod falcon512_sign_tests;

pub mod traits;

#[cfg(feature = "aes")]
pub mod aes;
pub mod bls12381;
pub mod bulletproofs;
pub mod ed25519;
pub mod encoding;
pub mod error;
pub mod falcon512;
pub mod groups;
pub mod hash;
pub mod hmac;
pub mod jwt_utils;
pub mod merkle;
pub mod nitro_attestation;
pub mod nizk;
pub mod pedersen;
pub mod private_seed;
pub mod rsa;
pub mod secp256k1;
pub mod secp256r1;
pub mod serde_helpers;
pub mod signature_service;
pub mod slip10;
pub mod twisted_elgamal;
pub mod utils;
pub mod vrf;

#[cfg(feature = "experimental")]
pub mod bulletproofspp;

#[cfg(feature = "experimental")]
pub mod secp384r1;

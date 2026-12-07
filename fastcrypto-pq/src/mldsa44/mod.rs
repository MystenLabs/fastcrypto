// Copyright (c) 2022, Mysten Labs, Inc.
// SPDX-License-Identifier: Apache-2.0

//! This module contains an implementation of the [ML-DSA-44](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.204.pdf)
//! signature scheme from FIPS 204, on top of the `mysten-mldsa-native-rs` wrapper around the
//! mldsa-native C library.
//!
//! The private key is the 32-byte seed from which FIPS 204 derives the full signing key.
//! Signing is hedged (the FIPS 204 default): each signature draws fresh randomness from the
//! operating system, so two signatures over the same msg differ while both verify. The FIPS
//! 204 context string is fixed to empty.
//!
//! Signatures are therefore neither reproducible nor unique for a given key and msg, so
//! signature bytes must not be used as an identifier or a replay key.
//!
//! msgs can be signed and the signature can be verified again:
//! ```rust
//! # use fastcrypto_pq::mldsa44::*;
//! # use fastcrypto::traits::{KeyPair, Signer, VerifyingKey};
//! use rand::thread_rng;
//! let keypair = MLDSA44KeyPair::generate(&mut thread_rng());
//! let msg: &[u8] = b"Hello, Q world!";
//! let signature = keypair.sign(msg);
//! assert!(keypair.public().verify(msg, &signature).is_ok());
//! ```

use std::{
    fmt::{self, Debug},
    str::FromStr,
};

use mysten_mldsa_native_rs::mldsa44 as mldsa;
use mysten_mldsa_native_rs::{RND_LENGTH, SEED_LENGTH};
use once_cell::sync::OnceCell;
use rand::rngs::OsRng;
use rand::RngCore;
use zeroize::{ZeroizeOnDrop, Zeroizing};

use fastcrypto_derive::{SilentDebug, SilentDisplay};

use fastcrypto::error::FastCryptoError::{InvalidInput, InvalidSignature};
use fastcrypto::serde_helpers::BytesRepresentation;
use fastcrypto::{
    encoding::{Base64, Encoding},
    error::FastCryptoError,
    impl_base64_display_fmt,
    traits::{
        AllowedRng, Authenticator, EncodeDecodeBase64, InsecureDefault, KeyPair, Signer,
        SigningKey, ToFromBytes, VerifyingKey,
    },
};
use fastcrypto::{generate_bytes_representation, serialize_deserialize_with_to_from_bytes};

/// The length of a private key in bytes: the FIPS 204 seed.
pub const MLDSA44_PRIVATE_KEY_LENGTH: usize = SEED_LENGTH;

/// The length of a public key in bytes.
pub const MLDSA44_PUBLIC_KEY_LENGTH: usize = mldsa::PUBLIC_KEY_LENGTH;

/// The length of a signature in bytes.
pub const MLDSA44_SIGNATURE_LENGTH: usize = mldsa::SIGNATURE_LENGTH;

/// The key pair bytes length is the same as the private key length.
pub const MLDSA44_KEYPAIR_LENGTH: usize = MLDSA44_PRIVATE_KEY_LENGTH;

/// ML-DSA-44 public key.
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct MLDSA44PublicKey(mldsa::VerifyingKey);

/// ML-DSA-44 private key: the 32-byte FIPS 204 seed, next to a cache for the expanded
/// signing key derived from it.
#[derive(SilentDebug, SilentDisplay)]
pub struct MLDSA44PrivateKey {
    seed: mldsa::SigningKeySeed,
    signing_key: OnceCell<mldsa::SigningKey>,
}

impl MLDSA44PrivateKey {
    fn from_seed(seed: mldsa::SigningKeySeed) -> Self {
        MLDSA44PrivateKey {
            seed,
            signing_key: OnceCell::new(),
        }
    }

    /// The expanded signing key, expanding and caching it on first use.
    fn signing_key(&self) -> &mldsa::SigningKey {
        self.signing_key.get_or_init(|| self.seed.expand().0)
    }
}

impl PartialEq for MLDSA44PrivateKey {
    fn eq(&self, other: &Self) -> bool {
        self.seed == other.seed
    }
}

impl Eq for MLDSA44PrivateKey {}

impl ZeroizeOnDrop for MLDSA44PrivateKey {}

/// ML-DSA-44 key pair.
#[derive(Debug, PartialEq, Eq)]
pub struct MLDSA44KeyPair {
    public: MLDSA44PublicKey,
    private: MLDSA44PrivateKey,
}

/// ML-DSA-44 signature.
#[derive(Clone, PartialEq, Eq)]
pub struct MLDSA44Signature(mldsa::Signature);

//
// Implementation of [MLDSA44PrivateKey].
//

impl SigningKey for MLDSA44PrivateKey {
    type PubKey = MLDSA44PublicKey;
    type Sig = MLDSA44Signature;
    const LENGTH: usize = MLDSA44_PRIVATE_KEY_LENGTH;
}

impl ToFromBytes for MLDSA44PrivateKey {
    fn from_bytes(bytes: &[u8]) -> Result<Self, FastCryptoError> {
        let seed = mldsa::SigningKeySeed::from_bytes(bytes).map_err(|_| InvalidInput)?;
        Ok(MLDSA44PrivateKey::from_seed(seed))
    }
}

impl AsRef<[u8]> for MLDSA44PrivateKey {
    fn as_ref(&self) -> &[u8] {
        self.seed.as_ref()
    }
}

serialize_deserialize_with_to_from_bytes!(MLDSA44PrivateKey, MLDSA44_PRIVATE_KEY_LENGTH);

//
// Implementation of [MLDSA44KeyPair].
//

impl MLDSA44KeyPair {
    /// Build the pair with a single key expansion
    fn from_seed(seed: mldsa::SigningKeySeed) -> Self {
        let (signing_key, verifying_key) = seed.expand();
        MLDSA44KeyPair {
            public: MLDSA44PublicKey(verifying_key),
            private: MLDSA44PrivateKey {
                seed,
                signing_key: OnceCell::with_value(signing_key),
            },
        }
    }
}

/// Recovers the public key from a standalone private key by expanding its seed.
impl From<MLDSA44PrivateKey> for MLDSA44KeyPair {
    fn from(private: MLDSA44PrivateKey) -> Self {
        let public = MLDSA44PublicKey::from(&private);
        MLDSA44KeyPair { public, private }
    }
}

/// The bytes form of the keypair always only contain the private key bytes
impl ToFromBytes for MLDSA44KeyPair {
    fn from_bytes(bytes: &[u8]) -> Result<Self, FastCryptoError> {
        let seed = mldsa::SigningKeySeed::from_bytes(bytes).map_err(|_| InvalidInput)?;
        Ok(MLDSA44KeyPair::from_seed(seed))
    }
}

impl AsRef<[u8]> for MLDSA44KeyPair {
    fn as_ref(&self) -> &[u8] {
        self.private.as_ref()
    }
}

serialize_deserialize_with_to_from_bytes!(MLDSA44KeyPair, MLDSA44_KEYPAIR_LENGTH);

impl KeyPair for MLDSA44KeyPair {
    type PubKey = MLDSA44PublicKey;
    type PrivKey = MLDSA44PrivateKey;
    type Sig = MLDSA44Signature;

    fn public(&'_ self) -> &'_ Self::PubKey {
        &self.public
    }

    fn private(self) -> Self::PrivKey {
        self.private
    }

    // Not cfg-gated on copy_key; this crate always enables fastcrypto/copy_key
    fn copy(&self) -> Self {
        MLDSA44KeyPair {
            public: self.public.clone(),
            private: MLDSA44PrivateKey::from_seed(
                mldsa::SigningKeySeed::from_bytes(self.private.seed.as_ref())
                    .expect("a seed has the seed length"),
            ),
        }
    }

    fn generate<R: AllowedRng>(rng: &mut R) -> Self {
        let mut seed = Zeroizing::new([0u8; MLDSA44_PRIVATE_KEY_LENGTH]);
        rng.fill_bytes(seed.as_mut());
        MLDSA44KeyPair::from_seed(mldsa::SigningKeySeed::from(*seed))
    }
}

impl FromStr for MLDSA44KeyPair {
    type Err = FastCryptoError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::decode_base64(s)
    }
}

impl Signer<MLDSA44Signature> for MLDSA44KeyPair {
    fn sign(&self, msg: &[u8]) -> MLDSA44Signature {
        // Hedged signing, the FIPS 204 default: fresh randomness from the operating system
        // (OsRng/getrandom) for every sig.
        let mut rnd = [0u8; RND_LENGTH];
        OsRng.fill_bytes(&mut rnd);
        MLDSA44Signature(
            self.private
                .signing_key()
                .sign(msg, b"", &rnd)
                .expect("the empty context cannot exceed the length limit"),
        )
    }
}

//
// Implementation of [MLDSA44Signature].
//

serialize_deserialize_with_to_from_bytes!(MLDSA44Signature, MLDSA44_SIGNATURE_LENGTH);
generate_bytes_representation!(
    MLDSA44Signature,
    MLDSA44_SIGNATURE_LENGTH,
    MLDSA44SignatureAsBytes
);

impl Authenticator for MLDSA44Signature {
    type PubKey = MLDSA44PublicKey;
    type PrivKey = MLDSA44PrivateKey;
    const LENGTH: usize = MLDSA44_SIGNATURE_LENGTH;
}

impl ToFromBytes for MLDSA44Signature {
    fn from_bytes(bytes: &[u8]) -> Result<Self, FastCryptoError> {
        mldsa::Signature::from_bytes(bytes)
            .map(MLDSA44Signature)
            .map_err(|_| InvalidInput)
    }
}

impl AsRef<[u8]> for MLDSA44Signature {
    fn as_ref(&self) -> &[u8] {
        self.0.as_ref()
    }
}

impl_base64_display_fmt!(MLDSA44Signature);

// A derived Debug would dump all 2420 bytes; Base64 keeps assertion failures readable.
impl Debug for MLDSA44Signature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", Base64::encode(self.as_ref()))
    }
}

//
// Implementation of [MLDSA44PublicKey].
//

impl<'a> From<&'a MLDSA44PrivateKey> for MLDSA44PublicKey {
    fn from(private: &'a MLDSA44PrivateKey) -> Self {
        // The public key is a byproduct of expansion and is not cached here, so callers that
        // need it repeatedly should hold a MLDSA44KeyPair.
        let (signing_key, public) = private.seed.expand();
        let _ = private.signing_key.set(signing_key);
        MLDSA44PublicKey(public)
    }
}

impl ToFromBytes for MLDSA44PublicKey {
    fn from_bytes(bytes: &[u8]) -> Result<Self, FastCryptoError> {
        mldsa::VerifyingKey::from_bytes(bytes)
            .map(MLDSA44PublicKey)
            .map_err(|_| InvalidInput)
    }
}

/// The all-zero public key, as a placeholder only. Its t1 component is zero, so anyone can
/// forge a signature on any message under it: never use it to verify a signature.
impl InsecureDefault for MLDSA44PublicKey {
    fn insecure_default() -> Self {
        MLDSA44PublicKey::from_bytes(&[0u8; MLDSA44_PUBLIC_KEY_LENGTH]).unwrap()
    }
}

impl AsRef<[u8]> for MLDSA44PublicKey {
    fn as_ref(&self) -> &[u8] {
        self.0.as_ref()
    }
}

impl_base64_display_fmt!(MLDSA44PublicKey);

impl Debug for MLDSA44PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", Base64::encode(self.as_ref()))
    }
}

serialize_deserialize_with_to_from_bytes!(MLDSA44PublicKey, MLDSA44_PUBLIC_KEY_LENGTH);
generate_bytes_representation!(
    MLDSA44PublicKey,
    MLDSA44_PUBLIC_KEY_LENGTH,
    MLDSA44PublicKeyAsBytes
);

impl VerifyingKey for MLDSA44PublicKey {
    type PrivKey = MLDSA44PrivateKey;
    type Sig = MLDSA44Signature;
    const LENGTH: usize = MLDSA44_PUBLIC_KEY_LENGTH;

    fn verify(&self, msg: &[u8], signature: &MLDSA44Signature) -> Result<(), FastCryptoError> {
        // Every failure maps to InvalidSignature without classification
        self.0
            .verify(msg, b"", &signature.0)
            .map_err(|_| InvalidSignature)
    }
}

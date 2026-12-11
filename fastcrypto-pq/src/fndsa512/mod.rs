// Copyright (c) 2022, Mysten Labs, Inc.
// SPDX-License-Identifier: Apache-2.0

//! This module contains an implementation of FN-DSA-512, the lattice-based signature scheme NIST is
//! standardizing as FIPS 206 (formerly Falcon), on top of Thomas Pornin's
//! [`fn-dsa`](https://github.com/pornin/rust-fn-dsa) crate.
//!
//! FIPS 206 has not been published. `fn-dsa` implements its author's best guess at the draft, so
//! keys and signatures made here may not be accepted by the final standard or by later versions of
//! `fn-dsa`. The module is behind the `experimental` feature and `fn-dsa` is pinned to an exact
//! version.
//!
//! The private key is the 1,345-byte encoded signing key: f, g and F, then a 64-byte hash of the
//! public key. It is not a seed: the draft does not fix how a seed expands into a key pair, so a
//! seed would tie the key to one implementation of key generation.
//! Decoding a private key re-derives the public key and rejects a key whose stored hash does not
//! match it.
//!
//! Signing is hedged: each signature draws fresh randomness from the operating system, so two
//! signatures over the same message differ while both verify. The domain-separation context is
//! fixed to empty and messages are signed as they are, without pre-hashing.
//!
//! A signature is always 666 bytes and has one valid encoding. Signatures are still not unique for
//! a given key and message, so signature bytes must not be used as an identifier or a replay key.
//!
//! Messages can be signed and the signature can be verified again:
//! ```rust
//! # use fastcrypto_pq::fndsa512::*;
//! # use fastcrypto::traits::{KeyPair, Signer, VerifyingKey};
//! use rand::thread_rng;
//! let keypair = FNDSA512KeyPair::generate(&mut thread_rng());
//! let msg: &[u8] = b"Hello, Q world!";
//! let signature = keypair.sign(msg);
//! assert!(keypair.public().verify(msg, &signature).is_ok());
//! ```

use std::{
    cmp::Ordering,
    fmt::{self, Debug},
    hash::{Hash, Hasher},
    str::FromStr,
};

use fn_dsa::{
    hashed_vrfykey_from_signkey, hashed_vrfykey_from_vrfykey, sign_key_size, signature_size,
    vrfy_key_size, KeyPairGenerator as _, KeyPairGenerator512, SigningKey as _, SigningKey512,
    VerifyingKey as _, VerifyingKey512, DOMAIN_NONE, FN_DSA_LOGN_512, HASH_ID_RAW,
};
use rand::rngs::OsRng;
use zeroize::{ZeroizeOnDrop, Zeroizing};

use fastcrypto_derive::{SilentDebug, SilentDisplay};

use fastcrypto::error::FastCryptoError::{InvalidInput, InvalidSignature};
use fastcrypto::serde_helpers::BytesRepresentation;
use fastcrypto::{
    encoding::{Base64, Encoding},
    error::FastCryptoError,
    impl_base64_display_fmt,
    traits::{
        AllowedRng, Authenticator, EncodeDecodeBase64, KeyPair, Signer, SigningKey, ToFromBytes,
        VerifyingKey,
    },
};
use fastcrypto::{generate_bytes_representation, serialize_deserialize_with_to_from_bytes};

/// The length of a private key in bytes: the encoded signing key.
pub const FNDSA512_PRIVATE_KEY_LENGTH: usize = sign_key_size(FN_DSA_LOGN_512);

/// The length of a public key in bytes.
pub const FNDSA512_PUBLIC_KEY_LENGTH: usize = vrfy_key_size(FN_DSA_LOGN_512);

/// The length of a signature in bytes.
pub const FNDSA512_SIGNATURE_LENGTH: usize = signature_size(FN_DSA_LOGN_512);

/// The key pair bytes length is the same as the private key length.
pub const FNDSA512_KEYPAIR_LENGTH: usize = FNDSA512_PRIVATE_KEY_LENGTH;

/// FN-DSA-512 public key.
#[derive(Clone)]
pub struct FNDSA512PublicKey {
    bytes: [u8; FNDSA512_PUBLIC_KEY_LENGTH],
    /// The key decoded once, when it is parsed: every verification needs it in this form.
    key: VerifyingKey512,
}

/// FN-DSA-512 private key: the encoded signing key, validated when it is decoded.
#[derive(SilentDebug, SilentDisplay)]
pub struct FNDSA512PrivateKey(Zeroizing<[u8; FNDSA512_PRIVATE_KEY_LENGTH]>);

/// FN-DSA-512 key pair.
#[derive(Debug, PartialEq, Eq)]
pub struct FNDSA512KeyPair {
    public: FNDSA512PublicKey,
    private: FNDSA512PrivateKey,
}

/// FN-DSA-512 signature.
#[derive(Clone, PartialEq, Eq)]
pub struct FNDSA512Signature([u8; FNDSA512_SIGNATURE_LENGTH]);

/// Decodes an encoded signing key, returning the key and the public key it belongs to.
///
/// `fn-dsa` checks the encoding, that f is invertible and that the recomputed G is small. It does
/// not check the stored hash of the public key, which signing hashes into every message, so a key
/// with a wrong hash would make signatures that never verify. That check is done here.
fn decode_signing_key(bytes: &[u8]) -> Option<(SigningKey512, [u8; FNDSA512_PUBLIC_KEY_LENGTH])> {
    let key = SigningKey512::decode(bytes)?;
    let mut public = [0u8; FNDSA512_PUBLIC_KEY_LENGTH];
    key.to_verifying_key(&mut public);
    (hashed_vrfykey_from_vrfykey(&public) == hashed_vrfykey_from_signkey(bytes))
        .then_some((key, public))
}

//
// Implementation of [FNDSA512PrivateKey].
//

impl FNDSA512PrivateKey {
    /// Decodes and validates a private key, also returning its public key.
    fn decode(bytes: &[u8]) -> Result<(Self, FNDSA512PublicKey), FastCryptoError> {
        if bytes.len() != FNDSA512_PRIVATE_KEY_LENGTH {
            return Err(InvalidInput);
        }
        let (_, public) = decode_signing_key(bytes).ok_or(InvalidInput)?;
        let mut private = Zeroizing::new([0u8; FNDSA512_PRIVATE_KEY_LENGTH]);
        private.copy_from_slice(bytes);
        let public = FNDSA512PublicKey::from_bytes(&public)
            .expect("fn-dsa derives a public key that decodes");
        Ok((FNDSA512PrivateKey(private), public))
    }
}

impl PartialEq for FNDSA512PrivateKey {
    fn eq(&self, other: &Self) -> bool {
        self.0[..] == other.0[..]
    }
}

impl Eq for FNDSA512PrivateKey {}

impl ZeroizeOnDrop for FNDSA512PrivateKey {}

impl SigningKey for FNDSA512PrivateKey {
    type PubKey = FNDSA512PublicKey;
    type Sig = FNDSA512Signature;
    const LENGTH: usize = FNDSA512_PRIVATE_KEY_LENGTH;
}

impl ToFromBytes for FNDSA512PrivateKey {
    fn from_bytes(bytes: &[u8]) -> Result<Self, FastCryptoError> {
        Self::decode(bytes).map(|(private, _)| private)
    }
}

impl AsRef<[u8]> for FNDSA512PrivateKey {
    fn as_ref(&self) -> &[u8] {
        self.0.as_ref()
    }
}

serialize_deserialize_with_to_from_bytes!(FNDSA512PrivateKey, FNDSA512_PRIVATE_KEY_LENGTH);

//
// Implementation of [FNDSA512KeyPair].
//

/// Recovers the public key from a standalone private key.
impl From<FNDSA512PrivateKey> for FNDSA512KeyPair {
    fn from(private: FNDSA512PrivateKey) -> Self {
        let public = FNDSA512PublicKey::from(&private);
        FNDSA512KeyPair { public, private }
    }
}

/// The bytes form of the key pair only contains the private key bytes.
impl ToFromBytes for FNDSA512KeyPair {
    fn from_bytes(bytes: &[u8]) -> Result<Self, FastCryptoError> {
        let (private, public) = FNDSA512PrivateKey::decode(bytes)?;
        Ok(FNDSA512KeyPair { public, private })
    }
}

impl AsRef<[u8]> for FNDSA512KeyPair {
    fn as_ref(&self) -> &[u8] {
        self.private.as_ref()
    }
}

serialize_deserialize_with_to_from_bytes!(FNDSA512KeyPair, FNDSA512_KEYPAIR_LENGTH);

impl KeyPair for FNDSA512KeyPair {
    type PubKey = FNDSA512PublicKey;
    type PrivKey = FNDSA512PrivateKey;
    type Sig = FNDSA512Signature;

    fn public(&'_ self) -> &'_ Self::PubKey {
        &self.public
    }

    fn private(self) -> Self::PrivKey {
        self.private
    }

    // Not cfg-gated on copy_key; this crate always enables fastcrypto/copy_key
    fn copy(&self) -> Self {
        FNDSA512KeyPair {
            public: self.public.clone(),
            private: FNDSA512PrivateKey(self.private.0.clone()),
        }
    }

    fn generate<R: AllowedRng>(rng: &mut R) -> Self {
        let mut private = Zeroizing::new([0u8; FNDSA512_PRIVATE_KEY_LENGTH]);
        let mut public = [0u8; FNDSA512_PUBLIC_KEY_LENGTH];
        KeyPairGenerator512::default().keygen(FN_DSA_LOGN_512, rng, private.as_mut(), &mut public);
        FNDSA512KeyPair {
            public: FNDSA512PublicKey::from_bytes(&public)
                .expect("fn-dsa generates a public key that decodes"),
            private: FNDSA512PrivateKey(private),
        }
    }
}

impl FromStr for FNDSA512KeyPair {
    type Err = FastCryptoError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::decode_base64(s)
    }
}

impl Signer<FNDSA512Signature> for FNDSA512KeyPair {
    fn sign(&self, msg: &[u8]) -> FNDSA512Signature {
        // fn-dsa signs through `&mut self`, using about 60 kB of buffers inside the decoded key, so
        // the key is decoded for each signature rather than cached.
        let mut key = SigningKey512::decode(self.private.as_ref())
            .expect("the private key was validated when it was decoded");
        let mut signature = [0u8; FNDSA512_SIGNATURE_LENGTH];
        // Hedged signing: fn-dsa mixes fresh OS randomness into each signature.
        key.sign(&mut OsRng, &DOMAIN_NONE, &HASH_ID_RAW, msg, &mut signature)
            .expect("fn-dsa only fails to sign with an invalid key");
        FNDSA512Signature(signature)
    }
}

//
// Implementation of [FNDSA512Signature].
//

serialize_deserialize_with_to_from_bytes!(FNDSA512Signature, FNDSA512_SIGNATURE_LENGTH);
generate_bytes_representation!(
    FNDSA512Signature,
    FNDSA512_SIGNATURE_LENGTH,
    FNDSA512SignatureAsBytes
);

impl Authenticator for FNDSA512Signature {
    type PubKey = FNDSA512PublicKey;
    type PrivKey = FNDSA512PrivateKey;
    const LENGTH: usize = FNDSA512_SIGNATURE_LENGTH;
}

/// Accepts any bytes of the right length: the encoding is checked by verify.
impl ToFromBytes for FNDSA512Signature {
    fn from_bytes(bytes: &[u8]) -> Result<Self, FastCryptoError> {
        bytes
            .try_into()
            .map(FNDSA512Signature)
            .map_err(|_| InvalidInput)
    }
}

impl AsRef<[u8]> for FNDSA512Signature {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl_base64_display_fmt!(FNDSA512Signature);

impl Debug for FNDSA512Signature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", Base64::encode(self.as_ref()))
    }
}

//
// Implementation of [FNDSA512PublicKey].
//

impl<'a> From<&'a FNDSA512PrivateKey> for FNDSA512PublicKey {
    fn from(private: &'a FNDSA512PrivateKey) -> Self {
        let (_, public) = decode_signing_key(private.as_ref())
            .expect("the private key was validated when it was decoded");
        FNDSA512PublicKey::from_bytes(&public).expect("fn-dsa derives a public key that decodes")
    }
}

/// Rejects bytes that are not a public key: a wrong header, or a coefficient that is not reduced
/// modulo q.
impl ToFromBytes for FNDSA512PublicKey {
    fn from_bytes(bytes: &[u8]) -> Result<Self, FastCryptoError> {
        let bytes: [u8; FNDSA512_PUBLIC_KEY_LENGTH] = bytes.try_into().map_err(|_| InvalidInput)?;
        let key = VerifyingKey512::decode(&bytes).ok_or(InvalidInput)?;
        Ok(FNDSA512PublicKey { bytes, key })
    }
}

impl AsRef<[u8]> for FNDSA512PublicKey {
    fn as_ref(&self) -> &[u8] {
        &self.bytes
    }
}

impl PartialEq for FNDSA512PublicKey {
    fn eq(&self, other: &Self) -> bool {
        self.bytes == other.bytes
    }
}

impl Eq for FNDSA512PublicKey {}

impl Hash for FNDSA512PublicKey {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.bytes.hash(state);
    }
}

impl PartialOrd for FNDSA512PublicKey {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for FNDSA512PublicKey {
    fn cmp(&self, other: &Self) -> Ordering {
        self.bytes.cmp(&other.bytes)
    }
}

impl_base64_display_fmt!(FNDSA512PublicKey);

impl Debug for FNDSA512PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", Base64::encode(self.as_ref()))
    }
}

serialize_deserialize_with_to_from_bytes!(FNDSA512PublicKey, FNDSA512_PUBLIC_KEY_LENGTH);
generate_bytes_representation!(
    FNDSA512PublicKey,
    FNDSA512_PUBLIC_KEY_LENGTH,
    FNDSA512PublicKeyAsBytes
);

impl VerifyingKey for FNDSA512PublicKey {
    type PrivKey = FNDSA512PrivateKey;
    type Sig = FNDSA512Signature;
    const LENGTH: usize = FNDSA512_PUBLIC_KEY_LENGTH;

    fn verify(&self, msg: &[u8], signature: &FNDSA512Signature) -> Result<(), FastCryptoError> {
        // fn-dsa rejects any signature that is not the canonical encoding of a valid one.
        if self
            .key
            .verify(&signature.0, &DOMAIN_NONE, &HASH_ID_RAW, msg)
        {
            Ok(())
        } else {
            Err(InvalidSignature)
        }
    }
}

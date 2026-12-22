// Copyright (c) 2022, Mysten Labs, Inc.
// SPDX-License-Identifier: Apache-2.0

//! This module wraps version 0.4.0 of Thomas Pornin's
//! [`fn-dsa`](https://github.com/pornin/rust-fn-dsa) crates, which implement FN-DSA-512 (formerly
//! Falcon), the lattice-based signature scheme NIST is standardizing as FIPS 206.
//!
//! This is a custom scheme. It is not compatible with any other FN-DSA or Falcon scheme, or with the
//! final standard. To make that explicit, every signature is bound to the domain separation tag
//! [FNDSA512_DST], so signatures made here don't verify as plain FN-DSA signatures, or the other way
//! around.
//!
//! Private keys are trusted to come from key generation, so private keys must not be taken from
//! untrusted sources.
//!
//! Signing is hedged: each signature draws fresh randomness from the operating system, so two
//! signatures over the same message differ while both verify.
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
    ops::Range,
    str::FromStr,
    sync::{Mutex, MutexGuard},
};

use fn_dsa_comm::{
    hashed_vrfykey_from_signkey, hashed_vrfykey_from_vrfykey, sign_key_size, signature_size,
    vrfy_key_size, DomainContext, FN_DSA_LOGN_512, HASH_ID_RAW,
};
use fn_dsa_kgen::{KeyPairGenerator as _, KeyPairGenerator512};
use fn_dsa_sign::{SigningKey as _, SigningKey512};
use fn_dsa_vrfy::{VerifyingKey as _, VerifyingKey512};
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

/// The domain separation tag, used as the context string of FN-DSA.
pub const FNDSA512_DST: &[u8] = b"SUI_FNDSA512_V1";

const CONTEXT: DomainContext<'static> = DomainContext(FNDSA512_DST);

/// Where the coefficients of F are in an encoded private key.
const BIG_F: Range<usize> = 769..1281;

/// FN-DSA-512 public key.
#[derive(Clone)]
pub struct FNDSA512PublicKey {
    bytes: [u8; FNDSA512_PUBLIC_KEY_LENGTH],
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

/// Signs like an [FNDSA512KeyPair], but keeps the decoded private key between signatures, which saves
/// ~25% of signing time. Use it to sign many messages with one key.
///
/// Threads can share a signer without waiting for each other. Each signature that is made at the same
/// time needs its own decoded key of 59 kB, and the signer keeps these until it is dropped.
#[derive(SilentDebug, SilentDisplay)]
pub struct FNDSA512PooledSigner {
    key_pair: FNDSA512KeyPair,
    /// The decoded keys that are not in use.
    pub(crate) pool: Mutex<Vec<Box<SigningKey512>>>,
}

/// FN-DSA-512 signature.
#[derive(Clone, PartialEq, Eq)]
pub struct FNDSA512Signature([u8; FNDSA512_SIGNATURE_LENGTH]);

//
// Implementation of [FNDSA512PrivateKey].
//

/// Derives the public key from an encoded private key. Returns None if `fn-dsa` rejects the key or if
/// the stored hash of the public key is wrong. An F that is all zeros is not rejected here.
fn derive_public_key(private: &[u8]) -> Option<FNDSA512PublicKey> {
    let mut public = [0u8; FNDSA512_PUBLIC_KEY_LENGTH];
    SigningKey512::decode(private)?.to_verifying_key(&mut public);
    if hashed_vrfykey_from_vrfykey(&public) != hashed_vrfykey_from_signkey(private) {
        return None;
    }
    FNDSA512PublicKey::from_bytes(&public).ok()
}

impl FNDSA512PrivateKey {
    fn decode(&self) -> SigningKey512 {
        // TODO: fn-dsa wipes the decoded key when it is dropped, but decoding moves the bytes, which
        // leaves a copy on the stack. It does not wipe the seeds of key generation and signing either, or
        // the hash states computed from secrets. This should be fixed in fn-dsa.
        SigningKey512::decode(self.as_ref())
            .expect("the private key was validated when it was decoded")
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

/// A private key is 1,345 bytes:
///
/// - Byte 0: the header 0x59, which is 0x50 plus log2 of the degree 512.
/// - Bytes 1 to 384: the 512 coefficients of the polynomial f, at 6 bits each.
/// - Bytes 385 to 768: the coefficients of g, at 6 bits each.
/// - Bytes 769 to 1280: the coefficients of F, at 8 bits each.
/// - Bytes 1281 to 1344: the first 64 bytes of SHAKE256 of the encoded public key.
///
/// The coefficients are in two's complement, where -32 for f and g and -128 for F are not allowed.
/// Those of f and g are packed in little-endian order: every 3 bytes are a little-endian integer that
/// holds 4 coefficients, the first one in its lowest bits. The fourth polynomial of the key, G, is not
/// stored, as it can be computed from the others.
///
/// A public key has more than one valid private key: adding a small multiple of f to F gives another
/// one. So private key bytes must not be used to identify a key.
impl ToFromBytes for FNDSA512PrivateKey {
    fn from_bytes(bytes: &[u8]) -> Result<Self, FastCryptoError> {
        if bytes.len() != FNDSA512_PRIVATE_KEY_LENGTH {
            return Err(InvalidInput);
        }

        // Reject an F (in constant time) that is all zeros since that's never a valid signing key.
        let big_f = bytes.get(BIG_F).ok_or(InvalidInput)?;
        if big_f.iter().fold(0, |acc, byte| acc | byte) == 0 {
            return Err(InvalidInput);
        }

        // [FNDSA512PublicKey::from] and [FNDSA512KeyPair::from] can't fail, so an invalid key must be
        // rejected here.
        derive_public_key(bytes).ok_or(InvalidInput)?;

        let mut private = Zeroizing::new([0u8; FNDSA512_PRIVATE_KEY_LENGTH]);
        private.copy_from_slice(bytes);
        Ok(FNDSA512PrivateKey(private))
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
        FNDSA512PrivateKey::from_bytes(bytes).map(Into::into)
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

/// Signs with a decoded key. It is mutable, because it holds the buffers that signing uses.
fn sign_with(key: &mut SigningKey512, msg: &[u8]) -> FNDSA512Signature {
    let mut signature = [0u8; FNDSA512_SIGNATURE_LENGTH];
    key.sign(&mut OsRng, &CONTEXT, &HASH_ID_RAW, msg, &mut signature)
        .expect("fn-dsa only fails to sign with an invalid key");
    FNDSA512Signature(signature)
}

/// Decodes the private key for each signature. To sign many messages, use [FNDSA512PooledSigner].
impl Signer<FNDSA512Signature> for FNDSA512KeyPair {
    fn sign(&self, msg: &[u8]) -> FNDSA512Signature {
        sign_with(&mut self.private.decode(), msg)
    }
}

//
// Implementation of [FNDSA512PooledSigner].
//

impl From<FNDSA512KeyPair> for FNDSA512PooledSigner {
    fn from(key_pair: FNDSA512KeyPair) -> Self {
        FNDSA512PooledSigner {
            key_pair,
            pool: Mutex::default(),
        }
    }
}

impl ZeroizeOnDrop for FNDSA512PooledSigner {}

impl FNDSA512PooledSigner {
    /// Get the public key.
    pub fn public(&self) -> &FNDSA512PublicKey {
        self.key_pair.public()
    }

    fn pool(&self) -> MutexGuard<'_, Vec<Box<SigningKey512>>> {
        self.pool
            .lock()
            .expect("nothing panics while it holds the lock")
    }
}

impl Signer<FNDSA512Signature> for FNDSA512PooledSigner {
    fn sign(&self, msg: &[u8]) -> FNDSA512Signature {
        // This is a statement of its own, so that the lock is released before decoding and signing.
        let unused = self.pool().pop();
        let mut key = unused.unwrap_or_else(|| Box::new(self.key_pair.private.decode()));
        let signature = sign_with(&mut key, msg);
        self.pool().push(key);
        signature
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

/// A signature is 666 bytes:
///
/// - Byte 0: the header 0x39, which is 0x30 plus log2 of the degree 512.
/// - Bytes 1 to 40: the random nonce that is hashed with the message.
/// - Bytes 41 to 665: the 512 coefficients of the polynomial s2, compressed, and then zero bits.
///
/// The coefficients are between -840 and 840. To compress a coefficient c, write its absolute value as
/// 128 * q + r with r < 128. The compressed form is these bits, in this order:
///
/// - 1 bit: the sign, which is 1 if c is negative.
/// - 7 bits: r, from its least significant bit.
/// - q + 1 bits: q zeros and then a one.
///
/// The bits fill each byte from its least significant bit.
///
/// Any slice of the right length is accepted here. The encoding is checked by verify.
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
        derive_public_key(private.as_ref())
            .expect("the private key was validated when it was decoded")
    }
}

/// A public key is 897 bytes:
///
/// - Byte 0: the header 0x09, which is log2 of the degree 512.
/// - Bytes 1 to 896: the 512 coefficients of the polynomial h = g/f modulo q = 12289, in NTT form, at
///   14 bits each.
///
/// The coefficients are packed in little-endian order: every 7 bytes are a little-endian integer that
/// holds 4 coefficients, the first one in its lowest bits. They must be less than q.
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
        if self.key.verify(&signature.0, &CONTEXT, &HASH_ID_RAW, msg) {
            Ok(())
        } else {
            Err(InvalidSignature)
        }
    }
}

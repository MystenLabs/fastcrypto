// Copyright (c) 2022, Mysten Labs, Inc.
// SPDX-License-Identifier: Apache-2.0

//! This module contains an implementation of the [ECDSA signature scheme](https://en.wikipedia.org/wiki/Elliptic_Curve_Digital_Signature_Algorithm)
//! over the [secp521r1 (NIST P-521) curve](https://www.secg.org/sec2-v2.pdf) with SHA-512, as in
//! [FIPS 186-5](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.186-5.pdf), on top of
//! [aws-lc-rs](https://docs.rs/aws-lc-rs), the Rust API of the AWS-LC C library. It is only built
//! with the `secp521r1` feature, since it compiles AWS-LC, a C library, with a C compiler. aws-lc-rs
//! signs with a random nonce, so signatures are not deterministic.
//!
//! Public keys are only accepted in the SEC1 compressed encoding, so each key has a single encoding
//! and a single Sui address. Signing always gives a low s and [VerifyingKey::verify] rejects a high
//! s, so each signature has a single encoding that verifies. Standard ECDSA does not require a low
//! s, so signatures from other signers, such as HSMs, can be verified with
//! [Secp521r1PublicKey::verify_also_high_s].
//!
//! Messages can be signed and the signature can be verified again:
//! ```rust
//! # use fastcrypto::secp521r1::*;
//! # use fastcrypto::traits::{KeyPair, Signer, VerifyingKey};
//! use rand::thread_rng;
//! let kp = Secp521r1KeyPair::generate(&mut thread_rng());
//! let message: &[u8] = b"Hello, world!";
//! let signature = kp.sign(message);
//! assert!(kp.public().verify(message, &signature).is_ok());
//! ```

use crate::error::FastCryptoError::{InputLengthWrong, InvalidInput, InvalidSignature};
use crate::serde_helpers::BytesRepresentation;
use crate::{
    encoding::{Base64, Encoding},
    error::FastCryptoError,
    generate_bytes_representation, impl_base64_display_fmt,
    serialize_deserialize_with_to_from_bytes,
    traits::{
        AllowedRng, Authenticator, EncodeDecodeBase64, KeyPair, Signer, SigningKey, ToFromBytes,
        VerifyingKey,
    },
};
use aws_lc_rs::encoding::{AsBigEndian, EcPublicKeyCompressedBin};
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{
    EcdsaKeyPair, KeyPair as _, UnparsedPublicKey, ECDSA_P521_SHA512_FIXED,
    ECDSA_P521_SHA512_FIXED_SIGNING,
};
use fastcrypto_derive::{SilentDebug, SilentDisplay};
use hex_literal::hex;
use std::fmt::{self, Debug};
use std::iter;
use std::str::FromStr;
use zeroize::Zeroizing;

/// The length of a public key in bytes.
pub const SECP521R1_PUBLIC_KEY_LENGTH: usize = 67;

/// The length of a private key in bytes.
pub const SECP521R1_PRIVATE_KEY_LENGTH: usize = 66;

/// The length of a signature in bytes.
pub const SECP521R1_SIGNATURE_LENGTH: usize = 132;

/// The key pair bytes length is the same as the private key length. This enforces deserialization
/// to always derive the public key from the private key.
pub const SECP521R1_KEYPAIR_LENGTH: usize = SECP521R1_PRIVATE_KEY_LENGTH;

/// The length of a scalar: a private key, r or s.
const SCALAR_LENGTH: usize = SECP521R1_PRIVATE_KEY_LENGTH;

/// The order n of the group, big-endian.
const GROUP_ORDER: [u8; SCALAR_LENGTH] = hex!("01fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffa51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e91386409");

/// floor(n / 2), big-endian. A signature has a low s if s <= floor(n / 2).
const HALF_GROUP_ORDER: [u8; SCALAR_LENGTH] = hex!("00fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffd28c343c1df97cb35bfe600a47b84d2e81ddae4dc44ce23d75db7db8f489c3204");

/// The RFC 5915 ECPrivateKey encoding of a private key, in which aws-lc-rs takes a private key
/// without its public key, is these bytes around the 66-byte key. In DER:
/// SEQUENCE { INTEGER 1, OCTET STRING key, [0] { OID secp521r1 (1.3.132.0.35) } }.
const PRIVATE_KEY_DER_PREFIX: [u8; 7] = [0x30, 0x50, 0x02, 0x01, 0x01, 0x04, 0x42];
const PRIVATE_KEY_DER_SUFFIX: [u8; 9] = [0xa0, 0x07, 0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x23];

/// Secp521r1 public key.
///
/// Encoded as 67 bytes in the SEC1 compressed format,
/// [SEC1, sec. 2.3.3](https://www.secg.org/sec1-v2.pdf): a tag byte, `0x02` if the y-coordinate is
/// even and `0x03` if it is odd, followed by the x-coordinate as 66 big-endian bytes. This is the
/// only accepted encoding: decoding rejects the uncompressed and hybrid formats, X.509, the
/// identity, x-coordinates that are not reduced modulo the field modulus and points not on the
/// curve.
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Secp521r1PublicKey([u8; SECP521R1_PUBLIC_KEY_LENGTH]);

/// Secp521r1 private key.
///
/// Encoded as the secret scalar in 66 big-endian bytes,
/// [SEC1, sec. 2.3.7](https://www.secg.org/sec1-v2.pdf). Decoding rejects other lengths, zero and
/// values not smaller than the group order.
#[derive(SilentDebug, SilentDisplay)]
pub struct Secp521r1PrivateKey {
    key_pair: EcdsaKeyPair,
    bytes: Zeroizing<[u8; SECP521R1_PRIVATE_KEY_LENGTH]>,
}

/// Secp521r1 ECDSA signature.
///
/// Encoded as 132 bytes: r followed by s, each as 66 big-endian bytes. This is the fixed-size
/// format of [IEEE 1363](https://standards.ieee.org/ieee/1363/2049/), not ASN.1 DER. Decoding
/// rejects r or s that are zero or not smaller than the group order.
/// Signing always produces a signature with a low s (s <= n / 2) and [VerifyingKey::verify] rejects
/// signatures with a high s, so for each signature there is only one encoding that verifies.
#[derive(Clone, PartialEq, Eq)]
pub struct Secp521r1Signature([u8; SECP521R1_SIGNATURE_LENGTH]);

/// Secp521r1 public/private key pair.
///
/// Encoded as its private key only, see [Secp521r1PrivateKey].
#[derive(Debug, PartialEq, Eq)]
pub struct Secp521r1KeyPair {
    public: Secp521r1PublicKey,
    secret: Secp521r1PrivateKey,
}

/// Whether big-endian bytes are an integer in [1, n - 1], as private keys, r and s must be.
fn is_valid_scalar(bytes: &[u8]) -> bool {
    bytes.iter().any(|b| *b != 0) && bytes < &GROUP_ORDER[..]
}

/// Whether the s of a signature r || s is high, that is, greater than n / 2.
fn has_high_s(signature: &[u8; SECP521R1_SIGNATURE_LENGTH]) -> bool {
    signature[SCALAR_LENGTH..] > HALF_GROUP_ORDER[..]
}

//
// Implementation of [Secp521r1PublicKey].
//

impl ToFromBytes for Secp521r1PublicKey {
    fn from_bytes(bytes: &[u8]) -> Result<Self, FastCryptoError> {
        // aws-lc-rs also accepts the uncompressed and hybrid encodings and X.509, so only 67 bytes
        // with a compressed tag are passed to it. It rejects an x-coordinate that is not reduced
        // modulo p or not on the curve.
        let bytes: [u8; SECP521R1_PUBLIC_KEY_LENGTH] =
            bytes.try_into().map_err(|_| InvalidInput)?;
        if !matches!(bytes[0], 0x02 | 0x03) {
            return Err(InvalidInput);
        }
        UnparsedPublicKey::new(&ECDSA_P521_SHA512_FIXED, bytes)
            .parse()
            .map_err(|_| InvalidInput)?;
        Ok(Secp521r1PublicKey(bytes))
    }
}

impl AsRef<[u8]> for Secp521r1PublicKey {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl<'a> From<&'a Secp521r1PrivateKey> for Secp521r1PublicKey {
    fn from(secret: &'a Secp521r1PrivateKey) -> Self {
        let compressed: EcPublicKeyCompressedBin<'_> = secret
            .key_pair
            .public_key()
            .as_be_bytes()
            .expect("a public key has a compressed encoding");
        Secp521r1PublicKey(
            compressed
                .as_ref()
                .try_into()
                .expect("a compressed encoding has 67 bytes"),
        )
    }
}

impl Secp521r1PublicKey {
    /// Verify an ECDSA signature on the SHA-512 hash of the message, accepting both a low and a
    /// high s, as in [FIPS 186-5](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.186-5.pdf).
    /// Use this for signatures made by standard ECDSA signers, such as HSMs, cloud KMS or
    /// WebCrypto, which give a high s about half the time.
    ///
    /// Anyone can turn a valid signature into a second valid one by replacing s with n - s, so do
    /// not use this where the signature bytes must be unique, such as Sui transactions. There, use
    /// [VerifyingKey::verify].
    pub fn verify_also_high_s(
        &self,
        msg: &[u8],
        signature: &Secp521r1Signature,
    ) -> Result<(), FastCryptoError> {
        UnparsedPublicKey::new(&ECDSA_P521_SHA512_FIXED, &self.0)
            .verify(msg, &signature.0)
            .map_err(|_| InvalidSignature)
    }
}

impl VerifyingKey for Secp521r1PublicKey {
    type PrivKey = Secp521r1PrivateKey;
    type Sig = Secp521r1Signature;
    const LENGTH: usize = SECP521R1_PUBLIC_KEY_LENGTH;

    /// Verify an ECDSA signature on the SHA-512 hash of the message. Signatures with a high s are
    /// rejected, so each signature has a single encoding that verifies. To also accept a high s, use
    /// [Secp521r1PublicKey::verify_also_high_s].
    fn verify(&self, msg: &[u8], signature: &Secp521r1Signature) -> Result<(), FastCryptoError> {
        if has_high_s(&signature.0) {
            return Err(InvalidSignature);
        }
        self.verify_also_high_s(msg, signature)
    }
}

impl Debug for Secp521r1PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", Base64::encode(self.as_ref()))
    }
}

impl_base64_display_fmt!(Secp521r1PublicKey);

serialize_deserialize_with_to_from_bytes!(Secp521r1PublicKey, SECP521R1_PUBLIC_KEY_LENGTH);
generate_bytes_representation!(
    Secp521r1PublicKey,
    SECP521R1_PUBLIC_KEY_LENGTH,
    Secp521r1PublicKeyAsBytes
);

//
// Implementation of [Secp521r1PrivateKey].
//

impl ToFromBytes for Secp521r1PrivateKey {
    fn from_bytes(bytes: &[u8]) -> Result<Self, FastCryptoError> {
        // aws-lc-rs also accepts shorter keys in the DER encoding, so the length is checked here.
        // It rejects zero and values not smaller than n, and derives the public key.
        if bytes.len() != SECP521R1_PRIVATE_KEY_LENGTH {
            return Err(InputLengthWrong(SECP521R1_PRIVATE_KEY_LENGTH));
        }
        let mut key = Zeroizing::new([0; SECP521R1_PRIVATE_KEY_LENGTH]);
        key.copy_from_slice(bytes);
        let der = Zeroizing::new(
            [
                &PRIVATE_KEY_DER_PREFIX[..],
                &key[..],
                &PRIVATE_KEY_DER_SUFFIX,
            ]
            .concat(),
        );
        let key_pair = EcdsaKeyPair::from_private_key_der(&ECDSA_P521_SHA512_FIXED_SIGNING, &der)
            .map_err(|_| InvalidInput)?;
        Ok(Secp521r1PrivateKey {
            key_pair,
            bytes: key,
        })
    }
}

impl AsRef<[u8]> for Secp521r1PrivateKey {
    fn as_ref(&self) -> &[u8] {
        self.bytes.as_ref()
    }
}

impl PartialEq for Secp521r1PrivateKey {
    fn eq(&self, other: &Self) -> bool {
        self.bytes == other.bytes
    }
}

impl Eq for Secp521r1PrivateKey {}

impl SigningKey for Secp521r1PrivateKey {
    type PubKey = Secp521r1PublicKey;
    type Sig = Secp521r1Signature;
    const LENGTH: usize = SECP521R1_PRIVATE_KEY_LENGTH;
}

// Zeroizing zeroizes the bytes, and AWS-LC zeroizes its copy of the key when it frees it.
impl zeroize::ZeroizeOnDrop for Secp521r1PrivateKey {}

serialize_deserialize_with_to_from_bytes!(Secp521r1PrivateKey, SECP521R1_PRIVATE_KEY_LENGTH);

//
// Implementation of [Secp521r1Signature].
//

impl ToFromBytes for Secp521r1Signature {
    fn from_bytes(bytes: &[u8]) -> Result<Self, FastCryptoError> {
        let bytes: [u8; SECP521R1_SIGNATURE_LENGTH] = bytes
            .try_into()
            .map_err(|_| InputLengthWrong(SECP521R1_SIGNATURE_LENGTH))?;
        let (r, s) = bytes.split_at(SCALAR_LENGTH);
        if !is_valid_scalar(r) || !is_valid_scalar(s) {
            return Err(InvalidInput);
        }
        Ok(Secp521r1Signature(bytes))
    }
}

impl AsRef<[u8]> for Secp521r1Signature {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl Authenticator for Secp521r1Signature {
    type PubKey = Secp521r1PublicKey;
    type PrivKey = Secp521r1PrivateKey;
    const LENGTH: usize = SECP521R1_SIGNATURE_LENGTH;
}

impl Debug for Secp521r1Signature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", Base64::encode(self.as_ref()))
    }
}

impl_base64_display_fmt!(Secp521r1Signature);

serialize_deserialize_with_to_from_bytes!(Secp521r1Signature, SECP521R1_SIGNATURE_LENGTH);
generate_bytes_representation!(
    Secp521r1Signature,
    SECP521R1_SIGNATURE_LENGTH,
    Secp521r1SignatureAsBytes
);

//
// Implementation of [Secp521r1KeyPair].
//

impl From<Secp521r1PrivateKey> for Secp521r1KeyPair {
    fn from(secret: Secp521r1PrivateKey) -> Self {
        let public = Secp521r1PublicKey::from(&secret);
        Secp521r1KeyPair { public, secret }
    }
}

/// The bytes form of the key pair only contains the private key bytes.
impl ToFromBytes for Secp521r1KeyPair {
    fn from_bytes(bytes: &[u8]) -> Result<Self, FastCryptoError> {
        Secp521r1PrivateKey::from_bytes(bytes).map(Secp521r1KeyPair::from)
    }
}

impl AsRef<[u8]> for Secp521r1KeyPair {
    fn as_ref(&self) -> &[u8] {
        self.secret.as_ref()
    }
}

serialize_deserialize_with_to_from_bytes!(Secp521r1KeyPair, SECP521R1_KEYPAIR_LENGTH);

impl KeyPair for Secp521r1KeyPair {
    type PubKey = Secp521r1PublicKey;
    type PrivKey = Secp521r1PrivateKey;
    type Sig = Secp521r1Signature;

    fn public(&'_ self) -> &'_ Self::PubKey {
        &self.public
    }

    fn private(self) -> Self::PrivKey {
        self.secret
    }

    #[cfg(feature = "copy_key")]
    fn copy(&self) -> Self {
        Secp521r1KeyPair::from_bytes(self.as_ref()).expect("the key was decoded before")
    }

    /// Generate a private key uniformly in [1, n - 1] from the given randomness: 521 random bits,
    /// retried until they are in that range. n is close to 2^521, so a retry has a negligible
    /// probability.
    fn generate<R: AllowedRng>(rng: &mut R) -> Self {
        iter::repeat_with(|| {
            let mut bytes = Zeroizing::new([0; SECP521R1_PRIVATE_KEY_LENGTH]);
            rng.fill_bytes(bytes.as_mut());
            bytes[0] &= 1;
            Secp521r1PrivateKey::from_bytes(bytes.as_ref()).ok()
        })
        .flatten()
        .next()
        .expect("there are infinitely many candidates")
        .into()
    }
}

impl FromStr for Secp521r1KeyPair {
    type Err = FastCryptoError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::decode_base64(s)
    }
}

impl Signer<Secp521r1Signature> for Secp521r1KeyPair {
    /// Sign the SHA-512 hash of the message with a random nonce. The signature has a low s.
    fn sign(&self, msg: &[u8]) -> Secp521r1Signature {
        // aws-lc-rs ignores the random generator it is given and uses its own.
        let signature = self
            .secret
            .key_pair
            .sign(&SystemRandom::new(), msg)
            .expect("signing with a valid key does not fail");
        let mut bytes: [u8; SECP521R1_SIGNATURE_LENGTH] = signature
            .as_ref()
            .try_into()
            .expect("a fixed-size signature has 132 bytes");
        // aws-lc-rs gives a high s about half the time. Then n - s, which is low, also verifies.
        if has_high_s(&bytes) {
            let mut borrow = 0;
            for i in (SCALAR_LENGTH..SECP521R1_SIGNATURE_LENGTH).rev() {
                let (difference, borrowed) =
                    GROUP_ORDER[i - SCALAR_LENGTH].overflowing_sub(bytes[i]);
                let (difference, borrowed_again) = difference.overflowing_sub(borrow);
                bytes[i] = difference;
                borrow = (borrowed || borrowed_again) as u8;
            }
        }
        Secp521r1Signature(bytes)
    }
}

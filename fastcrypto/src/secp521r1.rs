// Copyright (c) 2022, Mysten Labs, Inc.
// SPDX-License-Identifier: Apache-2.0

//! This module contains an implementation of the [ECDSA signature scheme](https://en.wikipedia.org/wiki/Elliptic_Curve_Digital_Signature_Algorithm)
//! over the [secp521r1 (NIST P-521) curve](https://www.secg.org/sec2-v2.pdf) with SHA-512, as in
//! [FIPS 186-5](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.186-5.pdf), on top of the
//! RustCrypto [p521](https://docs.rs/p521) crate. The nonce is generated deterministically
//! according to [RFC 6979](https://www.rfc-editor.org/rfc/rfc6979). The signing key of p521 0.13
//! uses a random nonce instead, so this module derives the nonce itself.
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
use ecdsa::hazmat::{bits2field, sign_prehashed};
use ecdsa::signature::hazmat::PrehashVerifier as _;
use fastcrypto_derive::{SilentDebug, SilentDisplay};
use p521::ecdsa::Signature as ExternalSignature;
use p521::elliptic_curve::scalar::IsHigh;
use p521::elliptic_curve::FieldBytesEncoding;
use p521::{FieldBytes, NistP521, Scalar, U576};
use rfc6979::HmacDrbg;
use sha2::{Digest, Sha512};
use std::fmt::{self, Debug};
use std::iter;
use std::str::FromStr;
use zeroize::Zeroizing;

/// The ECDSA keys of the ecdsa crate. p521 0.13 wraps them in types whose signing uses a random
/// nonce, while these have no signing method, so a signature can only come from
/// [Secp521r1KeyPair::sign].
type ExternalSecretKey = ecdsa::SigningKey<NistP521>;
type ExternalPublicKey = ecdsa::VerifyingKey<NistP521>;

/// The length of a public key in bytes.
pub const SECP521R1_PUBLIC_KEY_LENGTH: usize = 67;

/// The length of a private key in bytes.
pub const SECP521R1_PRIVATE_KEY_LENGTH: usize = 66;

/// The length of a signature in bytes.
pub const SECP521R1_SIGNATURE_LENGTH: usize = 132;

/// The key pair bytes length is the same as the private key length. This enforces deserialization
/// to always derive the public key from the private key.
pub const SECP521R1_KEYPAIR_LENGTH: usize = SECP521R1_PRIVATE_KEY_LENGTH;

/// Secp521r1 public key.
///
/// Encoded as 67 bytes in the SEC1 compressed format,
/// [SEC1, sec. 2.3.3](https://www.secg.org/sec1-v2.pdf): a tag byte, `0x02` if the y-coordinate is
/// even and `0x03` if it is odd, followed by the x-coordinate as 66 big-endian bytes. This is the
/// only accepted encoding: decoding rejects the uncompressed and compact formats, the identity,
/// x-coordinates that are not reduced modulo the field modulus and points not on the curve. It also
/// rejects the few keys that p521 0.13 decodes to the negated point, which have y or p - y small.
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Secp521r1PublicKey([u8; SECP521R1_PUBLIC_KEY_LENGTH]);

/// Secp521r1 private key.
///
/// Encoded as the secret scalar in 66 big-endian bytes,
/// [SEC1, sec. 2.3.7](https://www.secg.org/sec1-v2.pdf). Decoding rejects other lengths, zero and
/// values not smaller than the group order.
#[derive(SilentDebug, SilentDisplay, PartialEq, Eq)]
pub struct Secp521r1PrivateKey {
    privkey: ExternalSecretKey,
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

//
// Implementation of [Secp521r1PublicKey].
//

/// The SEC1 compressed encoding of a public key. p521 0.13 compresses and decompresses with the
/// parity of y in a representation that is not always reduced modulo p, which can give the negated
/// point for a small y, so the parity is taken from the reduced y of the uncompressed encoding.
fn compress(pubkey: &ExternalPublicKey) -> [u8; SECP521R1_PUBLIC_KEY_LENGTH] {
    // 0x04 || x || y, with x and y in 66 bytes each.
    let uncompressed = pubkey.to_encoded_point(false);
    let uncompressed = uncompressed.as_bytes();
    let mut bytes = [0; SECP521R1_PUBLIC_KEY_LENGTH];
    bytes[0] = 0x02 | (uncompressed[uncompressed.len() - 1] & 1);
    bytes[1..].copy_from_slice(&uncompressed[1..SECP521R1_PUBLIC_KEY_LENGTH]);
    bytes
}

impl ToFromBytes for Secp521r1PublicKey {
    fn from_bytes(bytes: &[u8]) -> Result<Self, FastCryptoError> {
        // This fails if x is not reduced modulo the field modulus or not on the curve. p521 also
        // accepts the uncompressed and compact encodings, and decodes a few compressed ones to the
        // negated point, so the bytes must be the compressed encoding of the decoded point.
        let pubkey = ExternalPublicKey::from_sec1_bytes(bytes).map_err(|_| InvalidInput)?;
        let compressed = compress(&pubkey);
        if bytes != compressed {
            return Err(InvalidInput);
        }
        Ok(Secp521r1PublicKey(compressed))
    }
}

impl AsRef<[u8]> for Secp521r1PublicKey {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl<'a> From<&'a Secp521r1PrivateKey> for Secp521r1PublicKey {
    fn from(secret: &'a Secp521r1PrivateKey) -> Self {
        Secp521r1PublicKey(compress(secret.privkey.verifying_key()))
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
        self.verify_ecdsa(msg, signature, true)
    }

    fn verify_ecdsa(
        &self,
        msg: &[u8],
        signature: &Secp521r1Signature,
        accept_high_s: bool,
    ) -> Result<(), FastCryptoError> {
        // The key and signature bytes were checked on decoding, so they parse.
        match (
            ExternalPublicKey::from_sec1_bytes(&self.0),
            ExternalSignature::from_slice(&signature.0),
        ) {
            (Ok(pubkey), Ok(sig))
                if (accept_high_s || !bool::from(sig.s().is_high()))
                    && pubkey.verify_prehash(&Sha512::digest(msg), &sig).is_ok() =>
            {
                Ok(())
            }
            _ => Err(InvalidSignature),
        }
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
        self.verify_ecdsa(msg, signature, false)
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

impl Secp521r1PrivateKey {
    fn from_external(privkey: ExternalSecretKey) -> Self {
        let mut bytes = Zeroizing::new([0; SECP521R1_PRIVATE_KEY_LENGTH]);
        bytes.copy_from_slice(&privkey.to_bytes());
        Secp521r1PrivateKey { privkey, bytes }
    }
}

impl ToFromBytes for Secp521r1PrivateKey {
    fn from_bytes(bytes: &[u8]) -> Result<Self, FastCryptoError> {
        // p521 also accepts 24 to 65 bytes and pads them with zeros.
        if bytes.len() != SECP521R1_PRIVATE_KEY_LENGTH {
            return Err(InputLengthWrong(SECP521R1_PRIVATE_KEY_LENGTH));
        }
        ExternalSecretKey::from_slice(bytes)
            .map(Secp521r1PrivateKey::from_external)
            .map_err(|_| InvalidInput)
    }
}

impl AsRef<[u8]> for Secp521r1PrivateKey {
    fn as_ref(&self) -> &[u8] {
        self.bytes.as_ref()
    }
}

impl SigningKey for Secp521r1PrivateKey {
    type PubKey = Secp521r1PublicKey;
    type Sig = Secp521r1Signature;
    const LENGTH: usize = SECP521R1_PRIVATE_KEY_LENGTH;
}

// The ecdsa signing key zeroizes its scalar on drop, and Zeroizing zeroizes the bytes.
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
        // This fails if r or s is zero or not smaller than the group order.
        ExternalSignature::from_slice(&bytes).map_err(|_| InvalidInput)?;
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
        Secp521r1PrivateKey::from_external(self.secret.privkey.clone()).into()
    }

    fn generate<R: AllowedRng>(rng: &mut R) -> Self {
        Secp521r1PrivateKey::from_external(ExternalSecretKey::random(rng)).into()
    }
}

impl FromStr for Secp521r1KeyPair {
    type Err = FastCryptoError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::decode_base64(s)
    }
}

impl Signer<Secp521r1Signature> for Secp521r1KeyPair {
    /// Sign the SHA-512 hash of the message with the nonce of RFC 6979, sec. 3.2. The signature has
    /// a low s.
    fn sign(&self, msg: &[u8]) -> Secp521r1Signature {
        // The 64-byte hash is shorter than n, so ECDSA signs it as an integer, which is below n.
        // bits2field pads it with zeros to 66 bytes, which is also bits2octets(h1) in RFC 6979.
        let z = bits2field::<NistP521>(&Sha512::digest(msg)).expect("the hash is long enough");
        // Steps b to g, with int2octets(x) the private key bytes.
        let mut hmac_drbg = HmacDrbg::<Sha512>::new(self.secret.as_ref(), &z, &[]);
        // Step h: each candidate for k is the leftmost 521 bits of the next 66 bytes of output,
        // and fill_bytes then updates K and V as in step h.3. The first candidate in [1, n - 1]
        // that gives r != 0 and s != 0 is used. That the first candidate is not has a negligible
        // probability.
        let (signature, _) = iter::repeat_with(|| {
            let mut t = Zeroizing::new(FieldBytes::default());
            hmac_drbg.fill_bytes(&mut t);
            let k = Scalar::from_uint(U576::decode_field_bytes(&t).shr_vartime(7));
            Option::from(k).and_then(|k| {
                sign_prehashed::<NistP521, Scalar>(self.secret.privkey.as_nonzero_scalar(), k, &z)
                    .ok()
            })
        })
        .flatten()
        .next()
        .expect("there are infinitely many candidates");
        let mut bytes = [0; SECP521R1_SIGNATURE_LENGTH];
        bytes.copy_from_slice(&signature.normalize_s().unwrap_or(signature).to_bytes());
        Secp521r1Signature(bytes)
    }
}

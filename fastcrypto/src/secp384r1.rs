// Copyright (c) 2022, Mysten Labs, Inc.
// SPDX-License-Identifier: Apache-2.0

//! This module contains an implementation of the [ECDSA signature scheme](https://en.wikipedia.org/wiki/Elliptic_Curve_Digital_Signature_Algorithm)
//! over the [secp384r1 (NIST P-384) curve](https://www.secg.org/sec2-v2.pdf) with SHA-384, as in
//! [FIPS 186-5](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.186-5.pdf), on top of the
//! RustCrypto [p384](https://docs.rs/p384) crate. The nonce is generated deterministically
//! according to [RFC 6979](https://www.rfc-editor.org/rfc/rfc6979).
//!
//! Public keys are only accepted in the SEC1 compressed encoding, so each key has a single encoding
//! and a single Sui address. Signing always gives a low s and [VerifyingKey::verify] rejects a high
//! s, so each signature has a single encoding that verifies. Standard ECDSA does not require a low
//! s, so signatures from other signers, such as HSMs or AWS Nitro, can be verified with
//! [Secp384r1PublicKey::verify_also_high_s].
//!
//! Messages can be signed and the signature can be verified again:
//! ```rust
//! # use fastcrypto::secp384r1::*;
//! # use fastcrypto::traits::{KeyPair, Signer, VerifyingKey};
//! use rand::thread_rng;
//! let kp = Secp384r1KeyPair::generate(&mut thread_rng());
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
use fastcrypto_derive::{SilentDebug, SilentDisplay};
use p384::ecdsa::signature::Signer as _;
use p384::ecdsa::{
    Signature as ExternalSignature, SigningKey as ExternalSecretKey,
    VerifyingKey as ExternalPublicKey,
};
use p384::elliptic_curve::group::GroupEncoding;
use p384::elliptic_curve::scalar::IsHigh;
use sha2::{Digest, Sha384};
use std::fmt::{self, Debug};
use std::str::FromStr;
use zeroize::Zeroizing;

/// The length of a public key in bytes.
pub const SECP384R1_PUBLIC_KEY_LENGTH: usize = 49;

/// The length of a private key in bytes.
pub const SECP384R1_PRIVATE_KEY_LENGTH: usize = 48;

/// The length of a signature in bytes.
pub const SECP384R1_SIGNATURE_LENGTH: usize = 96;

/// The key pair bytes length is the same as the private key length. This enforces deserialization
/// to always derive the public key from the private key.
pub const SECP384R1_KEYPAIR_LENGTH: usize = SECP384R1_PRIVATE_KEY_LENGTH;

/// Secp384r1 public key.
///
/// Encoded as 49 bytes in the SEC1 compressed format,
/// [SEC1, sec. 2.3.3](https://www.secg.org/sec1-v2.pdf): a tag byte, `0x02` if the y-coordinate is
/// even and `0x03` if it is odd, followed by the x-coordinate as 48 big-endian bytes. This is the
/// only accepted encoding: decoding rejects the uncompressed and compact formats, the identity,
/// x-coordinates that are not reduced modulo the field modulus and points not on the curve.
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Secp384r1PublicKey([u8; SECP384R1_PUBLIC_KEY_LENGTH]);

/// Secp384r1 private key.
///
/// Encoded as the secret scalar in 48 big-endian bytes,
/// [SEC1, sec. 2.3.7](https://www.secg.org/sec1-v2.pdf). Decoding rejects other lengths, zero and
/// values not smaller than the group order.
#[derive(SilentDebug, SilentDisplay, PartialEq, Eq)]
pub struct Secp384r1PrivateKey {
    privkey: ExternalSecretKey,
    bytes: Zeroizing<[u8; SECP384R1_PRIVATE_KEY_LENGTH]>,
}

/// Secp384r1 ECDSA signature.
///
/// Encoded as 96 bytes: r followed by s, each as 48 big-endian bytes. This is the fixed-size format
/// of [IEEE 1363](https://standards.ieee.org/ieee/1363/2049/), not ASN.1 DER. Decoding rejects r
/// or s that are zero or not smaller than the group order.
/// Signing always produces a signature with a low s (s <= n / 2) and [VerifyingKey::verify] rejects
/// signatures with a high s, so for each signature there is only one encoding that verifies.
#[derive(Clone, PartialEq, Eq)]
pub struct Secp384r1Signature([u8; SECP384R1_SIGNATURE_LENGTH]);

/// Secp384r1 public/private key pair.
///
/// Encoded as its private key only, see [Secp384r1PrivateKey].
#[derive(Debug, PartialEq, Eq)]
pub struct Secp384r1KeyPair {
    public: Secp384r1PublicKey,
    secret: Secp384r1PrivateKey,
}

//
// Implementation of [Secp384r1PublicKey].
//

impl ToFromBytes for Secp384r1PublicKey {
    fn from_bytes(bytes: &[u8]) -> Result<Self, FastCryptoError> {
        // p384 also accepts the uncompressed and compact encodings.
        let bytes: [u8; SECP384R1_PUBLIC_KEY_LENGTH] =
            bytes.try_into().map_err(|_| InvalidInput)?;
        if !matches!(bytes[0], 0x02 | 0x03) {
            return Err(InvalidInput);
        }
        // This fails if x is not reduced modulo the field modulus or not on the curve.
        ExternalPublicKey::from_sec1_bytes(&bytes).map_err(|_| InvalidInput)?;
        Ok(Secp384r1PublicKey(bytes))
    }
}

impl AsRef<[u8]> for Secp384r1PublicKey {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl<'a> From<&'a Secp384r1PrivateKey> for Secp384r1PublicKey {
    fn from(secret: &'a Secp384r1PrivateKey) -> Self {
        Secp384r1PublicKey(secret.privkey.verifying_key().as_affine().to_bytes().into())
    }
}

impl Secp384r1PublicKey {
    /// Verify an ECDSA signature on the SHA-384 hash of the message, accepting both a low and a
    /// high s, as in [FIPS 186-5](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.186-5.pdf).
    /// Use this for signatures made by standard ECDSA signers, such as HSMs, cloud KMS, WebCrypto
    /// or AWS Nitro, which give a high s about half the time.
    ///
    /// Anyone can turn a valid signature into a second valid one by replacing s with n - s, so do
    /// not use this where the signature bytes must be unique, such as Sui transactions. There, use
    /// [VerifyingKey::verify].
    pub fn verify_also_high_s(
        &self,
        msg: &[u8],
        signature: &Secp384r1Signature,
    ) -> Result<(), FastCryptoError> {
        self.verify_ecdsa(msg, signature, true)
    }

    fn verify_ecdsa(
        &self,
        msg: &[u8],
        signature: &Secp384r1Signature,
        accept_high_s: bool,
    ) -> Result<(), FastCryptoError> {
        // The key and signature bytes were checked on decoding, so they parse.
        match (
            ExternalPublicKey::from_sec1_bytes(&self.0),
            ExternalSignature::from_slice(&signature.0),
        ) {
            (Ok(pubkey), Ok(sig))
                if (accept_high_s || !bool::from(sig.s().is_high()))
                    && msm::verify_prehash(pubkey.as_affine(), &Sha384::digest(msg), &sig)
                        .is_ok() =>
            {
                Ok(())
            }
            _ => Err(InvalidSignature),
        }
    }
}

impl VerifyingKey for Secp384r1PublicKey {
    type PrivKey = Secp384r1PrivateKey;
    type Sig = Secp384r1Signature;
    const LENGTH: usize = SECP384R1_PUBLIC_KEY_LENGTH;

    /// Verify an ECDSA signature on the SHA-384 hash of the message. Signatures with a high s are
    /// rejected, so each signature has a single encoding that verifies. To also accept a high s, use
    /// [Secp384r1PublicKey::verify_also_high_s].
    fn verify(&self, msg: &[u8], signature: &Secp384r1Signature) -> Result<(), FastCryptoError> {
        self.verify_ecdsa(msg, signature, false)
    }
}

impl Debug for Secp384r1PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", Base64::encode(self.as_ref()))
    }
}

impl_base64_display_fmt!(Secp384r1PublicKey);

serialize_deserialize_with_to_from_bytes!(Secp384r1PublicKey, SECP384R1_PUBLIC_KEY_LENGTH);
generate_bytes_representation!(
    Secp384r1PublicKey,
    SECP384R1_PUBLIC_KEY_LENGTH,
    Secp384r1PublicKeyAsBytes
);

//
// Implementation of [Secp384r1PrivateKey].
//

impl Secp384r1PrivateKey {
    fn from_external(privkey: ExternalSecretKey) -> Self {
        let bytes = Zeroizing::new(privkey.to_bytes().into());
        Secp384r1PrivateKey { privkey, bytes }
    }
}

impl ToFromBytes for Secp384r1PrivateKey {
    fn from_bytes(bytes: &[u8]) -> Result<Self, FastCryptoError> {
        // p384 also accepts 24 to 47 bytes and pads them with zeros.
        if bytes.len() != SECP384R1_PRIVATE_KEY_LENGTH {
            return Err(InputLengthWrong(SECP384R1_PRIVATE_KEY_LENGTH));
        }
        ExternalSecretKey::from_slice(bytes)
            .map(Secp384r1PrivateKey::from_external)
            .map_err(|_| InvalidInput)
    }
}

impl AsRef<[u8]> for Secp384r1PrivateKey {
    fn as_ref(&self) -> &[u8] {
        self.bytes.as_ref()
    }
}

impl SigningKey for Secp384r1PrivateKey {
    type PubKey = Secp384r1PublicKey;
    type Sig = Secp384r1Signature;
    const LENGTH: usize = SECP384R1_PRIVATE_KEY_LENGTH;
}

// The p384 signing key zeroizes its scalar on drop, and Zeroizing zeroizes the bytes.
impl zeroize::ZeroizeOnDrop for Secp384r1PrivateKey {}

serialize_deserialize_with_to_from_bytes!(Secp384r1PrivateKey, SECP384R1_PRIVATE_KEY_LENGTH);

//
// Implementation of [Secp384r1Signature].
//

impl ToFromBytes for Secp384r1Signature {
    fn from_bytes(bytes: &[u8]) -> Result<Self, FastCryptoError> {
        let bytes: [u8; SECP384R1_SIGNATURE_LENGTH] = bytes
            .try_into()
            .map_err(|_| InputLengthWrong(SECP384R1_SIGNATURE_LENGTH))?;
        // This fails if r or s is zero or not smaller than the group order.
        ExternalSignature::from_slice(&bytes).map_err(|_| InvalidInput)?;
        Ok(Secp384r1Signature(bytes))
    }
}

impl AsRef<[u8]> for Secp384r1Signature {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl Authenticator for Secp384r1Signature {
    type PubKey = Secp384r1PublicKey;
    type PrivKey = Secp384r1PrivateKey;
    const LENGTH: usize = SECP384R1_SIGNATURE_LENGTH;
}

impl Debug for Secp384r1Signature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", Base64::encode(self.as_ref()))
    }
}

impl_base64_display_fmt!(Secp384r1Signature);

serialize_deserialize_with_to_from_bytes!(Secp384r1Signature, SECP384R1_SIGNATURE_LENGTH);
generate_bytes_representation!(
    Secp384r1Signature,
    SECP384R1_SIGNATURE_LENGTH,
    Secp384r1SignatureAsBytes
);

//
// Implementation of [Secp384r1KeyPair].
//

impl From<Secp384r1PrivateKey> for Secp384r1KeyPair {
    fn from(secret: Secp384r1PrivateKey) -> Self {
        let public = Secp384r1PublicKey::from(&secret);
        Secp384r1KeyPair { public, secret }
    }
}

/// The bytes form of the key pair only contains the private key bytes.
impl ToFromBytes for Secp384r1KeyPair {
    fn from_bytes(bytes: &[u8]) -> Result<Self, FastCryptoError> {
        Secp384r1PrivateKey::from_bytes(bytes).map(Secp384r1KeyPair::from)
    }
}

impl AsRef<[u8]> for Secp384r1KeyPair {
    fn as_ref(&self) -> &[u8] {
        self.secret.as_ref()
    }
}

serialize_deserialize_with_to_from_bytes!(Secp384r1KeyPair, SECP384R1_KEYPAIR_LENGTH);

impl KeyPair for Secp384r1KeyPair {
    type PubKey = Secp384r1PublicKey;
    type PrivKey = Secp384r1PrivateKey;
    type Sig = Secp384r1Signature;

    fn public(&'_ self) -> &'_ Self::PubKey {
        &self.public
    }

    fn private(self) -> Self::PrivKey {
        self.secret
    }

    #[cfg(feature = "copy_key")]
    fn copy(&self) -> Self {
        Secp384r1PrivateKey::from_external(self.secret.privkey.clone()).into()
    }

    fn generate<R: AllowedRng>(rng: &mut R) -> Self {
        Secp384r1PrivateKey::from_external(ExternalSecretKey::random(rng)).into()
    }
}

impl FromStr for Secp384r1KeyPair {
    type Err = FastCryptoError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::decode_base64(s)
    }
}

impl Signer<Secp384r1Signature> for Secp384r1KeyPair {
    /// Sign the SHA-384 hash of the message with a nonce from RFC 6979. The signature has a low s.
    fn sign(&self, msg: &[u8]) -> Secp384r1Signature {
        let sig: ExternalSignature = self.secret.privkey.sign(msg);
        let mut bytes = [0; SECP384R1_SIGNATURE_LENGTH];
        bytes.copy_from_slice(&sig.normalize_s().unwrap_or(sig).to_bytes());
        Secp384r1Signature(bytes)
    }
}

/// ECDSA verification with a precomputed table for the generator and Straus' method for
/// u1 * G + u2 * Q, which p384 computes as two separate constant-time multiplications. All inputs
/// to verification are public, so the multiplication does not need to be constant time.
mod msm {
    use crate::error::FastCryptoError;
    use crate::groups::multiplier::windowed::WindowedScalarMultiplier;
    use crate::groups::multiplier::{ScalarMultiplier, ToLittleEndianBytes};
    use crate::groups::Doubling;
    use lazy_static::lazy_static;
    use p384::ecdsa::Signature;
    use p384::elliptic_curve::group::Group;
    use p384::elliptic_curve::ops::Invert;
    use p384::elliptic_curve::ops::Reduce;
    use p384::elliptic_curve::point::AffineCoordinates;
    use p384::{AffinePoint, FieldBytes, ProjectivePoint, Scalar, U384};

    impl Doubling for ProjectivePoint {
        fn double(self) -> Self {
            Group::double(&self)
        }
    }

    impl ToLittleEndianBytes for Scalar {
        fn to_le_bytes(&self) -> Vec<u8> {
            let mut bytes = self.to_bytes().to_vec();
            bytes.reverse();
            bytes
        }
    }

    /// The number of precomputed multiples of the generator. This is the value used for secp256r1.
    const PRECOMPUTED_POINTS: usize = 256;

    /// The window width for the public key. This is about log2(sqrt(384)) + 1.
    const SLIDING_WINDOW_WIDTH: usize = 5;

    lazy_static! {
        static ref MULTIPLIER: WindowedScalarMultiplier<ProjectivePoint, Scalar, PRECOMPUTED_POINTS, SLIDING_WINDOW_WIDTH> =
            WindowedScalarMultiplier::new(ProjectivePoint::GENERATOR, ProjectivePoint::IDENTITY);
    }

    /// The same steps as `verify_prehashed` in ecdsa-0.16.9/src/hazmat.rs. The digest is 48 bytes,
    /// the size of the field, so bits2field leaves it unchanged.
    pub(super) fn verify_prehash(
        q: &AffinePoint,
        digest: &FieldBytes,
        sig: &Signature,
    ) -> Result<(), FastCryptoError> {
        let z = <Scalar as Reduce<U384>>::reduce_bytes(digest);
        // r and s are non-zero, which Signature::from_slice checks.
        let (r, s) = sig.split_scalars();
        let s_inv = *s.invert_vartime();
        let u1 = z * s_inv;
        let u2 = *r * s_inv;
        let x = MULTIPLIER
            .two_scalar_mul(&u1, &ProjectivePoint::from(*q), &u2)
            .to_affine();
        // The identity has no x-coordinate. SEC 1, section 4.1.4, step 5.
        if bool::from(x.is_identity()) {
            return Err(FastCryptoError::InvalidSignature);
        }
        if <Scalar as Reduce<U384>>::reduce_bytes(&x.x()) == *r {
            Ok(())
        } else {
            Err(FastCryptoError::InvalidSignature)
        }
    }
}

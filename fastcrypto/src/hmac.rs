// Copyright (c) 2022, Mysten Labs, Inc.
// SPDX-License-Identifier: Apache-2.0

//! Implementations of [HMAC](https://www.rfc-editor.org/rfc/rfc2104) and [HKDF](https://tools.ietf.org/html/rfc5869).

use crate::error::FastCryptoError;
use crate::private_seed::PrivateSeed;
use crate::{hash::Digest, traits::ToFromBytes};
use digest::OutputSizeUser;
use hkdf::hmac::{Hmac, Mac};

////////////////////////////////////////////////////////////////////////
/// HMAC-SHA3-256 based functions
const HMAC_KEY_RECOMMENDED_LENGTH: usize = 32;
const HKDF_KEY_RECOMMENDED_LENGTH: usize = 32;

/// Type for key in [hmac_sha3_256].
pub type HmacKey = PrivateSeed<HMAC_KEY_RECOMMENDED_LENGTH, false>;

/// [Keyed-Hash Message Authentication Code](https://www.rfc-editor.org/rfc/rfc2104) (HMAC) using SHA3-256.
pub fn hmac_sha3_256(key: &HmacKey, message: &[u8]) -> Digest<32> {
    let mut hash = Hmac::<sha3::Sha3_256>::new_from_slice(key.as_bytes())
        .expect("HMAC can take key of any size");
    hash.update(message);
    let output = hash.finalize();
    Digest {
        digest: output.into_bytes().into(),
    }
}

/// Type for input keying material in [hkdf_sha3_256].
pub type HkdfIkm = PrivateSeed<HKDF_KEY_RECOMMENDED_LENGTH, false>;

/// [HMAC-based Extract-and-Expand Key Derivation Function](https://tools.ietf.org/html/rfc5869) (HKDF) using SHA3-256.
pub fn hkdf_sha3_256(
    ikm: &HkdfIkm,
    salt: &[u8],
    info: &[u8],
    output_length: usize,
) -> Result<Vec<u8>, FastCryptoError> {
    if output_length > sha3::Sha3_256::output_size() * 255 {
        return Err(FastCryptoError::InputTooLong(
            sha3::Sha3_256::output_size() * 255,
        ));
    }
    let hk = hkdf::Hkdf::<sha3::Sha3_256, Hmac<sha3::Sha3_256>>::new(Some(salt), ikm.as_bytes());
    let mut output: Vec<u8> = vec![0; output_length];
    hk.expand(info, output.as_mut_slice())
        .expect("Only fails for outputs longer than 255 blocks, which are rejected above");
    Ok(output)
}

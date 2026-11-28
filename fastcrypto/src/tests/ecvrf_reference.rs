// Copyright (c) 2022, Mysten Labs, Inc.
// SPDX-License-Identifier: Apache-2.0

//! ECVRF with the `sui_vrf` suite, written from RFC 9381 (the published version of
//! draft-irtf-cfrg-vrf-15) on top of the ristretto255 reference, so it shares no code with
//! `vrf::ecvrf` or curve25519-dalek. The suite is ECVRF-EDWARDS25519-SHA512-ELL2 (section 5.5) with
//! these changes:
//! - the group is ristretto255 (RFC 9496), so the cofactor is 1 and points are encoded as in RFC 9496;
//! - suite_string is "sui_vrf";
//! - encode_to_curve is hash_to_ristretto255 of RFC 9380, appendix B, the only ristretto255 suite
//!   there, so the DST names "R255MAP_RO_" instead of "ELL2_NU_";
//! - the secret key SK is the encoding of the secret scalar x, which is not derived from SK as in
//!   RFC 8032, section 5.1.5.
//!
//! The fuzz target `ecvrf_verify` also includes this file, next to `ristretto255_reference.rs`, so it
//! must not depend on anything else in the crate.

use super::ristretto255_reference::{
    decode_scalar, encode_scalar, hash_to_point, reduce_scalar, Point, Scalar,
};
use sha2::{Digest, Sha512};

pub const SUITE_STRING: &[u8] = b"sui_vrf";

/// "ECVRF_" || h2c_suite_ID_string || suite_string, section 5.4.1.2.
pub const DST: &[u8] = b"ECVRF_ristretto255_XMD:SHA-512_R255MAP_RO_sui_vrf";

/// ptLen + cLen + qLen.
pub const PROOF_LENGTH: usize = 32 + 16 + 32;

/// The abort codes of Sui's `ecvrf_verify` Move native.
pub const INVALID_HASH_LENGTH: u64 = 1;
pub const INVALID_PUBLIC_KEY: u64 = 2;
pub const INVALID_PROOF: u64 = 3;

/// PK_string = point_to_string(x * B).
pub fn public_key(x: &Scalar) -> [u8; 32] {
    (Point::generator() * *x).encode()
}

/// ECVRF_encode_to_curve, section 5.4.1.2, with encode_to_curve_salt = PK_string.
pub fn encode_to_curve(pk: &[u8; 32], alpha: &[u8]) -> Point {
    hash_to_point(&[pk.as_slice(), alpha].concat(), DST)
}

/// ECVRF_nonce_generation_RFC8032, section 5.4.2.2, with SK = int_to_string(x).
pub fn nonce(x: &Scalar, h_string: &[u8; 32]) -> Scalar {
    let hashed_sk_string = Sha512::digest(encode_scalar(x));
    reduce_scalar(&Sha512::digest(
        [&hashed_sk_string[32..], h_string].concat(),
    ))
}

/// ECVRF_challenge_generation, section 5.4.3, without the final string_to_int.
pub fn challenge(points: [&Point; 5]) -> [u8; 16] {
    let mut string = [SUITE_STRING, &[0x02]].concat();
    for point in points {
        string.extend(point.encode());
    }
    string.push(0x00);
    Sha512::digest(&string)[..16].try_into().unwrap()
}

/// ECVRF_proof_to_hash, section 5.2, with cofactor 1.
pub fn proof_to_hash(gamma: &Point) -> [u8; 64] {
    Sha512::digest([SUITE_STRING, &[0x03], &gamma.encode(), &[0x00]].concat()).into()
}

/// ECVRF_prove, section 5.1.
pub fn prove(x: &Scalar, alpha: &[u8]) -> [u8; PROOF_LENGTH] {
    prove_with(x, alpha, |h_string| nonce(x, h_string))
}

/// ECVRF_prove with the nonce k instead of ECVRF_nonce_generation. A prover who knows x can make
/// such a proof for any k, and it is valid.
pub fn prove_with_nonce(x: &Scalar, alpha: &[u8], k: &Scalar) -> [u8; PROOF_LENGTH] {
    prove_with(x, alpha, |_| *k)
}

fn prove_with(
    x: &Scalar,
    alpha: &[u8],
    nonce: impl FnOnce(&[u8; 32]) -> Scalar,
) -> [u8; PROOF_LENGTH] {
    let b = Point::generator();
    let y = b * *x;
    let h = encode_to_curve(&y.encode(), alpha);
    let gamma = h * *x;
    let k = nonce(&h.encode());
    let c = challenge([&y, &h, &gamma, &(b * k), &(h * k)]);
    let s = k + reduce_scalar(&c) * x;
    [gamma.encode().as_slice(), &c, &encode_scalar(&s)]
        .concat()
        .try_into()
        .unwrap()
}

/// ECVRF_decode_proof, section 5.4.4, which also rejects strings of another length.
pub fn decode_proof(pi: &[u8]) -> Option<(Point, [u8; 16], Scalar)> {
    let pi: &[u8; PROOF_LENGTH] = pi.try_into().ok()?;
    let gamma = Point::decode(pi[..32].try_into().unwrap())?;
    let s = decode_scalar(pi[48..].try_into().unwrap())?;
    Some((gamma, pi[32..48].try_into().unwrap(), s))
}

/// ECVRF_verify, section 5.3, with validate_key = TRUE: beta_string, or `None` for "INVALID".
pub fn verify(pk: &[u8], alpha: &[u8], pi: &[u8]) -> Option<[u8; 64]> {
    let pk: &[u8; 32] = pk.try_into().ok()?;
    let y = Point::decode(pk)?;
    // ECVRF_validate_key, section 5.4.5: with cofactor 1, it rejects only the identity.
    if y == Point::identity() {
        return None;
    }
    let (gamma, c, s) = decode_proof(pi)?;
    let h = encode_to_curve(pk, alpha);
    let c_scalar = reduce_scalar(&c);
    let u = Point::generator() * s - y * c_scalar;
    let v = h * s - gamma * c_scalar;
    (challenge([&y, &h, &gamma, &u, &v]) == c).then(|| proof_to_hash(&gamma))
}

/// What Sui's `ecvrf_verify(hash, alpha_string, public_key, proof)` Move native returns: it aborts
/// if the hash is not 64 bytes, then if the key does not decode, then if the proof does not decode,
/// and otherwise returns whether the proof is valid and its beta_string is the hash.
pub fn sui_ecvrf_verify(hash: &[u8], alpha: &[u8], pk: &[u8], pi: &[u8]) -> Result<bool, u64> {
    if hash.len() != 64 {
        return Err(INVALID_HASH_LENGTH);
    }
    if !<&[u8; 32]>::try_from(pk).is_ok_and(|pk| Point::decode(pk).is_some()) {
        return Err(INVALID_PUBLIC_KEY);
    }
    if decode_proof(pi).is_none() {
        return Err(INVALID_PROOF);
    }
    Ok(verify(pk, alpha, pi).is_some_and(|beta| beta.as_slice() == hash))
}

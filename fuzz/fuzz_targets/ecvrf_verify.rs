// Copyright (c) 2022, Mysten Labs, Inc.
// SPDX-License-Identifier: Apache-2.0

// THIS FILE IS AI-ONLY

//! Runs the inputs of Sui's `ecvrf_verify` Move native (a 64-byte hash, an input, a BCS public key
//! and a BCS proof) through fastcrypto the way the native does, and compares the result with a
//! reference written from RFC 9381 on a ristretto255 reference written from RFC 9496, which share
//! no code with fastcrypto or curve25519-dalek. An input starts from arbitrary bytes or from a
//! valid proof for a key derived from the input, made by fastcrypto with the RFC's nonce or by the
//! reference with another nonce, and is then changed: parts replaced by arbitrary bytes, the
//! identity or multiples of the generator, bits flipped, lengths changed or the input replaced.
//! Decoding of points and scalars near the edges is fuzzed by `ristretto255_group_ops`.
//!
//! Invariants: nothing panics; the native returns the reference's abort code or result; keys and
//! proofs that decode re-encode to the same bytes, `to_hash` is the reference's hash of gamma and
//! `verify` agrees with the reference, failing with `InvalidInput` exactly for the identity key;
//! secret keys decode exactly below l; fastcrypto's proofs are the reference's.

#![no_main]

#[allow(dead_code)]
#[path = "../../fastcrypto/src/tests/ristretto255_reference.rs"]
mod ristretto255_reference;

#[allow(dead_code)]
#[path = "../../fastcrypto/src/tests/ecvrf_reference.rs"]
mod ecvrf_reference;

use arbitrary::Arbitrary;
use ark_ff::Zero;
use ecvrf_reference::{INVALID_HASH_LENGTH, INVALID_PROOF, INVALID_PUBLIC_KEY, PROOF_LENGTH};
use fastcrypto::error::FastCryptoError;
use fastcrypto::vrf::ecvrf::{ECVRFKeyPair, ECVRFPrivateKey, ECVRFProof, ECVRFPublicKey};
use fastcrypto::vrf::{VRFKeyPair, VRFProof};
use libfuzzer_sys::fuzz_target;
use ristretto255_reference::{decode_scalar, encode_scalar, reduce_scalar, Point, Scalar};

/// Bounds the work per input.
const MAX_CHANGES: usize = 8;

#[derive(Arbitrary, Debug)]
struct Input {
    start: Start,
    alpha: Vec<u8>,
    changes: Vec<Change>,
}

#[derive(Arbitrary, Debug)]
enum Start {
    /// Arbitrary bytes of the right lengths; changes can make them shorter or longer.
    Bytes {
        hash: [u8; 64],
        pk: [u8; 32],
        proof: [u8; PROOF_LENGTH],
    },
    /// The secret key, decoded if canonical and reduced otherwise, and the nonce, reduced, if not
    /// the RFC's.
    Valid {
        sk: [u8; 32],
        nonce: Option<[u8; 32]>,
    },
}

#[derive(Arbitrary, Debug)]
enum Change {
    Gamma(Value),
    C([u8; 16]),
    S(Value),
    PublicKey(Value),
    Hash(Vec<u8>),
    Alpha(Vec<u8>),
    /// A bit of hash || key || proof, taken modulo their length.
    Flip(u16),
    /// The new length of the hash, the key or the proof (0, 1, 2), padded with zeros.
    Resize(u8, u8),
}

/// 32 bytes for a point or a scalar.
#[derive(Arbitrary, Debug)]
enum Value {
    Bytes([u8; 32]),
    Identity,
    /// The encoding of k * G.
    Multiple(u64),
}

impl Value {
    fn apply(self, bytes: &mut [u8]) {
        let new = match self {
            Value::Bytes(new) => new,
            Value::Identity => [0; 32],
            Value::Multiple(k) => (Point::generator() * Scalar::from(k)).encode(),
        };
        if bytes.len() == new.len() {
            bytes.copy_from_slice(&new);
        }
    }
}

/// Sui's `ecvrf_verify` Move native (sui-move-natives, crypto/ecvrf.rs).
fn sui_ecvrf_verify(hash: &[u8], alpha: &[u8], pk: &[u8], proof: &[u8]) -> Result<bool, u64> {
    let hash: [u8; 64] = hash.try_into().map_err(|_| INVALID_HASH_LENGTH)?;
    let pk = bcs::from_bytes::<ECVRFPublicKey>(pk).map_err(|_| INVALID_PUBLIC_KEY)?;
    let proof = bcs::from_bytes::<ECVRFProof>(proof).map_err(|_| INVALID_PROOF)?;
    Ok(proof.verify_output(alpha, &pk, &hash).is_ok())
}

/// A valid proof (unless x = 0), with its hash, key and proof.
fn valid(sk: [u8; 32], nonce: Option<[u8; 32]>, alpha: &[u8]) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let decodes = bcs::from_bytes::<ECVRFPrivateKey>(&sk).is_ok();
    assert_eq!(decodes, decode_scalar(&sk).is_some());
    let x = reduce_scalar(&sk);
    let sk = bcs::from_bytes::<ECVRFPrivateKey>(&encode_scalar(&x)).unwrap();
    let kp = ECVRFKeyPair::from(sk);
    let pk = bcs::to_bytes(&kp.pk).unwrap();
    assert_eq!(pk, ecvrf_reference::public_key(&x));

    let (output, proof) = kp.output(alpha);
    let proof = bcs::to_bytes(&proof).unwrap();
    assert_eq!(proof, ecvrf_reference::prove(&x, alpha));
    assert_eq!(
        sui_ecvrf_verify(&output, alpha, &pk, &proof),
        Ok(!x.is_zero())
    );
    let proof = match nonce {
        Some(k) => ecvrf_reference::prove_with_nonce(&x, alpha, &reduce_scalar(&k)).to_vec(),
        None => proof,
    };
    (output.to_vec(), pk, proof)
}

fuzz_target!(|input: Input| {
    let mut alpha = input.alpha;
    let (mut hash, mut pk, mut proof) = match input.start {
        Start::Bytes { hash, pk, proof } => (hash.to_vec(), pk.to_vec(), proof.to_vec()),
        Start::Valid { sk, nonce } => valid(sk, nonce, &alpha),
    };

    for change in input.changes.into_iter().take(MAX_CHANGES) {
        match change {
            Change::Gamma(value) if proof.len() == PROOF_LENGTH => value.apply(&mut proof[..32]),
            Change::C(c) if proof.len() == PROOF_LENGTH => proof[32..48].copy_from_slice(&c),
            Change::S(value) if proof.len() == PROOF_LENGTH => value.apply(&mut proof[48..]),
            Change::PublicKey(value) => value.apply(&mut pk),
            Change::Hash(new) => hash = new,
            Change::Alpha(new) => alpha = new,
            Change::Flip(bit) => {
                let lengths = [hash.len(), pk.len(), proof.len()];
                let total = lengths.iter().sum::<usize>() * 8;
                if total > 0 {
                    let mut bit = usize::from(bit) % total;
                    for part in [&mut hash, &mut pk, &mut proof] {
                        if bit < part.len() * 8 {
                            part[bit / 8] ^= 1 << (bit % 8);
                            break;
                        }
                        bit -= part.len() * 8;
                    }
                }
            }
            Change::Resize(part, length) => {
                let part = match part % 3 {
                    0 => &mut hash,
                    1 => &mut pk,
                    _ => &mut proof,
                };
                part.resize(length.into(), 0);
            }
            _ => (),
        }
    }

    let expected = ecvrf_reference::sui_ecvrf_verify(&hash, &alpha, &pk, &proof);
    assert_eq!(sui_ecvrf_verify(&hash, &alpha, &pk, &proof), expected);

    let (Ok(key), Ok(decoded)) = (
        bcs::from_bytes::<ECVRFPublicKey>(&pk),
        bcs::from_bytes::<ECVRFProof>(&proof),
    ) else {
        return;
    };
    assert_eq!(bcs::to_bytes(&key).unwrap(), pk);
    assert_eq!(bcs::to_bytes(&decoded).unwrap(), proof);
    let (gamma, _, _) = ecvrf_reference::decode_proof(&proof).unwrap();
    assert_eq!(decoded.to_hash(), ecvrf_reference::proof_to_hash(&gamma));
    let valid = expected == Ok(true) || ecvrf_reference::verify(&pk, &alpha, &proof).is_some();
    let expected = if valid {
        Ok(())
    } else if pk == [0; 32] {
        Err(FastCryptoError::InvalidInput)
    } else {
        Err(FastCryptoError::GeneralOpaqueError)
    };
    assert_eq!(decoded.verify(&alpha, &key), expected);
});

// Copyright (c) 2022, Mysten Labs, Inc.
// SPDX-License-Identifier: Apache-2.0

// THIS FILE IS AI-ONLY

//! Verifies (signature, public key, message) inputs the way a Sui secp384r1 authenticator does:
//! `from_bytes` for the public key and the signature, which Sui slices from flag || signature ||
//! public key, then `verify` on the message, which in Sui is the 32-byte Blake2b-256 digest of the
//! intent message. It also verifies with `verify_also_high_s`, which accepts a high s too. The
//! signer has a private key the fuzzer chooses, or is the fixed key pair if that is not a valid
//! private key. The signature and the public key are the signer's, derived from them or arbitrary.
//!
//! Invariants: nothing panics; signing gives a low s; `verify_also_high_s` agrees with ring and
//! `verify` with ring restricted to a low s; under the signer's key, `verify` accepts exactly the
//! signature it gives, and `verify_also_high_s` also its high-s twin.

#![no_main]

#[path = "secp384r1_common.rs"]
mod secp384r1_common;

use arbitrary::Arbitrary;
use fastcrypto::secp384r1::{Secp384r1KeyPair, Secp384r1PublicKey, Secp384r1Signature};
use fastcrypto::traits::{KeyPair, Signer, ToFromBytes, VerifyingKey};
use libfuzzer_sys::fuzz_target;
use secp384r1_common::{
    decompress, is_high_s, negate_s, ring_verify, Value, ELEMENT_LENGTH, KEY, SIG_LENGTH,
};

// In the enums below the honest variants come first and the long ones last, since short inputs,
// which libFuzzer tries first, end with zeros, which select the first variants.

#[derive(Arbitrary, Debug)]
enum SignatureInput {
    /// The signer's signature on the message.
    Honest,
    /// The other form of the signer's signature: s replaced by n - s.
    HighS,
    /// The signer's signature with one bit flipped.
    FlipBit(u16),
    /// The signer's signature with r replaced.
    SetR(Value),
    /// The signer's signature with s replaced.
    SetS(Value),
    /// The signer's signature on another message.
    OtherMessage(Vec<u8>),
    Raw(Vec<u8>),
}

impl SignatureInput {
    fn bytes(&self, signer: &Secp384r1KeyPair, honest: &[u8]) -> Vec<u8> {
        let mut bytes = honest.to_vec();
        match self {
            SignatureInput::Honest => (),
            SignatureInput::HighS => bytes = negate_s(honest),
            SignatureInput::FlipBit(bit) => {
                let bit = *bit as usize % (SIG_LENGTH * 8);
                bytes[bit / 8] ^= 1 << (bit % 8);
            }
            SignatureInput::SetR(r) => bytes[..ELEMENT_LENGTH].copy_from_slice(&r.bytes()),
            SignatureInput::SetS(s) => bytes[ELEMENT_LENGTH..].copy_from_slice(&s.bytes()),
            SignatureInput::OtherMessage(msg) => bytes = signer.sign(msg).as_bytes().to_vec(),
            SignatureInput::Raw(raw) => bytes = raw.clone(),
        }
        bytes
    }
}

#[derive(Arbitrary, Debug)]
enum PublicKeyInput {
    /// The signer's key.
    Signer,
    /// The signer's key with the parity of y flipped, which is its negation.
    Negated,
    /// A compressed key with this x-coordinate.
    WithX {
        odd: bool,
        x: Value,
    },
    Raw(Vec<u8>),
}

impl PublicKeyInput {
    fn bytes(&self, signer: &Secp384r1KeyPair) -> Vec<u8> {
        let mut bytes = signer.public().as_bytes().to_vec();
        match self {
            PublicKeyInput::Signer => (),
            PublicKeyInput::Negated => bytes[0] ^= 1,
            PublicKeyInput::WithX { odd, x } => {
                bytes = [&[0x02 + *odd as u8][..], &x.bytes()].concat();
            }
            PublicKeyInput::Raw(raw) => bytes = raw.clone(),
        }
        bytes
    }
}

#[derive(Arbitrary, Debug)]
struct Input {
    signature: SignatureInput,
    public_key: PublicKeyInput,
    signer: Value,
    msg: Vec<u8>,
}

/// Decodes as a Sui secp384r1 authenticator does after it checked the flag and the address, then
/// verifies with `verify`, as Sui does, and with `verify_also_high_s`.
fn decode_and_verify(signature_bytes: &[u8], public_key_bytes: &[u8], msg: &[u8]) -> (bool, bool) {
    let (Ok(signature), Ok(public_key)) = (
        <Secp384r1Signature as ToFromBytes>::from_bytes(signature_bytes),
        Secp384r1PublicKey::from_bytes(public_key_bytes),
    ) else {
        return (false, false);
    };
    (
        public_key.verify(msg, &signature).is_ok(),
        public_key.verify_also_high_s(msg, &signature).is_ok(),
    )
}

fuzz_target!(|input: Input| {
    let generated = Secp384r1KeyPair::from_bytes(&input.signer.bytes()).ok();
    let signer = generated.as_ref().unwrap_or(&KEY);
    let honest = signer.sign(&input.msg).as_bytes().to_vec();
    assert!(!is_high_s(&honest), "signed with a high s");
    let signature = input.signature.bytes(signer, &honest);
    let public_key = input.public_key.bytes(signer);

    let (verified, verified_also_high_s) = decode_and_verify(&signature, &public_key, &input.msg);

    // verify_also_high_s verifies the same signatures as ring, and verify those with a low s.
    let ring_verified = decompress(&public_key).is_some_and(|uncompressed| {
        signature.len() == SIG_LENGTH && ring_verify(&uncompressed, &input.msg, &signature)
    });
    assert_eq!(
        verified_also_high_s, ring_verified,
        "verify_also_high_s disagrees with ring"
    );
    assert_eq!(
        verified,
        ring_verified && !is_high_s(&signature),
        "verify disagrees with ring"
    );

    // Under the signer's key, the signer's signature verifies, its high-s twin only with
    // verify_also_high_s, and no other signature does.
    if public_key == signer.public().as_bytes() {
        assert_eq!(
            verified,
            signature == honest,
            "forged or rejected a signature"
        );
        assert_eq!(
            verified_also_high_s,
            signature == honest || signature == negate_s(&honest),
            "forged or rejected a signature with verify_also_high_s"
        );
    }
});

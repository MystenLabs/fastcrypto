// Copyright (c) 2022, Mysten Labs, Inc.
// SPDX-License-Identifier: Apache-2.0

// THIS FILE IS AI-ONLY

//! Decodes bytes as every secp521r1 type, through every decoding path that Sui uses (`from_bytes`,
//! BCS, bincode, JSON, `FromStr` and the `*AsBytes` representations). The bytes are arbitrary or
//! built from values at and near the bounds of the accepted ranges.
//!
//! Invariants: nothing panics; public keys decode iff they are 67 bytes with tag 0x02 or 0x03 and
//! an x-coordinate of a point (`decompress` in the common module) that p521 decodes to that point,
//! which fails only for some keys with a small y; signatures decode iff they are 132 bytes r || s
//! with r and s in [1, n - 1], also with a high s; private keys and key pairs decode iff they are
//! 66 bytes in [1, n - 1], and derive the public key that aws-lc-rs derives; every decoded value
//! keeps its bytes; BCS, bincode, JSON, `FromStr` and the `*AsBytes` types agree with `from_bytes`,
//! and encode decoded values to the bytes they were decoded from.

#![no_main]

#[path = "secp521r1_common.rs"]
mod secp521r1_common;

use arbitrary::Arbitrary;
use fastcrypto::encoding::{Base64, Encoding};
use fastcrypto::secp521r1::{
    Secp521r1KeyPair, Secp521r1PrivateKey, Secp521r1PublicKey, Secp521r1Signature,
};
use fastcrypto::serde_helpers::BytesRepresentation;
use fastcrypto::traits::{KeyPair, ToFromBytes};
use libfuzzer_sys::fuzz_target;
use p521::elliptic_curve::sec1::ToEncodedPoint;
use secp521r1_common::{
    aws_lc_derives, decompress, has_small_y, is_nonzero_scalar, Value, ELEMENT_LENGTH, PK_LENGTH, SIG_LENGTH,
    SK_LENGTH,
};
use serde::de::DeserializeOwned;
use serde::Serialize;
use std::fmt::Debug;
use std::str::FromStr;

#[derive(Arbitrary, Debug)]
enum Base {
    Raw(Vec<u8>),
    /// A compressed public key with this x-coordinate.
    PublicKey {
        odd: bool,
        x: Value,
    },
    /// The signature r || s.
    Signature {
        r: Value,
        s: Value,
    },
    /// The private key with this value.
    PrivateKey(Value),
}

#[derive(Arbitrary, Debug)]
struct Input {
    base: Base,
    /// A byte of the base to replace, and its new value.
    set_byte: Option<(u8, u8)>,
    /// A new length for the base, padding with zeros.
    resize: Option<u8>,
}

impl Input {
    fn bytes(&self) -> Vec<u8> {
        let mut bytes = match &self.base {
            Base::Raw(raw) => raw.clone(),
            Base::PublicKey { odd, x } => [&[0x02 + *odd as u8][..], &x.bytes()].concat(),
            Base::Signature { r, s } => [r.bytes(), s.bytes()].concat(),
            Base::PrivateKey(value) => value.bytes().to_vec(),
        };
        if let (Some((index, value)), false) = (self.set_byte, bytes.is_empty()) {
            let len = bytes.len();
            bytes[index as usize % len] = value;
        }
        if let Some(len) = self.resize {
            bytes.resize(len as usize, 0);
        }
        bytes
    }
}

/// Decodes the data with `from_bytes`, and checks that BCS and bincode (which, unlike BCS, ignores
/// trailing bytes) of a type encoded as a fixed-size array, and JSON, which uses Base64, agree with
/// it, and that a decoded value encodes to the data.
fn decode<T>(data: &[u8], length: usize) -> Option<T>
where
    T: ToFromBytes + Serialize + DeserializeOwned + PartialEq + Debug,
{
    let decoded = T::from_bytes(data).ok();
    assert_eq!(bcs::from_bytes::<T>(data).ok().as_ref(), decoded.as_ref());
    let prefix = data
        .get(..length)
        .and_then(|prefix| T::from_bytes(prefix).ok());
    assert_eq!(bincode::deserialize::<T>(data).ok(), prefix);
    let json = format!("\"{}\"", Base64::encode(data));
    assert_eq!(
        serde_json::from_str::<T>(&json).ok().as_ref(),
        decoded.as_ref()
    );
    if let Some(value) = &decoded {
        assert_eq!(value.as_bytes(), data);
        assert_eq!(bcs::to_bytes(value).unwrap(), data);
        assert_eq!(serde_json::to_string(value).unwrap(), json);
    }
    decoded
}

/// The `*AsBytes` type of length `N` (`Secp521r1PublicKeyAsBytes` is `BytesRepresentation<67>` and
/// `Secp521r1SignatureAsBytes` is `BytesRepresentation<132>`), decoded from BCS and JSON, converts to
/// the value that `from_bytes` decoded the data to, and a decoded value converts back to the data.
fn check_as_bytes<T, const N: usize>(data: &[u8], decoded: Option<&T>)
where
    T: PartialEq + Debug,
    for<'a> T: TryFrom<&'a BytesRepresentation<N>>,
    for<'a> BytesRepresentation<N>: From<&'a T>,
{
    let exact = decoded.filter(|_| data.len() == N);
    let json = format!("\"{}\"", Base64::encode(data));
    for as_bytes in [
        bcs::from_bytes::<BytesRepresentation<N>>(data).ok(),
        serde_json::from_str::<BytesRepresentation<N>>(&json).ok(),
    ] {
        assert_eq!(as_bytes.is_some(), data.len() == N);
        let value = as_bytes.and_then(|as_bytes| T::try_from(&as_bytes).ok());
        assert_eq!(value.as_ref(), exact);
        if let Some(value) = &value {
            assert_eq!(BytesRepresentation::<N>::from(value).0, data);
        }
    }
}

fuzz_target!(|input: Input| {
    let data = &input.bytes()[..];

    // Public keys.
    let pk = decode::<Secp521r1PublicKey>(data, PK_LENGTH);
    check_as_bytes::<_, PK_LENGTH>(data, pk.as_ref());
    match decompress(data) {
        None => assert!(pk.is_none(), "public key decoding"),
        Some(uncompressed) => {
            // p521, the backend of fastcrypto, decodes the key, and fastcrypto accepts it iff the
            // point is the one of the specification. p521 takes the parity of y from a
            // representation that is not always reduced, so for a small y it can give the negated
            // point.
            let p521_point = p521::PublicKey::from_sec1_bytes(data)
                .unwrap()
                .to_encoded_point(false);
            let agrees = p521_point.as_bytes() == uncompressed;
            assert_eq!(pk.is_some(), agrees, "public key decoding");
            assert!(agrees || has_small_y(&uncompressed), "p521 decodes another point");
        }
    }

    // Signatures.
    let sig = decode::<Secp521r1Signature>(data, SIG_LENGTH);
    check_as_bytes::<_, SIG_LENGTH>(data, sig.as_ref());
    let valid = data.len() == SIG_LENGTH
        && is_nonzero_scalar(&data[..ELEMENT_LENGTH])
        && is_nonzero_scalar(&data[ELEMENT_LENGTH..]);
    assert_eq!(sig.is_some(), valid, "signature decoding");

    // Private keys and key pairs.
    let sk = decode::<Secp521r1PrivateKey>(data, SK_LENGTH);
    let kp = decode::<Secp521r1KeyPair>(data, SK_LENGTH);
    assert_eq!(
        sk.is_some(),
        is_nonzero_scalar(data),
        "private key decoding"
    );
    assert_eq!(kp.is_some(), sk.is_some(), "key pair decoding");
    assert_eq!(
        Secp521r1KeyPair::from_str(&Base64::encode(data))
            .ok()
            .as_ref(),
        kp.as_ref()
    );
    if let Some(kp) = kp {
        let uncompressed = decompress(kp.public().as_bytes()).expect("derived an invalid key");
        assert!(
            aws_lc_derives(data, &uncompressed),
            "disagrees with aws-lc-rs"
        );
    }
});

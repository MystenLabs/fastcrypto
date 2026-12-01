// Copyright (c) 2022, Mysten Labs, Inc.
// SPDX-License-Identifier: Apache-2.0

use crate::random_oracle::RandomOracle;
use fastcrypto::groups::bls12381::G2Element;
use fastcrypto::groups::GroupElement;
use fastcrypto::serde_helpers::ToFromByteArray;
use sha3::{Digest, Sha3_512};

//
// Helper functions
//

/// The prefix of Sui's random oracle for the randomness DKG: "dkg {the 32-byte chain id in hex}
/// {epoch}". This is mainnet, epoch 1328.
const SUI_MAINNET_DKG_PREFIX: &str =
    "dkg 35834a8ac17ca48fb14ac8f99c17c98747e95dd07294ae41a46b382246a4499b 1328";

/// The extensions that dkg_v1 adds for dealer 7 and accuser 3, and those that ecies_v1 adds to the
/// encryption oracle.
const DKG_EXTENSIONS: [&str; 3] = [
    "encs 7",
    "recovery of 3 received from 7",
    "nizkpok of secret from 7",
];
const ECIES_EXTENSIONS: [&str; 3] = ["encs", "zk", "g_hat"];

/// The evaluation as the doc of `RandomOracle` describes it: SHA3-512(the length of the prefix
/// as a big-endian u32 || the prefix || the BCS encoding of the input).
fn expected_evaluation(prefix: &str, bcs_input: &[u8]) -> [u8; 64] {
    let mut hasher = Sha3_512::new();
    hasher.update((prefix.len() as u32).to_be_bytes());
    hasher.update(prefix.as_bytes());
    hasher.update(bcs_input);
    hasher.finalize().into()
}

//
// Evaluation tests
//

#[test]
fn test_random_oracle() {
    let ro1 = RandomOracle::new("abc");
    assert_eq!(ro1.evaluate(&"alice"), ro1.evaluate(&"alice"));
    assert_ne!(ro1.evaluate(&"alice"), ro1.evaluate(&"bob"));
    let ro2 = RandomOracle::new("def");
    assert_ne!(ro1.evaluate(&"alice"), ro2.evaluate(&"alice"));
    let ro3 = ro1.extend("def");
    assert_ne!(ro1.evaluate(&"alice"), ro3.evaluate(&"alice"));
}

#[test]
fn test_empty_strings() {
    let ro1 = RandomOracle::new("");
    let ro2 = RandomOracle::new("def");
    assert_ne!(ro1.evaluate(&"alice"), ro2.evaluate(&"alice"));

    let ro3 = ro2.extend("");
    assert_ne!(ro3.evaluate(&"alice"), ro2.evaluate(&"alice"));
}

#[test]
fn test_extend() {
    // Extending appends "-" and the extension to the prefix, once per call.
    let base = RandomOracle::new(SUI_MAINNET_DKG_PREFIX);
    let input = bcs::to_bytes(&"alice").unwrap();
    assert_eq!(
        base.evaluate(&"alice"),
        expected_evaluation(SUI_MAINNET_DKG_PREFIX, &input)
    );
    for dkg_extension in DKG_EXTENSIONS {
        let dkg_ro = base.extend(dkg_extension);
        assert_eq!(
            dkg_ro.evaluate(&"alice"),
            expected_evaluation(&format!("{SUI_MAINNET_DKG_PREFIX}-{dkg_extension}"), &input)
        );
        for ecies_extension in ECIES_EXTENSIONS {
            let prefix = format!("{SUI_MAINNET_DKG_PREFIX}-{dkg_extension}-{ecies_extension}");
            assert_eq!(
                dkg_ro.extend(ecies_extension).evaluate(&"alice"),
                expected_evaluation(&prefix, &input)
            );
        }
    }
}

//
// Regression tests
//

#[test]
fn test_regression() {
    let ro1 = RandomOracle::new("abc");
    assert_eq!(
        ro1.evaluate(&"alice").to_vec(),
        hex::decode("f52f72aac5d40ebb30677b5531ccf7b42dbfaa2b6426c196af72237b96185e4d04412d872deacc64403bf06fd03b3925d3d3b0e7344b983c4189d19c7acce2f2").unwrap()
    );
}

#[test]
fn test_regression_sui_dkg() {
    // The key of the ECIES encryption to receiver 3 in dealer 7's message: the oracle
    // "{prefix}-encs 7-encs" on (3, a G2 point). The index is a usize, which BCS encodes as a u64.
    let ro = RandomOracle::new(SUI_MAINNET_DKG_PREFIX)
        .extend("encs 7")
        .extend("encs");
    let point = G2Element::generator();
    let output = ro.evaluate(&(3usize, point));
    let input = [&3u64.to_le_bytes()[..], &point.to_byte_array()].concat();
    assert_eq!(
        output,
        expected_evaluation(&format!("{SUI_MAINNET_DKG_PREFIX}-encs 7-encs"), &input)
    );
    assert_eq!(
        hex::encode(output),
        "70759e49fdf0fc72c1c0bd6554ad3f276fb0a0dfb5292c726a697c3f101cb7ed46a7889cd625fe5b448a89bc7b87df6a55a32b3c80317c4388ddb2af95dd646b"
    );

    // The recovery oracle of accuser 3 against dealer 7, on a string.
    let ro = RandomOracle::new(SUI_MAINNET_DKG_PREFIX).extend("recovery of 3 received from 7");
    assert_eq!(
        hex::encode(ro.evaluate(&"alice")),
        "fa3fe6f8c75291114cc1f61c4d75c6101a36d41b2876c6fc29e241bf2ef3e78f28604b6dca3d39f788e8dedf9c838a21fa39e9b20762f185904605c202f86929"
    );
}

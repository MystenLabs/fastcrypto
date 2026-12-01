// Copyright (c) 2022, Mysten Labs, Inc.
// SPDX-License-Identifier: Apache-2.0

use crate::random_oracle::RandomOracle;
use fastcrypto::groups::bls12381::G2Element;
use fastcrypto::groups::GroupElement;
use fastcrypto::serde_helpers::ToFromByteArray;
use sha3::{Digest, Sha3_512};
use std::collections::HashSet;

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
fn test_evaluate() {
    // Each oracle with the prefix that its evaluations should use. Extending appends "-" and the
    // extension, once per call.
    let abc = RandomOracle::new("abc");
    let def = RandomOracle::new("def");
    let sui = RandomOracle::new(SUI_MAINNET_DKG_PREFIX);
    let mut oracles = vec![
        (abc.clone(), "abc".to_string()),
        (def.clone(), "def".to_string()),
        (RandomOracle::new(""), String::new()),
        (abc.extend("def"), "abc-def".to_string()),
        (def.extend(""), "def-".to_string()),
        (sui.clone(), SUI_MAINNET_DKG_PREFIX.to_string()),
    ];
    for dkg_extension in DKG_EXTENSIONS {
        let dkg_ro = sui.extend(dkg_extension);
        let dkg_prefix = format!("{SUI_MAINNET_DKG_PREFIX}-{dkg_extension}");
        for ecies_extension in ECIES_EXTENSIONS {
            oracles.push((
                dkg_ro.extend(ecies_extension),
                format!("{dkg_prefix}-{ecies_extension}"),
            ));
        }
        oracles.push((dkg_ro, dkg_prefix));
    }

    let mut outputs = HashSet::new();
    for (ro, prefix) in &oracles {
        for input in ["alice", "bob"] {
            let output = ro.evaluate(&input);
            assert_eq!(output, ro.evaluate(&input));
            assert_eq!(
                output,
                expected_evaluation(prefix, &bcs::to_bytes(&input).unwrap())
            );
            outputs.insert(output);
        }
    }
    // Different prefixes or inputs give different outputs.
    assert_eq!(outputs.len(), 2 * oracles.len());
}

//
// Regression tests
//

#[test]
fn test_regression() {
    // The oracle for the ECIES key of receiver 3 in dealer 7's message is evaluated on (3, a G2
    // point). The index is a usize, which BCS encodes as a u64.
    let point = G2Element::generator();
    assert_eq!(
        bcs::to_bytes(&(3usize, point)).unwrap(),
        [&3u64.to_le_bytes()[..], &point.to_byte_array()].concat()
    );
    let sui = RandomOracle::new(SUI_MAINNET_DKG_PREFIX);
    for (output, expected) in [
        (
            RandomOracle::new("abc").evaluate(&"alice"),
            "f52f72aac5d40ebb30677b5531ccf7b42dbfaa2b6426c196af72237b96185e4d04412d872deacc64403bf06fd03b3925d3d3b0e7344b983c4189d19c7acce2f2",
        ),
        (
            sui.extend("encs 7").extend("encs").evaluate(&(3usize, point)),
            "70759e49fdf0fc72c1c0bd6554ad3f276fb0a0dfb5292c726a697c3f101cb7ed46a7889cd625fe5b448a89bc7b87df6a55a32b3c80317c4388ddb2af95dd646b",
        ),
        (
            sui.extend("recovery of 3 received from 7").evaluate(&"alice"),
            "fa3fe6f8c75291114cc1f61c4d75c6101a36d41b2876c6fc29e241bf2ef3e78f28604b6dca3d39f788e8dedf9c838a21fa39e9b20762f185904605c202f86929",
        ),
    ] {
        assert_eq!(hex::encode(output), expected);
    }
}

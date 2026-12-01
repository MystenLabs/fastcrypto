// Copyright (c) 2022, Mysten Labs, Inc.
// SPDX-License-Identifier: Apache-2.0

use crate::dl_verification::verify_poly_evals;
use crate::ecies_v1::PublicKey;
use crate::nodes::{Node, Nodes};
use crate::polynomial::{Poly, PublicPoly};
use crate::tbls::{PartialSignature, Share};
use crate::types::ShareIndex;
use crate::{tbls::ThresholdBls, types::ThresholdBls12381MinSig};
use fastcrypto::error::FastCryptoError;
use fastcrypto::groups::bls12381::{G1Element, G2Element, Scalar, G1_ELEMENT_BYTE_LENGTH};
use fastcrypto::groups::{GroupElement, HashToGroupElement};
use itertools::Itertools;
use proptest::prelude::*;
use proptest::strategy::ValueTree;
use proptest::test_runner::TestRunner;
use rand::prelude::*;
use std::collections::{BTreeMap, BTreeSet};

type S = ThresholdBls12381MinSig;

//
// Helper functions
//

const SEED: [u8; 32] = [7; 32];

/// The compressed G1 point with x = 4. It is on the curve but not in the prime-order subgroup
/// (same as in fastcrypto's BLS12-381 group tests).
const NON_SUBGROUP_G1: &str = "800000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000004";

/// The compressed identity of G1.
const IDENTITY_G1: &str = "c00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000";

/// The weights of the peers in the tests of Sui's round aggregation, and the threshold. Peer 3 has
/// no shares, like the validators that Sui's weight reduction leaves with weight 0.
const PEER_WEIGHTS: [u16; 5] = [3, 1, 2, 0, 4];
const PEER_THRESHOLD: u16 = 4;

fn share_index(i: u16) -> ShareIndex {
    ShareIndex::new(i).unwrap()
}

/// The message that Sui's validators sign in a randomness round (`RandomnessRound::signature_message`).
fn sui_round_message(round: u64) -> Vec<u8> {
    [
        b"random_beacon round ".as_slice(),
        &bcs::to_bytes(&round).unwrap(),
    ]
    .concat()
}

/// A random polynomial of degree t - 1 and its commitment.
fn polynomials(t: u16, rng: &mut StdRng) -> (Poly<Scalar>, PublicPoly<G2Element>) {
    let private_poly = Poly::<Scalar>::rand(t - 1, rng);
    let public_poly = private_poly.commit();
    (private_poly, public_poly)
}

/// The signature under the secret of the polynomial.
fn full_signature(private_poly: &Poly<Scalar>, msg: &[u8]) -> G1Element {
    G1Element::hash_to_group_element(msg) * private_poly.c0()
}

/// Nodes with the given weights. Only the share ids matter here.
fn nodes(weights: &[u16]) -> Nodes<G2Element> {
    Nodes::new(
        weights
            .iter()
            .enumerate()
            .map(|(id, weight)| Node {
                id: id as u16,
                pk: PublicKey::from(G2Element::generator()),
                weight: *weight,
            })
            .collect(),
    )
    .unwrap()
}

/// The partial signatures of every peer, in share id order, as Sui's validators send them.
fn honest_partial_signatures(
    nodes: &Nodes<G2Element>,
    private_poly: &Poly<Scalar>,
    msg: &[u8],
) -> BTreeMap<u16, Vec<PartialSignature<G1Element>>> {
    nodes
        .iter()
        .map(|node| {
            let shares = nodes
                .share_ids_of(node.id)
                .unwrap()
                .into_iter()
                .map(|index| private_poly.eval(index));
            (node.id, S::partial_sign_batch(shares, msg))
        })
        .collect()
}

/// Sui's checks of the partial signatures that a peer sends for a round (sui-network randomness
/// `receive_partial_signatures`): one BCS-encoded partial signature per share of the peer, with
/// exactly the peer's share ids, in order.
fn sui_decode(
    bytes: &[Vec<u8>],
    expected_share_ids: &[ShareIndex],
) -> Option<Vec<PartialSignature<G1Element>>> {
    if bytes.len() != expected_share_ids.len() {
        return None;
    }
    let partial_sigs = bytes
        .iter()
        .map(|b| bcs::from_bytes::<PartialSignature<G1Element>>(b))
        .collect::<Result<Vec<_>, _>>()
        .ok()?;
    partial_sigs
        .iter()
        .map(|s| s.index)
        .eq(expected_share_ids.iter().copied())
        .then_some(partial_sigs)
}

/// Sui's aggregation of a round (sui-network randomness `maybe_aggregate_partial_signatures`):
/// aggregate the first t partial signatures in peer order, and if the result doesn't verify, drop
/// every peer whose partial signatures fail `partial_verify_batch` and aggregate again. Returns the
/// signature, if any, and the dropped peers.
fn sui_aggregate(
    vss_pk: &PublicPoly<G2Element>,
    t: u16,
    msg: &[u8],
    peers: &mut BTreeMap<u16, Vec<PartialSignature<G1Element>>>,
) -> (Option<G1Element>, BTreeSet<u16>) {
    let mut dropped = BTreeSet::new();
    let Ok(sig) = S::aggregate(t, peers.values().flatten()) else {
        return (None, dropped);
    };
    if S::verify(&vss_pk.c0(), msg, &sig).is_ok() {
        return (Some(sig), dropped);
    }
    peers.retain(|peer, partial_sigs| {
        let valid =
            S::partial_verify_batch(vss_pk, msg, partial_sigs.iter(), &mut thread_rng()).is_ok();
        if !valid {
            dropped.insert(*peer);
        }
        valid
    });
    let sig = S::aggregate(t, peers.values().flatten())
        .ok()
        .filter(|sig| S::verify(&vss_pk.c0(), msg, sig).is_ok());
    (sig, dropped)
}

//
// Signing and aggregation tests
//

#[test]
fn test_tbls_e2e() {
    let t = 3;
    let mut rng = StdRng::from_seed(SEED);
    let (private_poly, public_poly) = polynomials(t, &mut rng);

    let share1 = private_poly.eval(share_index(1));
    let share2 = private_poly.eval(share_index(10));
    let share3 = private_poly.eval(share_index(100));
    let share4 = private_poly.eval(share_index(1000));

    let msg = b"test";
    let sig1 = S::partial_sign(&share1, msg);
    let sig2 = S::partial_sign(&share2, msg);
    let sig3 = S::partial_sign(&share3, msg);
    let sig4 = S::partial_sign(&share4, msg);

    assert!(S::partial_verify(&public_poly, msg, &sig1).is_ok());
    assert!(S::partial_verify(&public_poly, msg, &sig2).is_ok());
    assert!(S::partial_verify(&public_poly, msg, &sig3).is_ok());
    assert!(S::partial_verify(&public_poly, msg, &sig4).is_ok());

    // Verify should fail with an invalid signature.
    assert!(S::partial_verify(&public_poly, b"other message", &sig1).is_err());
    // Aggregate should fail if we don't have enough signatures.
    assert_eq!(
        S::aggregate(t, [sig1.clone(), sig2.clone()].iter()).unwrap_err(),
        FastCryptoError::NotEnoughInputs
    );
    // Even if duplicated
    assert_eq!(
        S::aggregate(t, [sig1.clone(), sig2.clone(), sig1.clone()].iter()).unwrap_err(),
        FastCryptoError::NotEnoughInputs
    );

    // Signatures should be the same no matter if calculated with the private key or from a
    // threshold of partial signatures.
    let full_sig = S::aggregate(t, [sig1.clone(), sig2.clone(), sig3.clone()].iter()).unwrap();
    assert!(S::verify(&public_poly.c0(), msg, &full_sig).is_ok());
    assert_eq!(
        full_sig,
        S::partial_sign(
            &Share {
                index: share_index(1234),
                value: private_poly.c0()
            },
            msg
        )
        .value
    );
    assert_eq!(full_sig, full_signature(&private_poly, msg));
    // duplicates shouldn't matter
    let another_sig = S::aggregate(
        t,
        [
            sig1.clone(),
            sig2.clone(),
            sig3.clone(),
            sig2.clone(),
            sig2.clone(),
        ]
        .iter(),
    )
    .unwrap();
    assert_eq!(full_sig, another_sig);

    // which subset of partial signatures we use, and in which order, shouldn't matter
    let another_sig = S::aggregate(t, [sig4.clone(), sig2.clone(), sig3.clone()].iter()).unwrap();
    assert_eq!(full_sig, another_sig);
    for permutation in [sig1.clone(), sig2.clone(), sig3.clone()]
        .into_iter()
        .permutations(3)
    {
        assert_eq!(S::aggregate(t, permutation.iter()).unwrap(), full_sig);
    }

    // if one of the partial sigs is invalid, the aggregated sig should be different and invalid
    let mut invalid_sig3 = sig3.clone();
    invalid_sig3.value = G1Element::generator();
    let another_sig =
        S::aggregate(t, [invalid_sig3.clone(), sig2.clone(), sig1.clone()].iter()).unwrap();
    assert_ne!(full_sig, another_sig);
    assert!(S::verify(&public_poly.c0(), msg, &another_sig).is_err());

    // Only the first t unique partial signatures are used, so an invalid one after them doesn't
    // matter.
    let another_sig = S::aggregate(
        t,
        [sig1.clone(), sig2.clone(), sig4, invalid_sig3.clone()].iter(),
    )
    .unwrap();
    assert_eq!(full_sig, another_sig);
    let another_sig = S::aggregate(t, [sig1, sig2, invalid_sig3, sig3].iter()).unwrap();
    assert_ne!(full_sig, another_sig);
}

#[test]
fn test_aggregate_large_indices() {
    // The Lagrange coefficients of the largest indices: no overflow in their computation.
    let t = 3;
    let (private_poly, _) = polynomials(t, &mut StdRng::from_seed(SEED));
    let msg = sui_round_message(0);
    let full_sig = full_signature(&private_poly, &msg);
    for indices in [[65533, 65534, 65535], [1, 32768, 65535], [65535, 2, 1]] {
        let shares = indices.map(|i| private_poly.eval(share_index(i)));
        let partial_sigs = S::partial_sign_batch(shares.iter(), &msg);
        assert_eq!(S::aggregate(t, partial_sigs.iter()).unwrap(), full_sig);
    }
}

#[test]
fn test_verify() {
    let t = 3;
    let (private_poly, public_poly) = polynomials(t, &mut StdRng::from_seed(SEED));
    let msg = sui_round_message(0);
    let sig = full_signature(&private_poly, &msg);
    assert!(S::verify(&public_poly.c0(), &msg, &sig).is_ok());
    assert_eq!(
        S::verify(&public_poly.c0(), &sui_round_message(1), &sig),
        Err(FastCryptoError::InvalidSignature)
    );
    assert!(S::verify(public_poly.coefficient(1), &msg, &sig).is_err());
    assert!(S::verify(&public_poly.c0(), &msg, &G1Element::zero()).is_err());
    assert!(S::verify(&public_poly.c0(), &msg, &G1Element::generator()).is_err());
}

//
// Batch verification tests
//

#[test]
fn test_partial_verify_batch() {
    let t = 3;
    let mut rng = StdRng::from_seed(SEED);
    let (private_poly, public_poly) = polynomials(t, &mut rng);

    let share1 = private_poly.eval(share_index(1));
    let share2 = private_poly.eval(share_index(10));
    let share3 = private_poly.eval(share_index(100));
    let shares = [share1, share2, share3];

    let msg = b"test";
    // no sigs should pass
    assert!(S::partial_verify_batch(
        &public_poly,
        msg,
        Vec::<PartialSignature<G1Element>>::new().iter(),
        &mut rng
    )
    .is_ok());
    // standard sigs should pass
    let sigs = S::partial_sign_batch(shares.iter(), msg);
    assert!(S::partial_verify_batch(&public_poly, msg, sigs.iter(), &mut rng).is_ok());
    // even if repeated
    let mut sigs = S::partial_sign_batch(shares.iter(), msg);
    sigs[0] = sigs[2].clone();
    assert!(S::partial_verify_batch(&public_poly, msg, sigs.iter(), &mut rng).is_ok());
    // different msg should fail
    assert!(
        S::partial_verify_batch(&public_poly, b"other message", sigs.iter(), &mut rng).is_err()
    );
    // invalid signatures according to the polynomial should fail
    let mut sigs = S::partial_sign_batch(shares.iter(), msg);
    (sigs[0].index, sigs[1].index) = (sigs[1].index, sigs[0].index);
    assert!(S::partial_verify_batch(&public_poly, msg, sigs.iter(), &mut rng).is_err());
    // identity as the signature should fail
    let mut sigs = S::partial_sign_batch(shares.iter(), msg);
    sigs[1].value = G1Element::zero();
    assert!(S::partial_verify_batch(&public_poly, msg, sigs.iter(), &mut rng).is_err());
    // generator as the signature should fail
    let mut sigs = S::partial_sign_batch(shares.iter(), msg);
    sigs[1].value = G1Element::generator();
    assert!(S::partial_verify_batch(&public_poly, msg, sigs.iter(), &mut rng).is_err());
    // even if the sum of sigs is ok, should fail since not consistent with the polynomial
    let mut sigs = S::partial_sign_batch(shares.iter(), msg);
    sigs[0].value -= G1Element::generator();
    sigs[1].value += G1Element::generator();
    assert!(S::partial_verify_batch(&public_poly, msg, sigs.iter(), &mut rng).is_err());
    // all invalid should fail
    let sigs = S::partial_sign_batch(shares.iter(), b"other message");
    assert!(S::partial_verify_batch(&public_poly, msg, sigs.iter(), &mut rng).is_err());
}

#[test]
fn test_verify_poly_evals() {
    let t = 3;
    let mut rng = StdRng::from_seed(SEED);
    let (private_poly, public_poly) = polynomials(t, &mut rng);
    let evals = |indices: [u16; 3]| indices.map(|i| private_poly.eval(share_index(i)));

    // no evals should pass
    assert!(verify_poly_evals(&[], &public_poly, &mut rng).is_ok());
    // standard evals should pass
    assert!(verify_poly_evals(&evals([1, 10, 100]), &public_poly, &mut rng).is_ok());
    // even if repeated
    assert!(verify_poly_evals(&evals([1, 10, 10]), &public_poly, &mut rng).is_ok());
    // invalid evals according to the polynomial should fail
    let mut shares = evals([1, 10, 100]);
    (shares[0].index, shares[1].index) = (shares[1].index, shares[0].index);
    assert!(verify_poly_evals(&shares, &public_poly, &mut rng).is_err());
    // identity as the eval should fail
    let mut shares = evals([1, 10, 100]);
    shares[0].value = Scalar::zero();
    assert!(verify_poly_evals(&shares, &public_poly, &mut rng).is_err());
    // generator as the eval should fail
    let mut shares = evals([1, 10, 100]);
    shares[0].value = Scalar::generator();
    assert!(verify_poly_evals(&shares, &public_poly, &mut rng).is_err());
    // even if the sum of evals is ok, should fail since not consistent with the polynomial
    let mut shares = evals([1, 10, 100]);
    shares[0].value += Scalar::generator();
    shares[1].value -= Scalar::generator();
    assert!(verify_poly_evals(&shares, &public_poly, &mut rng).is_err());
}

//
// Serialization tests
//

#[test]
fn test_partial_signature_bcs() {
    let (private_poly, public_poly) = polynomials(3, &mut StdRng::from_seed(SEED));
    let msg = sui_round_message(0);
    let sig = S::partial_sign(&private_poly.eval(share_index(5)), &msg);

    // The index as a little-endian u16, then the compressed point.
    let bytes = bcs::to_bytes(&sig).unwrap();
    assert_eq!(bytes.len(), 2 + G1_ELEMENT_BYTE_LENGTH);
    assert_eq!(bytes[..2], [5, 0]);
    assert_eq!(bytes[2..], bcs::to_bytes(&sig.value).unwrap());
    let decode = |bytes: &[u8]| bcs::from_bytes::<PartialSignature<G1Element>>(bytes);
    assert_eq!(decode(&bytes).unwrap(), sig);

    // Index 0 is rejected, and any other index decodes.
    assert!(decode(&[&[0u8, 0][..], &bytes[2..]].concat()).is_err());
    assert_eq!(
        decode(&[&[0xffu8, 0xff][..], &bytes[2..]].concat())
            .unwrap()
            .index,
        share_index(u16::MAX)
    );

    // Points outside the subgroup are rejected. The identity decodes, and partial verification
    // rejects it.
    let point = |hex_point: &str| [&bytes[..2], &hex::decode(hex_point).unwrap()].concat();
    assert!(decode(&point(NON_SUBGROUP_G1)).is_err());
    let identity = decode(&point(IDENTITY_G1)).unwrap();
    assert_eq!(identity.value, G1Element::zero());
    assert!(S::partial_verify(&public_poly, &msg, &identity).is_err());

    // Wrong lengths are rejected.
    assert!(decode(&bytes[..bytes.len() - 1]).is_err());
    assert!(decode(&[&bytes[..], &[0u8][..]].concat()).is_err());
}

//
// Sui round aggregation tests
//

#[test]
fn test_sui_decode() {
    let nodes = nodes(&PEER_WEIGHTS);
    let (private_poly, _) = polynomials(PEER_THRESHOLD, &mut StdRng::from_seed(SEED));
    let msg = sui_round_message(0);
    let honest = honest_partial_signatures(&nodes, &private_poly, &msg);
    let encode = |sigs: &[PartialSignature<G1Element>]| {
        sigs.iter()
            .map(|s| bcs::to_bytes(s).unwrap())
            .collect::<Vec<_>>()
    };

    for (peer, sigs) in &honest {
        let expected = nodes.share_ids_of(*peer).unwrap();
        assert_eq!(sui_decode(&encode(sigs), &expected).as_ref(), Some(sigs));
    }
    let expected = nodes.share_ids_of(0).unwrap();
    // Too few or too many partial signatures.
    assert!(sui_decode(&encode(&honest[&0][1..]), &expected).is_none());
    assert!(sui_decode(
        &encode(&[&honest[&0][..], &honest[&1][..]].concat()),
        &expected
    )
    .is_none());
    // Another peer's valid partial signatures, or the right ones in another order.
    assert!(sui_decode(&encode(&honest[&4][..3]), &expected).is_none());
    let mut reversed = honest[&0].clone();
    reversed.reverse();
    assert!(sui_decode(&encode(&reversed), &expected).is_none());
}

#[test]
fn test_sui_aggregate() {
    let nodes = nodes(&PEER_WEIGHTS);
    let t = PEER_THRESHOLD;
    let (private_poly, public_poly) = polynomials(t, &mut StdRng::from_seed(SEED));
    let msg = sui_round_message(0);
    let full_sig = full_signature(&private_poly, &msg);
    let honest = honest_partial_signatures(&nodes, &private_poly, &msg);
    let run = |corrupted: &[(u16, usize)]| {
        let mut peers = honest.clone();
        for (peer, i) in corrupted {
            peers.get_mut(peer).unwrap()[*i].value += G1Element::generator();
        }
        sui_aggregate(&public_poly, t, &msg, &mut peers)
    };

    // All honest.
    assert_eq!(run(&[]), (Some(full_sig), BTreeSet::new()));
    // A corrupted partial signature among the first t (peers 0 and 1): its peer is dropped and the
    // others still reach t.
    assert_eq!(run(&[(0, 1)]), (Some(full_sig), BTreeSet::from([0])));
    assert_eq!(run(&[(1, 0)]), (Some(full_sig), BTreeSet::from([1])));
    // After the first t, it isn't used and nobody is checked.
    assert_eq!(run(&[(4, 3)]), (Some(full_sig), BTreeSet::new()));
    // Every peer with a corrupted partial signature is dropped once one is used.
    assert_eq!(run(&[(0, 0), (4, 2)]), (None, BTreeSet::from([0, 4])));
    assert_eq!(
        run(&[(1, 0), (2, 1)]),
        (Some(full_sig), BTreeSet::from([1, 2]))
    );

    // Not enough partial signatures yet.
    let mut peers = BTreeMap::from([(0, honest[&0].clone())]);
    assert_eq!(
        sui_aggregate(&public_poly, t, &msg, &mut peers),
        (None, BTreeSet::new())
    );

    // A full signature from a peer is checked with `verify` only.
    assert!(S::verify(&public_poly.c0(), &msg, &full_sig).is_ok());
    assert!(S::verify(&public_poly.c0(), &sui_round_message(1), &full_sig).is_err());
}

//
// Proptests
//

/// How a peer replaces an honest partial signature.
#[derive(Clone, Debug)]
enum Corruption {
    Identity,
    Generator,
    /// The honest signature plus a nonzero multiple of the generator.
    Shift(u64),
    /// The honest signature of the same share on another round.
    OtherRound,
}

#[derive(Clone, Debug)]
struct AggregationInput {
    weights: Vec<u16>,
    t: u16,
    poly_seed: u64,
    /// One entry per share, in share id order.
    corruptions: Vec<Option<Corruption>>,
}

fn arb_aggregation_input() -> impl Strategy<Value = AggregationInput> {
    let corruption = prop_oneof![
        Just(Corruption::Identity),
        Just(Corruption::Generator),
        (1..=u64::MAX).prop_map(Corruption::Shift),
        Just(Corruption::OtherRound),
    ];
    prop::collection::vec(0u16..=4, 2..=6)
        // Thresholds of at least 2, as in Sui's DKG (a polynomial of degree at least 1).
        .prop_filter("total weight at least 2", |w| w.iter().sum::<u16>() >= 2)
        .prop_flat_map(move |weights| {
            let total = weights.iter().sum::<u16>();
            (
                Just(weights),
                2..=total,
                any::<u64>(),
                prop::collection::vec(
                    prop::option::weighted(0.15, corruption.clone()),
                    total as usize,
                ),
            )
        })
        .prop_map(|(weights, t, poly_seed, corruptions)| AggregationInput {
            weights,
            t,
            poly_seed,
            corruptions,
        })
}

/// The result of Sui's aggregation that the input should give: whether a signature is produced,
/// and the dropped peers.
fn expected_aggregation(input: &AggregationInput) -> (bool, BTreeSet<u16>) {
    let owner = |share: usize| {
        let mut end = 0;
        input
            .weights
            .iter()
            .position(|w| {
                end += *w as usize;
                share < end
            })
            .unwrap() as u16
    };
    let corrupted = (0..input.corruptions.len())
        .filter(|i| input.corruptions[*i].is_some())
        .map(owner)
        .collect::<BTreeSet<_>>();
    let total = input.weights.iter().sum::<u16>();
    if input.t > total {
        return (false, BTreeSet::new());
    }
    if input.corruptions[..input.t as usize]
        .iter()
        .all(Option::is_none)
    {
        return (true, BTreeSet::new());
    }
    let honest_weight = (0..input.weights.len() as u16)
        .filter(|peer| !corrupted.contains(peer))
        .map(|peer| input.weights[peer as usize])
        .sum::<u16>();
    (honest_weight >= input.t, corrupted)
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    #[test]
    fn test_sui_aggregate_proptest(input in arb_aggregation_input()) {
        let nodes = nodes(&input.weights);
        let mut rng = StdRng::seed_from_u64(input.poly_seed);
        let (private_poly, public_poly) = polynomials(input.t, &mut rng);
        let msg = sui_round_message(1);
        let other_round = honest_partial_signatures(&nodes, &private_poly, &sui_round_message(2));
        let mut peers = honest_partial_signatures(&nodes, &private_poly, &msg);
        for (peer, partial_sigs) in peers.iter_mut() {
            for (i, sig) in partial_sigs.iter_mut().enumerate() {
                let share = sig.index.get() as usize - 1;
                sig.value = match &input.corruptions[share] {
                    None => sig.value,
                    Some(Corruption::Identity) => G1Element::zero(),
                    Some(Corruption::Generator) => G1Element::generator(),
                    Some(Corruption::Shift(s)) => {
                        sig.value + G1Element::generator() * Scalar::from(*s as u128)
                    }
                    Some(Corruption::OtherRound) => other_round[peer][i].value,
                };
            }
            // Through Sui's decoding.
            let bytes = partial_sigs
                .iter()
                .map(|s| bcs::to_bytes(s).unwrap())
                .collect::<Vec<_>>();
            let expected_share_ids = nodes.share_ids_of(*peer).unwrap();
            let decoded = sui_decode(&bytes, &expected_share_ids);
            prop_assert_eq!(decoded.as_ref(), Some(&*partial_sigs));
        }

        let (sig, dropped) = sui_aggregate(&public_poly, input.t, &msg, &mut peers);
        let (signed, expected_dropped) = expected_aggregation(&input);
        prop_assert_eq!(sig, signed.then(|| full_signature(&private_poly, &msg)));
        prop_assert_eq!(dropped, expected_dropped);
    }
}

#[test]
fn test_proptest_strategies_are_not_vacuous() {
    // The strategy reaches each outcome of Sui's aggregation often enough for 64 cases.
    const SAMPLES: usize = 1000;
    let mut runner = TestRunner::deterministic();
    let inputs = (0..SAMPLES)
        .map(|_| {
            arb_aggregation_input()
                .new_tree(&mut runner)
                .unwrap()
                .current()
        })
        .collect::<Vec<_>>();
    let count = |predicate: &dyn Fn(&AggregationInput, bool, &BTreeSet<u16>) -> bool| {
        inputs
            .iter()
            .filter(|input| {
                let (signed, dropped) = expected_aggregation(input);
                predicate(input, signed, &dropped)
            })
            .count()
    };
    let at_least = |name: &str, hits: usize, min: usize| {
        println!("{name}: {hits}");
        assert!(hits >= min, "{name}: {hits}");
    };
    let corrupted = |input: &AggregationInput| input.corruptions.iter().any(Option::is_some);
    let total = |input: &AggregationInput| input.weights.iter().sum::<u16>();
    at_least(
        "honest, signed",
        count(&|i, signed, _| !corrupted(i) && signed),
        100,
    );
    at_least(
        "corrupted after the first t, signed without checks",
        count(&|i, signed, dropped| corrupted(i) && signed && dropped.is_empty()),
        100,
    );
    at_least(
        "corrupted among the first t, dropped and signed",
        count(&|_, signed, dropped| signed && !dropped.is_empty()),
        100,
    );
    at_least(
        "corrupted among the first t, dropped and not enough left",
        count(&|_, signed, dropped| !signed && !dropped.is_empty()),
        50,
    );
    at_least(
        "a peer with several shares dropped",
        count(&|i, _, dropped| dropped.iter().any(|p| i.weights[*p as usize] > 1)),
        100,
    );
    at_least(
        "zero-weight peers",
        count(&|i, _, _| i.weights.contains(&0)),
        100,
    );
    at_least("t = total weight", count(&|i, _, _| i.t == total(i)), 50);
}

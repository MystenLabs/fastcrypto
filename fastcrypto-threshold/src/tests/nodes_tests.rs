// Copyright (c) 2022, Mysten Labs, Inc.
// SPDX-License-Identifier: Apache-2.0

use crate::ecies_v1;
use crate::nodes::{Node, Nodes};
use fastcrypto::groups::bls12381::G2Element;
use fastcrypto::groups::ristretto255::RistrettoPoint;
use fastcrypto::groups::{FiatShamirChallenge, GroupElement};
use proptest::prelude::*;
use rand::prelude::SliceRandom;
use rand::thread_rng;
use serde::de::DeserializeOwned;
use serde::Serialize;
use std::num::NonZeroU16;
use zeroize::Zeroize;

//
// Helper functions
//

/// Sui's arguments to `Nodes::new_reduced` on mainnet (protocol version 142): the committee's
/// validity threshold (`VALIDITY_THRESHOLD` in sui-types, out of a total voting power of 10,000),
/// `random_beacon_reduction_allowed_delta` and `random_beacon_reduction_lower_bound`.
const SUI_VALIDITY_THRESHOLD: u16 = 3334;
const SUI_ALLOWED_DELTA: u16 = 800;
const SUI_LOWER_BOUND: u16 = 500;
const SUI_TOTAL_VOTING_POWER: u16 = 10_000;

/// The largest divisor `Nodes::new_reduced` tries.
const MAX_DIVISOR: u16 = 40;

/// Sui's reduction of the mainnet voting power in `weight_reduction/data` with the parameters
/// above: the file, the number of validators, the divisor, the reduced total weight, the reduced
/// threshold and the number of validators whose weight is reduced to 0.
#[allow(clippy::type_complexity)]
const SUI_MAINNET_REDUCTIONS: [(&str, usize, u16, u16, u16, usize); 8] = [
    (
        include_str!("../weight_reduction/data/sui_real_all_voting_power_epoch_100_details.txt"),
        105,
        18,
        516,
        186,
        0,
    ),
    (
        include_str!("../weight_reduction/data/sui_real_all_voting_power_epoch_200_details.txt"),
        105,
        16,
        588,
        209,
        0,
    ),
    (
        include_str!("../weight_reduction/data/sui_real_all_voting_power_epoch_400_details.txt"),
        106,
        17,
        545,
        197,
        0,
    ),
    (
        include_str!("../weight_reduction/data/sui_real_all_voting_power_epoch_800_details.txt"),
        116,
        14,
        661,
        239,
        0,
    ),
    (
        include_str!("../weight_reduction/data/sui_real_all_voting_power_epoch_974_details.txt"),
        127,
        12,
        780,
        278,
        4,
    ),
    (
        include_str!("../weight_reduction/data/sui_real_all_voting_power_epoch_1000_details.txt"),
        126,
        12,
        780,
        278,
        3,
    ),
    (
        include_str!("../weight_reduction/data/sui_real_all_voting_power_epoch_1100_details.txt"),
        127,
        13,
        713,
        257,
        3,
    ),
    (
        include_str!("../weight_reduction/data/sui_real_all_voting_power_epoch_1200_details.txt"),
        125,
        14,
        658,
        239,
        5,
    ),
];

fn get_nodes<G>(n: u16) -> Vec<Node<G>>
where
    G: GroupElement + Serialize + DeserializeOwned,
    G::ScalarType: FiatShamirChallenge + Zeroize,
{
    let sk = ecies_v1::PrivateKey::<G>::new(&mut thread_rng());
    let pk = ecies_v1::PublicKey::<G>::from_private_key(&sk);
    (0..n)
        .map(|i| Node {
            id: i,
            pk: pk.clone(),
            weight: if i > 10 { 10 + i % 10 } else { 1 + i },
        })
        .collect()
}

/// Nodes with the given weights and ids 0, 1, ... The reduction doesn't depend on the keys.
fn nodes_with_weights(weights: &[u16]) -> Vec<Node<G2Element>> {
    weights
        .iter()
        .enumerate()
        .map(|(i, weight)| Node {
            id: i as u16,
            pk: ecies_v1::PublicKey::from(G2Element::generator()),
            weight: *weight,
        })
        .collect()
}

/// The voting power column of a file in `weight_reduction/data`.
fn voting_power(file: &str) -> Vec<u16> {
    file.lines()
        .skip(1) // The header.
        .map(|line| line.rsplit(',').next().unwrap().trim().parse().unwrap())
        .collect()
}

/// The divisor that the doc of `Nodes::new_reduced` describes: the largest d in 2..=40 whose
/// rounding loss (the sum of w mod d) is at most `allowed_delta`, among the divisors tried before
/// the reduced total weight first falls below `lower_bound`; 1 if there is none.
fn expected_divisor(weights: &[u16], allowed_delta: u16, lower_bound: u16) -> u16 {
    let mut divisor = 1;
    for d in 2..=MAX_DIVISOR {
        if weights.iter().map(|w| (w / d) as u32).sum::<u32>() < lower_bound as u32 {
            break;
        }
        if weights.iter().map(|w| (w % d) as u32).sum::<u32>() <= allowed_delta as u32 {
            divisor = d;
        }
    }
    divisor
}

/// Checks the output of `Nodes::new_reduced(nodes, t, allowed_delta, lower_bound)` against the
/// doc and returns the divisor.
fn check_reduction<G: GroupElement + Serialize>(
    nodes: &[Node<G>],
    t: u16,
    allowed_delta: u16,
    lower_bound: u16,
    (reduced, reduced_t): &(Nodes<G>, u16),
) -> u16 {
    let weights = nodes.iter().map(|n| n.weight).collect::<Vec<_>>();
    let d = expected_divisor(&weights, allowed_delta, lower_bound);

    // Same nodes and keys, every weight divided by d (rounding down), the threshold divided by d
    // (rounding up).
    let expected = nodes
        .iter()
        .map(|n| Node {
            id: n.id,
            pk: n.pk.clone(),
            weight: n.weight / d,
        })
        .collect::<Vec<_>>();
    assert_eq!(*reduced, Nodes::new(expected).unwrap());
    assert_eq!(*reduced_t, t.div_ceil(d));

    // The loss is at most the allowed delta, and the total weight at least the lower bound.
    let total = weights.iter().map(|w| *w as u32).sum::<u32>();
    let loss = weights.iter().map(|w| (w % d) as u32).sum::<u32>();
    assert_eq!(d as u32 * reduced.total_weight() as u32 + loss, total);
    assert!(d == 1 || loss <= allowed_delta as u32);
    assert!(reduced.total_weight() >= lower_bound);

    // A set of nodes with weight below t stays below the reduced threshold. The nodes that keep
    // the most of their weight (smallest remainder first) are added while the weight stays below t.
    let mut order = (0..nodes.len()).collect::<Vec<_>>();
    order.sort_by_key(|i| weights[*i] % d);
    let (mut weight, mut reduced_weight) = (0u32, 0u32);
    for i in order {
        if weight + weights[i] as u32 >= t as u32 {
            continue;
        }
        weight += weights[i] as u32;
        reduced_weight += (weights[i] / d) as u32;
    }
    assert!(reduced_weight < *reduced_t as u32);
    d
}

/// Checks that the share ids of the nodes, in node order, are 1, 2, ..., total weight, and that
/// `share_id_to_node` maps each share id back to its node.
fn check_share_ids<G: GroupElement + Serialize>(nodes: &Nodes<G>) {
    let mut next = 1u16;
    for node in nodes.iter() {
        let share_ids = nodes.share_ids_of(node.id).unwrap();
        assert_eq!(share_ids.len(), node.weight as usize);
        for share_id in share_ids {
            assert_eq!(share_id.get(), next);
            assert_eq!(nodes.share_id_to_node(&share_id).unwrap(), node);
            next += 1;
        }
    }
    assert_eq!(next - 1, nodes.total_weight());
    assert_eq!(
        nodes.node_ids_iter().collect::<Vec<_>>(),
        (0..nodes.num_nodes() as u16).collect::<Vec<_>>()
    );
    assert!(nodes.share_ids_of(nodes.num_nodes() as u16).is_err());
    assert!(nodes
        .share_id_to_node(&NonZeroU16::new(nodes.total_weight() + 1).unwrap())
        .is_err());
}

//
// Construction tests
//

#[test]
fn test_new_failures() {
    // empty
    let nodes_vec = get_nodes::<G2Element>(0);
    assert!(Nodes::new(nodes_vec).is_err());
    // missing id
    let mut nodes_vec = get_nodes::<G2Element>(20);
    nodes_vec.remove(7);
    assert!(Nodes::new(nodes_vec).is_err());
    // start id is not 0
    let mut nodes_vec = get_nodes::<G2Element>(20);
    nodes_vec.remove(0);
    assert!(Nodes::new(nodes_vec).is_err());
    // duplicate id
    let mut nodes_vec = get_nodes::<G2Element>(20);
    nodes_vec[19].id = 1;
    assert!(Nodes::new(nodes_vec).is_err());
    // too many nodes
    let nodes_vec = get_nodes::<G2Element>(20000);
    assert!(Nodes::new(nodes_vec).is_err());
    // too little
    let nodes_vec: Vec<Node<G2Element>> = Vec::new();
    assert!(Nodes::new(nodes_vec).is_err());
    // too large total weight
    let mut nodes_vec = get_nodes::<G2Element>(20);
    nodes_vec[19].weight = u16::MAX - 5;
    assert!(Nodes::new(nodes_vec).is_err());
    // zero total weight
    let mut nodes_vec = get_nodes::<G2Element>(2);
    nodes_vec[0].weight = 0;
    nodes_vec[1].weight = 0;
    assert!(Nodes::new(nodes_vec).is_err());
}

#[test]
fn test_new_order() {
    // order should not matter
    let mut nodes_vec = get_nodes::<G2Element>(100);
    nodes_vec.shuffle(&mut thread_rng());
    let nodes1 = Nodes::new(nodes_vec.clone()).unwrap();
    nodes_vec.shuffle(&mut thread_rng());
    let nodes2 = Nodes::new(nodes_vec.clone()).unwrap();
    assert_eq!(nodes1, nodes2);
    assert_eq!(nodes1.hash(), nodes2.hash());
}

//
// Share id tests
//

#[test]
fn test_zero_weight() {
    // The basic case
    let nodes_vec = get_nodes::<G2Element>(10);
    let nodes1 = Nodes::new(nodes_vec.clone()).unwrap();
    assert_eq!(
        nodes1
            .share_id_to_node(&NonZeroU16::new(1).unwrap())
            .unwrap()
            .id,
        0
    );
    assert_eq!(
        nodes1
            .share_id_to_node(&NonZeroU16::new(2).unwrap())
            .unwrap()
            .id,
        1
    );
    assert_eq!(
        nodes1.share_ids_of(0).unwrap(),
        vec![NonZeroU16::new(1).unwrap()]
    );

    // first node's weight is 0
    let mut nodes_vec = get_nodes::<G2Element>(10);
    nodes_vec[0].weight = 0;
    let nodes1 = Nodes::new(nodes_vec.clone()).unwrap();
    assert_eq!(
        nodes1
            .share_id_to_node(&NonZeroU16::new(1).unwrap())
            .unwrap()
            .id,
        1
    );
    assert_eq!(
        nodes1
            .share_id_to_node(&NonZeroU16::new(2).unwrap())
            .unwrap()
            .id,
        1
    );
    assert_eq!(nodes1.share_ids_of(0).unwrap(), vec![]);

    // last node's weight is 0
    let mut nodes_vec = get_nodes::<G2Element>(10);
    nodes_vec[9].weight = 0;
    let nodes1 = Nodes::new(nodes_vec.clone()).unwrap();
    assert_eq!(
        nodes1
            .share_id_to_node(&NonZeroU16::new(nodes1.total_weight()).unwrap())
            .unwrap()
            .id,
        8
    );
    assert_eq!(nodes1.share_ids_of(9).unwrap(), vec![]);

    // third node's weight is 0
    let mut nodes_vec = get_nodes::<G2Element>(10);
    nodes_vec[2].weight = 0;
    let nodes1 = Nodes::new(nodes_vec.clone()).unwrap();
    assert_eq!(
        nodes1
            .share_id_to_node(&NonZeroU16::new(4).unwrap())
            .unwrap()
            .id,
        3
    );
    assert_eq!(nodes1.share_ids_of(2).unwrap(), vec![]);
}

#[test]
fn test_interfaces() {
    let nodes_vec = get_nodes::<G2Element>(100);
    let nodes = Nodes::new(nodes_vec.clone()).unwrap();
    assert_eq!(nodes.total_weight(), 1361);
    assert_eq!(nodes.num_nodes(), 100);
    assert!(nodes
        .share_ids_iter()
        .zip(1u16..=5050)
        .all(|(a, b)| a.get() == b));

    assert_eq!(
        nodes
            .share_id_to_node(&NonZeroU16::new(1).unwrap())
            .unwrap(),
        &nodes_vec[0]
    );
    assert_eq!(
        nodes
            .share_id_to_node(&NonZeroU16::new(3).unwrap())
            .unwrap(),
        &nodes_vec[1]
    );
    assert_eq!(
        nodes
            .share_id_to_node(&NonZeroU16::new(4).unwrap())
            .unwrap(),
        &nodes_vec[2]
    );
    assert_eq!(
        nodes
            .share_id_to_node(&NonZeroU16::new(1361).unwrap())
            .unwrap(),
        &nodes_vec[99]
    );
    assert!(nodes
        .share_id_to_node(&NonZeroU16::new(1362).unwrap())
        .is_err());
    assert!(nodes
        .share_id_to_node(&NonZeroU16::new(15051).unwrap())
        .is_err());

    assert_eq!(nodes.node_id_to_node(1).unwrap(), &nodes_vec[1]);
    assert!(nodes.node_id_to_node(100).is_err());

    assert_eq!(
        nodes.share_ids_of(1).unwrap(),
        vec![NonZeroU16::new(2).unwrap(), NonZeroU16::new(3).unwrap()]
    );
    assert!(nodes.share_ids_of(123).is_err());
}

//
// Weight reduction tests
//

#[test]
fn test_new_reduced() {
    for number_of_nodes in [10, 50, 100, 150, 200, 250, 300, 350, 400] {
        let node_vec = get_nodes::<RistrettoPoint>(number_of_nodes);
        let nodes = Nodes::new(node_vec.clone()).unwrap();
        let total = nodes.total_weight();
        let t = total / 3;

        // No divisor loses at most 1, so the nodes are unchanged.
        let output = Nodes::new_reduced(node_vec.clone(), t, 1, 1).unwrap();
        assert_eq!(output, (nodes.clone(), t));
        check_reduction(&node_vec, t, 1, 1, &output);

        // A 10% delta reduces the weights.
        let reduced = Nodes::new_reduced(node_vec.clone(), t, total / 10, 1).unwrap();
        assert!(check_reduction(&node_vec, t, total / 10, 1, &reduced) > 1);
        assert!(reduced.0.total_weight() < total);

        // A lower bound of a third limits the reduction (strictly, with 100 nodes).
        let bounded = Nodes::new_reduced(node_vec.clone(), t, total / 10, total / 3).unwrap();
        check_reduction(&node_vec, t, total / 10, total / 3, &bounded);
        assert!(bounded.0.total_weight() >= reduced.0.total_weight());
        if number_of_nodes == 100 {
            assert!(bounded.0.total_weight() > reduced.0.total_weight());
        }
        assert!(bounded.0.total_weight() < total);
    }
}

#[test]
fn test_new_reduced_edge_cases() {
    // Invalid nodes are rejected, as by `Nodes::new`: zero total weight, a total weight above
    // u16::MAX, no nodes.
    assert!(Nodes::new_reduced(nodes_with_weights(&[0, 0, 0]), 1, 10, 1).is_err());
    assert!(Nodes::new_reduced(nodes_with_weights(&[u16::MAX, 1]), 1, 10, 1).is_err());
    assert!(Nodes::new_reduced(nodes_with_weights(&[]), 1, 10, 1).is_err());

    // One node: the largest divisor that keeps the weight at least the lower bound and loses at
    // most the delta.
    let nodes = nodes_with_weights(&[100]);
    let output = Nodes::new_reduced(nodes.clone(), 34, 0, 1).unwrap();
    assert_eq!(check_reduction(&nodes, 34, 0, 1, &output), 25);
    assert_eq!(output.0.total_weight(), 4);
    assert_eq!(output.1, 2);

    // Weights divisible by 40 and a delta of 0: the largest divisor.
    let nodes = nodes_with_weights(&[400, 800, 0, 1200]);
    let output = Nodes::new_reduced(nodes.clone(), 801, 0, 1).unwrap();
    assert_eq!(check_reduction(&nodes, 801, 0, 1, &output), MAX_DIVISOR);
    assert_eq!(output.1, 21);

    // A lower bound equal to the total weight, or a delta of 0 with odd weights, keeps the nodes.
    let nodes = nodes_with_weights(&[400, 800, 1200]);
    let output = Nodes::new_reduced(nodes.clone(), 801, 2400, 2400).unwrap();
    assert_eq!(check_reduction(&nodes, 801, 2400, 2400, &output), 1);
    let nodes = nodes_with_weights(&[3, 5, 7]);
    let output = Nodes::new_reduced(nodes.clone(), 5, 0, 1).unwrap();
    assert_eq!(check_reduction(&nodes, 5, 0, 1, &output), 1);

    // The loss isn't monotone in d, so a divisor can qualify after a smaller one didn't: with
    // weights 4 and 8, d = 3 loses 3 and d = 4 loses 0.
    let nodes = nodes_with_weights(&[4, 8]);
    let output = Nodes::new_reduced(nodes.clone(), 6, 0, 1).unwrap();
    assert_eq!(check_reduction(&nodes, 6, 0, 1, &output), 4);
    assert_eq!(output.1, 2);
}

#[test]
fn test_new_reduced_sui_mainnet() {
    for (file, number_of_validators, divisor, total_weight, t, zero_weights) in
        SUI_MAINNET_REDUCTIONS
    {
        let weights = voting_power(file);
        assert_eq!(weights.len(), number_of_validators);
        assert_eq!(weights.iter().sum::<u16>(), SUI_TOTAL_VOTING_POWER);

        let nodes = nodes_with_weights(&weights);
        let output = Nodes::new_reduced(
            nodes.clone(),
            SUI_VALIDITY_THRESHOLD,
            SUI_ALLOWED_DELTA,
            SUI_LOWER_BOUND,
        )
        .unwrap();
        assert_eq!(
            check_reduction(
                &nodes,
                SUI_VALIDITY_THRESHOLD,
                SUI_ALLOWED_DELTA,
                SUI_LOWER_BOUND,
                &output
            ),
            divisor
        );
        let (reduced, reduced_t) = output;
        assert_eq!(reduced.total_weight(), total_weight);
        assert_eq!(reduced_t, t);
        assert_eq!(
            reduced.iter().filter(|n| n.weight == 0).count(),
            zero_weights
        );
        check_share_ids(&reduced);

        // Sui's DKG accepts the threshold: 2 <= t <= total weight / 2.
        assert!(reduced_t >= 2 && reduced_t <= reduced.total_weight() / 2);
    }
}

#[test]
fn test_knapsack_reduce() {
    let node_vec = get_nodes::<RistrettoPoint>(100);
    let nodes = Nodes::new(node_vec.clone()).unwrap();
    let w = nodes.total_weight();
    let t = w / 3;
    let delta = w / 10;
    // A valid f: both t + 2f <= W and t + f + delta <= W hold.
    let f = (w - t - delta) / 2;

    let (reduced, new_t, new_f) = Nodes::knapsack_reduce(node_vec.clone(), t, f, delta, 1).unwrap();
    // Structure is preserved: same parties, same keys, no weight grows.
    assert_eq!(reduced.num_nodes(), nodes.num_nodes());
    for (orig, red) in nodes.iter().zip(reduced.iter()) {
        assert_eq!(orig.id, red.id);
        assert_eq!(orig.pk, red.pk);
        assert!(red.weight <= orig.weight);
    }
    // Weights were actually reduced, and the thresholds are consistent.
    assert!(reduced.total_weight() < nodes.total_weight());
    assert!(new_t <= t && new_f <= f);
    assert!(new_t > new_f);
    // Share ids are consistent with the reduced weights.
    let share_count: usize = reduced
        .node_ids_iter()
        .map(|id| reduced.share_ids_of(id).unwrap().len())
        .sum();
    assert_eq!(share_count, reduced.total_weight() as usize);

    // A lower bound equal to the total weight forces the identity weights.
    let (identity, id_t, id_f) = Nodes::knapsack_reduce(node_vec.clone(), t, f, delta, w).unwrap();
    assert_eq!(identity, nodes);
    assert!(id_t <= t && id_f <= f);

    // Invalid parameters are rejected: f >= t, and t + f + delta > W.
    assert!(Nodes::<RistrettoPoint>::knapsack_reduce(node_vec.clone(), t, t, delta, 1).is_err());
    assert!(Nodes::<RistrettoPoint>::knapsack_reduce(node_vec.clone(), t, f, w, 1).is_err());
    // t + 2f > W while t + f + delta <= W: rejected by the t + 2f check alone.
    assert!(Nodes::<RistrettoPoint>::knapsack_reduce(node_vec, w / 2, w / 3, delta, 1).is_err());
}

//
// Proptests
//

/// Weight vectors with a positive total weight of at most 50,000.
fn arb_weights() -> impl Strategy<Value = Vec<u16>> {
    prop_oneof![
        // Small weights, many of them zero.
        prop::collection::vec(prop_oneof![Just(0u16), 0u16..=20], 1..=50),
        // Like Sui's voting power: about 100 validators, most weights between 1 and 300.
        prop::collection::vec(1u16..=300, 80..=130),
        // A few heavy nodes.
        prop::collection::vec(0u16..=5000, 1..=10),
    ]
    // Nodes with a total weight of zero are rejected (see test_new_reduced_edge_cases).
    .prop_filter("positive total weight", |weights| {
        weights.iter().any(|w| *w > 0)
    })
}

/// Weights, and a threshold, an allowed delta and a lower bound up to the total weight.
fn arb_reduction() -> impl Strategy<Value = (Vec<u16>, u16, u16, u16)> {
    arb_weights().prop_flat_map(|weights| {
        let total = weights.iter().sum::<u16>();
        (Just(weights), 1..=total, 0..=total, 1..=total)
    })
}

proptest! {
    #[test]
    fn test_new_reduced_proptest(
        (weights, t, allowed_delta, lower_bound) in arb_reduction(),
        extra_delta in 0u16..=1000,
        extra_lower_bound in 0u16..=1000,
    ) {
        let nodes = nodes_with_weights(&weights);
        let total = weights.iter().sum::<u16>();
        let output = Nodes::new_reduced(nodes.clone(), t, allowed_delta, lower_bound).unwrap();
        let d = check_reduction(&nodes, t, allowed_delta, lower_bound, &output);
        prop_assert!((1..=MAX_DIVISOR).contains(&d));

        // Deterministic.
        prop_assert_eq!(
            &Nodes::new_reduced(nodes.clone(), t, allowed_delta, lower_bound).unwrap(),
            &output
        );

        // A larger delta never reduces less, and a larger lower bound never reduces more.
        let larger_delta = allowed_delta.saturating_add(extra_delta);
        let more = Nodes::new_reduced(nodes.clone(), t, larger_delta, lower_bound).unwrap();
        prop_assert!(check_reduction(&nodes, t, larger_delta, lower_bound, &more) >= d);
        let larger_lower_bound = lower_bound.saturating_add(extra_lower_bound).min(total);
        let less = Nodes::new_reduced(nodes.clone(), t, allowed_delta, larger_lower_bound).unwrap();
        prop_assert!(check_reduction(&nodes, t, allowed_delta, larger_lower_bound, &less) <= d);
        prop_assert!(less.0.total_weight() >= output.0.total_weight());
    }

    #[test]
    fn test_share_ids_proptest(
        weights in prop::collection::vec(prop_oneof![Just(0u16), 0u16..=20], 1..=50)
            // Nodes with a total weight of zero are rejected.
            .prop_filter("positive total weight", |w| w.iter().any(|x| *x > 0)),
        allowed_delta in 0u16..=20,
    ) {
        let nodes = nodes_with_weights(&weights);
        check_share_ids(&Nodes::new(nodes.clone()).unwrap());
        check_share_ids(&Nodes::new_reduced(nodes, 1, allowed_delta, 1).unwrap().0);
    }
}

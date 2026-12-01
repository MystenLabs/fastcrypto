// Copyright (c) 2022, Mysten Labs, Inc.
// SPDX-License-Identifier: Apache-2.0

use crate::ecies_v1;
use crate::nodes::{Node, Nodes};
use fastcrypto::groups::bls12381::G2Element;
use fastcrypto::groups::GroupElement;
use rand::prelude::SliceRandom;
use rand::thread_rng;
use serde::Serialize;
use std::num::NonZeroU16;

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

/// The weights 1, 2, ..., 11, 11, 12, ..., 19, 10, 11, ... of n nodes.
fn weights(n: u16) -> Vec<u16> {
    (0..n)
        .map(|i| if i > 10 { 10 + i % 10 } else { 1 + i })
        .collect()
}

/// Nodes with ids 0, 1, ..., the given weights, and distinct keys (node i has (i + 1)·G).
fn nodes_with_weights(weights: &[u16]) -> Vec<Node<G2Element>> {
    let mut pk = G2Element::zero();
    weights
        .iter()
        .enumerate()
        .map(|(i, weight)| {
            pk += G2Element::generator();
            Node {
                id: i as u16,
                pk: ecies_v1::PublicKey::from(pk),
                weight: *weight,
            }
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

/// Runs `Nodes::new_reduced` on nodes with these weights, checks the output against the doc and
/// returns the divisor, the reduced nodes and the reduced threshold.
fn reduce(
    weights: &[u16],
    t: u16,
    allowed_delta: u16,
    lower_bound: u16,
) -> (u16, Nodes<G2Element>, u16) {
    let nodes = nodes_with_weights(weights);
    let (reduced, reduced_t) =
        Nodes::new_reduced(nodes.clone(), t, allowed_delta, lower_bound).unwrap();
    let d = expected_divisor(weights, allowed_delta, lower_bound);

    // Same nodes and keys, every weight divided by d (rounding down), the threshold divided by d
    // (rounding up).
    let expected = nodes
        .into_iter()
        .map(|n| Node {
            weight: n.weight / d,
            ..n
        })
        .collect();
    assert_eq!(reduced, Nodes::new(expected).unwrap());
    assert_eq!(reduced_t, t.div_ceil(d));

    // The loss is at most the allowed delta, and the total weight at least the lower bound.
    let total = weights.iter().map(|w| *w as u32).sum::<u32>();
    let loss = weights.iter().map(|w| (w % d) as u32).sum::<u32>();
    assert_eq!(d as u32 * reduced.total_weight() as u32 + loss, total);
    assert!(d == 1 || loss <= allowed_delta as u32);
    assert!(reduced.total_weight() >= lower_bound);

    // A set of nodes with weight below t stays below the reduced threshold. The nodes that keep
    // the most of their weight (smallest remainder first) are added while the weight stays below t.
    let mut order = (0..weights.len()).collect::<Vec<_>>();
    order.sort_by_key(|i| weights[*i] % d);
    let (mut weight, mut reduced_weight) = (0u32, 0u32);
    for i in order {
        if weight + weights[i] as u32 >= t as u32 {
            continue;
        }
        weight += weights[i] as u32;
        reduced_weight += (weights[i] / d) as u32;
    }
    assert!(reduced_weight < reduced_t as u32);
    (d, reduced, reduced_t)
}

/// Checks that the share ids of the nodes, in node order, are 1, 2, ..., total weight, that
/// `share_id_to_node` maps each share id back to its node, and that ids out of range are rejected.
fn check_share_ids<G: GroupElement + Serialize>(nodes: &Nodes<G>) {
    let mut next = 1u16;
    for (id, node) in nodes.iter().enumerate() {
        assert_eq!(nodes.node_id_to_node(id as u16).unwrap(), node);
        let share_ids = nodes.share_ids_of(node.id).unwrap();
        assert_eq!(share_ids.len(), node.weight as usize);
        for share_id in share_ids {
            assert_eq!(share_id.get(), next);
            assert_eq!(nodes.share_id_to_node(&share_id).unwrap(), node);
            next += 1;
        }
    }
    let total = nodes.total_weight();
    assert_eq!(next - 1, total);
    assert!(nodes.share_ids_iter().map(|i| i.get()).eq(1..=total));
    assert!(nodes.node_ids_iter().eq(0..nodes.num_nodes() as u16));
    for id in [nodes.num_nodes() as u16, u16::MAX] {
        assert!(nodes.node_id_to_node(id).is_err());
        assert!(nodes.share_ids_of(id).is_err());
    }
    for share_id in [total + 1, u16::MAX] {
        assert!(nodes
            .share_id_to_node(&NonZeroU16::new(share_id).unwrap())
            .is_err());
    }
}

//
// Construction tests
//

#[test]
fn test_new_failures() {
    // empty
    assert!(Nodes::new(nodes_with_weights(&[])).is_err());
    // missing id
    let mut nodes_vec = nodes_with_weights(&weights(20));
    nodes_vec.remove(7);
    assert!(Nodes::new(nodes_vec).is_err());
    // start id is not 0
    let mut nodes_vec = nodes_with_weights(&weights(20));
    nodes_vec.remove(0);
    assert!(Nodes::new(nodes_vec).is_err());
    // duplicate id
    let mut nodes_vec = nodes_with_weights(&weights(20));
    nodes_vec[19].id = 1;
    assert!(Nodes::new(nodes_vec).is_err());
    // too many nodes: at most 1000, here with a total weight that is allowed
    assert!(Nodes::new(nodes_with_weights(&[1; 1000])).is_ok());
    assert!(Nodes::new(nodes_with_weights(&[1; 1001])).is_err());
    // too large total weight
    let mut too_heavy = weights(20);
    too_heavy[19] = u16::MAX - 5;
    assert!(Nodes::new(nodes_with_weights(&too_heavy)).is_err());
    // zero total weight
    assert!(Nodes::new(nodes_with_weights(&[0, 0])).is_err());
}

#[test]
fn test_new_order() {
    // order should not matter
    let mut nodes_vec = nodes_with_weights(&weights(100));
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
fn test_share_ids() {
    let nodes = Nodes::new(nodes_with_weights(&weights(100))).unwrap();
    assert_eq!(nodes.total_weight(), 1361);
    assert_eq!(nodes.num_nodes(), 100);
    assert_eq!(
        nodes.share_ids_of(1).unwrap(),
        [2, 3].map(|i| NonZeroU16::new(i).unwrap())
    );
    check_share_ids(&nodes);

    // A node with weight 0 has no share ids: the first, the last or one in the middle.
    for zero in [0, 9, 2] {
        let mut with_zero = weights(10);
        with_zero[zero] = 0;
        let nodes = Nodes::new(nodes_with_weights(&with_zero)).unwrap();
        assert!(nodes.share_ids_of(zero as u16).unwrap().is_empty());
        check_share_ids(&nodes);
    }
}

//
// Weight reduction tests
//

#[test]
fn test_new_reduced() {
    for number_of_nodes in [10, 50, 100, 150, 200, 250, 300, 350, 400] {
        let weights = weights(number_of_nodes);
        let total = weights.iter().sum::<u16>();
        let t = total / 3;

        // No divisor loses at most 1, so the nodes are unchanged.
        let (d, unchanged, unchanged_t) = reduce(&weights, t, 1, 1);
        assert_eq!(d, 1);
        assert_eq!(unchanged, Nodes::new(nodes_with_weights(&weights)).unwrap());
        assert_eq!(unchanged_t, t);

        // A 10% delta reduces the weights.
        let (d, reduced, _) = reduce(&weights, t, total / 10, 1);
        assert!(d > 1);
        assert!(reduced.total_weight() < total);

        // A lower bound of a third limits the reduction (strictly, with 100 nodes).
        let (_, bounded, _) = reduce(&weights, t, total / 10, total / 3);
        assert!(bounded.total_weight() >= reduced.total_weight());
        if number_of_nodes == 100 {
            assert!(bounded.total_weight() > reduced.total_weight());
        }
        assert!(bounded.total_weight() < total);
    }
}

#[test]
fn test_new_reduced_edge_cases() {
    // Invalid nodes are rejected, as by `Nodes::new`: zero total weight, a total weight above
    // u16::MAX, no nodes.
    for weights in [&[0, 0, 0][..], &[u16::MAX, 1], &[]] {
        assert!(Nodes::new_reduced(nodes_with_weights(weights), 1, 10, 1).is_err());
    }

    // (weights, t, allowed delta, lower bound) and the divisor and reduced threshold.
    for (weights, t, allowed_delta, lower_bound, d, reduced_t) in [
        // One node: the largest divisor that keeps the weight at least the lower bound and loses
        // at most the delta.
        (&[100][..], 34, 0, 1, 25, 2),
        // Weights divisible by 40 and a delta of 0: the largest divisor.
        (&[400, 800, 0, 1200], 801, 0, 1, MAX_DIVISOR, 21),
        // A lower bound equal to the total weight keeps the nodes.
        (&[400, 800, 1200], 801, 2400, 2400, 1, 801),
        // A delta of 0 with weights that have no common divisor keeps the nodes.
        (&[3, 5, 7], 5, 0, 1, 1, 5),
        // The loss isn't monotone in d, so a divisor can qualify after a smaller one didn't: with
        // weights 4 and 8, d = 3 loses 3 and d = 4 loses 0.
        (&[4, 8], 6, 0, 1, 4, 2),
    ] {
        let (divisor, _, threshold) = reduce(weights, t, allowed_delta, lower_bound);
        assert_eq!((divisor, threshold), (d, reduced_t));
    }
}

#[test]
fn test_new_reduced_sui_mainnet() {
    for (file, number_of_validators, divisor, total_weight, t, zero_weights) in
        SUI_MAINNET_REDUCTIONS
    {
        let weights = voting_power(file);
        assert_eq!(weights.len(), number_of_validators);
        assert_eq!(weights.iter().sum::<u16>(), SUI_TOTAL_VOTING_POWER);

        let (d, reduced, reduced_t) = reduce(
            &weights,
            SUI_VALIDITY_THRESHOLD,
            SUI_ALLOWED_DELTA,
            SUI_LOWER_BOUND,
        );
        assert_eq!(d, divisor);
        assert_eq!(reduced.total_weight(), total_weight);
        assert_eq!(reduced_t, t);
        let zeros = reduced.iter().filter(|n| n.weight == 0).count();
        assert_eq!(zeros, zero_weights);
        check_share_ids(&reduced);

        // Sui's DKG accepts the threshold: 2 <= t <= total weight / 2.
        assert!(reduced_t >= 2 && reduced_t <= reduced.total_weight() / 2);
    }
}

#[test]
fn test_knapsack_reduce() {
    let node_vec = nodes_with_weights(&weights(100));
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
    assert!(Nodes::knapsack_reduce(node_vec.clone(), t, t, delta, 1).is_err());
    assert!(Nodes::knapsack_reduce(node_vec.clone(), t, f, w, 1).is_err());
    // t + 2f > W while t + f + delta <= W: rejected by the t + 2f check alone.
    assert!(Nodes::knapsack_reduce(node_vec, w / 2, w / 3, delta, 1).is_err());
}

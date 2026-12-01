// Copyright (c) 2022, Mysten Labs, Inc.
// SPDX-License-Identifier: Apache-2.0

// THIS FILE IS AI-ONLY

//! Runs the partial signatures that peers send for a randomness round through the steps of Sui's
//! randomness network (sui-network `receive_partial_signatures` and
//! `maybe_aggregate_partial_signatures`): the number of partial signatures of the peer, the BCS
//! decoding of each, the check that their share ids are the peer's, in order, then after each
//! peer, `aggregate` of the first t partial signatures, `verify` against the DKG key, and if that
//! fails, `partial_verify_batch` per peer, dropping the peers that fail, and a second `aggregate`
//! and `verify`. The nodes have weights like those of Sui's weight reduction, one of them 0. A
//! peer's input starts from its honest partial signatures or from arbitrary bytes and is then
//! changed: points replaced by the identity, the generator, a point outside the subgroup, a shifted
//! or another round's signature, or arbitrary bytes, indices replaced, bits flipped, entries
//! dropped, swapped or copied from another peer. A full signature from a peer goes through BCS
//! decoding and `verify`.
//!
//! Invariants: nothing panics; a peer's honest partial signatures pass Sui's checks; a signature
//! that Sui accepts is the one under the DKG secret; a dropped peer sent a partial signature other
//! than its honest one, and once a peer is dropped, every such peer is; with at least t honest
//! partial signatures and nothing dropped, a signature is produced; a full signature verifies
//! exactly when it is the honest one.

#![no_main]

use arbitrary::Arbitrary;
use fastcrypto::groups::bls12381::{G1Element, G2Element, Scalar, G1_ELEMENT_BYTE_LENGTH};
use fastcrypto::groups::{GroupElement, HashToGroupElement};
use fastcrypto_threshold::ecies_v1::PublicKey;
use fastcrypto_threshold::nodes::{Node, Nodes};
use fastcrypto_threshold::polynomial::{Poly, PublicPoly};
use fastcrypto_threshold::tbls::{PartialSignature, ThresholdBls};
use fastcrypto_threshold::types::{ShareIndex, ThresholdBls12381MinSig};
use libfuzzer_sys::fuzz_target;
use once_cell::sync::Lazy;
use rand::rngs::StdRng;
use rand::{thread_rng, SeedableRng};
use std::collections::{BTreeMap, BTreeSet};

type S = ThresholdBls12381MinSig;
type Peers = BTreeMap<u16, Vec<PartialSignature<G1Element>>>;

/// The weights of the peers and the threshold.
const WEIGHTS: [u16; 6] = [3, 1, 2, 0, 4, 2];
const T: u16 = 5;
const ROUNDS: usize = 4;

/// Bounds the work per input.
const MAX_PEER_INPUTS: usize = 12;
const MAX_CHANGES: usize = 8;

/// The compressed G1 point with x = 4. It is on the curve but not in the prime-order subgroup.
const NON_SUBGROUP_G1: [u8; G1_ELEMENT_BYTE_LENGTH] = [
    0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 4,
];

struct Round {
    msg: Vec<u8>,
    honest: Peers,
    signature: G1Element,
}

struct Setup {
    nodes: Nodes<G2Element>,
    vss_pk: PublicPoly<G2Element>,
    rounds: Vec<Round>,
}

static SETUP: Lazy<Setup> = Lazy::new(|| {
    let nodes = Nodes::new(
        WEIGHTS
            .iter()
            .enumerate()
            .map(|(id, weight)| Node {
                id: id as u16,
                pk: PublicKey::from(G2Element::generator()),
                weight: *weight,
            })
            .collect(),
    )
    .unwrap();
    let private_poly = Poly::<Scalar>::rand(T - 1, &mut StdRng::from_seed([1; 32]));
    let rounds = (0..ROUNDS as u64)
        .map(|round| {
            // Sui's `RandomnessRound::signature_message`.
            let msg = [
                b"random_beacon round ".as_slice(),
                &bcs::to_bytes(&round).unwrap(),
            ]
            .concat();
            let honest = nodes
                .iter()
                .map(|node| {
                    let shares = nodes
                        .share_ids_of(node.id)
                        .unwrap()
                        .into_iter()
                        .map(|index| private_poly.eval(index));
                    (node.id, S::partial_sign_batch(shares, &msg))
                })
                .collect();
            let signature = G1Element::hash_to_group_element(&msg) * private_poly.c0();
            Round {
                msg,
                honest,
                signature,
            }
        })
        .collect();
    Setup {
        nodes,
        vss_pk: private_poly.commit(),
        rounds,
    }
});

#[derive(Arbitrary, Debug)]
struct Input {
    round: u8,
    /// The peer, modulo the number of peers, and what it sends, in order of arrival.
    peers: Vec<(u8, PeerInput)>,
    full_signature: Option<FullSignature>,
}

#[derive(Arbitrary, Debug)]
enum PeerInput {
    Honest(Vec<Change>),
    Bytes(Vec<Vec<u8>>),
}

/// Positions are taken modulo the number of entries.
#[derive(Arbitrary, Debug)]
enum Change {
    Point(u8, Point),
    Index(u8, u16),
    /// A bit of the entry, modulo its length.
    Flip(u8, u16),
    Drop(u8),
    Swap(u8, u8),
    /// Appends the entry of another peer, both modulo their number.
    Copy(u8, u8),
}

#[derive(Arbitrary, Debug)]
enum Point {
    Identity,
    Generator,
    NonSubgroup,
    /// The honest signature of the entry's position plus this multiple of the generator.
    Shift(u64),
    /// The honest signature of the entry's position on another round, modulo the rounds.
    OtherRound(u8),
    Bytes([u8; G1_ELEMENT_BYTE_LENGTH]),
}

#[derive(Arbitrary, Debug)]
enum FullSignature {
    Honest,
    Point(Point),
    Bytes(Vec<u8>),
}

fn encode(point: &G1Element) -> Vec<u8> {
    bcs::to_bytes(point).unwrap()
}

/// The bytes of a point for the entry at `position` of `peer` in `round`.
fn point_bytes(point: &Point, peer: u16, position: usize, round: usize) -> Vec<u8> {
    let honest = |round: usize| {
        SETUP.rounds[round].honest[&peer]
            .get(position)
            .map_or(G1Element::generator(), |s| s.value)
    };
    match point {
        Point::Identity => encode(&G1Element::zero()),
        Point::Generator => encode(&G1Element::generator()),
        Point::NonSubgroup => NON_SUBGROUP_G1.to_vec(),
        Point::Shift(s) => {
            encode(&(honest(round) + G1Element::generator() * Scalar::from(*s as u128)))
        }
        Point::OtherRound(r) => encode(&honest(*r as usize % ROUNDS)),
        Point::Bytes(bytes) => bytes.to_vec(),
    }
}

/// The bytes that the peer sends.
fn peer_bytes(peer: u16, input: &PeerInput, round: usize) -> Vec<Vec<u8>> {
    let changes = match input {
        PeerInput::Bytes(bytes) => return bytes.clone(),
        PeerInput::Honest(changes) => changes,
    };
    let mut entries = SETUP.rounds[round].honest[&peer]
        .iter()
        .map(|s| bcs::to_bytes(s).unwrap())
        .collect::<Vec<_>>();
    for change in changes.iter().take(MAX_CHANGES) {
        let len = entries.len();
        let at = |i: &u8| *i as usize % len.max(1);
        match change {
            Change::Copy(other, i) => {
                let other = &SETUP.rounds[round].honest[&(*other as u16 % WEIGHTS.len() as u16)];
                if !other.is_empty() {
                    entries.push(bcs::to_bytes(&other[*i as usize % other.len()]).unwrap());
                }
            }
            _ if len == 0 => (),
            Change::Point(i, point) => {
                let entry = &mut entries[at(i)];
                entry.truncate(2);
                entry.extend(point_bytes(point, peer, at(i), round));
            }
            Change::Index(i, index) => {
                let entry = &mut entries[at(i)];
                let n = entry.len().min(2);
                entry[..n].copy_from_slice(&index.to_le_bytes()[..n]);
            }
            Change::Flip(i, bit) => {
                let entry = &mut entries[at(i)];
                if !entry.is_empty() {
                    let bit = *bit as usize % (entry.len() * 8);
                    entry[bit / 8] ^= 1 << (bit % 8);
                }
            }
            Change::Drop(i) => {
                entries.remove(at(i));
            }
            Change::Swap(i, j) => entries.swap(at(i), at(j)),
        }
    }
    entries
}

/// Sui's checks of a peer's partial signatures (`receive_partial_signatures`).
fn sui_decode(
    bytes: &[Vec<u8>],
    expected: &[ShareIndex],
) -> Option<Vec<PartialSignature<G1Element>>> {
    if bytes.len() != expected.len() {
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
        .eq(expected.iter().copied())
        .then_some(partial_sigs)
}

/// Sui's aggregation (`maybe_aggregate_partial_signatures`). Returns the signature, if any, and
/// the dropped peers.
fn sui_aggregate(msg: &[u8], peers: &mut Peers) -> (Option<G1Element>, BTreeSet<u16>) {
    let vss_pk = &SETUP.vss_pk;
    let mut dropped = BTreeSet::new();
    let Ok(sig) = S::aggregate(T, peers.values().flatten()) else {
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
    let sig = S::aggregate(T, peers.values().flatten())
        .ok()
        .filter(|sig| S::verify(&vss_pk.c0(), msg, sig).is_ok());
    (sig, dropped)
}

fuzz_target!(|input: Input| {
    let setup = &*SETUP;
    let round_index = input.round as usize % ROUNDS;
    let round = &setup.rounds[round_index];

    // Sui keeps the latest partial signatures of each peer, and stops once the round has a
    // signature.
    let mut stored = Peers::new();
    for (peer, peer_input) in input.peers.iter().take(MAX_PEER_INPUTS) {
        let peer = *peer as u16 % WEIGHTS.len() as u16;
        let bytes = peer_bytes(peer, peer_input, round_index);
        let expected = setup.nodes.share_ids_of(peer).unwrap();
        let Some(partial_sigs) = sui_decode(&bytes, &expected) else {
            assert!(!matches!(peer_input, PeerInput::Honest(changes) if changes.is_empty()));
            continue;
        };
        stored.insert(peer, partial_sigs);

        let before = stored.clone();
        let (sig, dropped) = sui_aggregate(&round.msg, &mut stored);
        let dishonest = before
            .iter()
            .filter(|(peer, sigs)| **sigs != round.honest[*peer])
            .map(|(peer, _)| *peer)
            .collect::<BTreeSet<_>>();
        if !dropped.is_empty() {
            assert_eq!(dropped, dishonest);
        }
        if let Some(sig) = sig {
            assert_eq!(sig, round.signature);
            break;
        }
        // Without a signature, fewer than t of the stored partial signatures are honest.
        let honest_weight = before
            .iter()
            .filter(|(peer, _)| !dishonest.contains(peer))
            .map(|(_, sigs)| sigs.len())
            .sum::<usize>();
        assert!(honest_weight < T as usize);
    }

    if let Some(full_signature) = &input.full_signature {
        let bytes = match full_signature {
            FullSignature::Honest => encode(&round.signature),
            FullSignature::Point(point) => point_bytes(point, 0, 0, round_index),
            FullSignature::Bytes(bytes) => bytes.clone(),
        };
        if let Ok(sig) = bcs::from_bytes::<G1Element>(&bytes) {
            assert_eq!(
                S::verify(&setup.vss_pk.c0(), &round.msg, &sig).is_ok(),
                sig == round.signature
            );
        } else {
            assert!(!matches!(full_signature, FullSignature::Honest));
        }
    }
});

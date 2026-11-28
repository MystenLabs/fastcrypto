// Copyright (c) 2022, Mysten Labs, Inc.
// SPDX-License-Identifier: Apache-2.0

//! The oracle is `ecvrf_reference`, written from RFC 9381 on the RFC 9496 reference, which shares
//! no code with `vrf::ecvrf` or curve25519-dalek. The fixed vectors were made with fastcrypto.

use crate::ecvrf_reference::{
    self as reference, INVALID_HASH_LENGTH, INVALID_PROOF, INVALID_PUBLIC_KEY, PROOF_LENGTH,
};
use crate::encoding::{Base64, Encoding};
use crate::error::FastCryptoError::{GeneralOpaqueError, InvalidInput};
use crate::ristretto255_reference::{
    decode_scalar, encode_scalar, reduce_scalar, Point, Scalar, GROUP_ORDER,
};
use crate::ristretto255_tests::{arb_bytes, arb_scalar, GROUP_ORDER_MINUS_ONE};
use crate::secp256k1_group_tests::{count, samples};
use crate::test_helpers::verify_serialization;
use crate::vrf::ecvrf::{ECVRFKeyPair, ECVRFPrivateKey, ECVRFProof, ECVRFPublicKey};
use crate::vrf::{VRFKeyPair, VRFProof};
use ark_ff::{One, Zero};
use hex_literal::hex;
use once_cell::sync::Lazy;
use proptest::prelude::*;
use proptest::test_runner::TestRunner;
use rand::rngs::StdRng;
use rand::SeedableRng;
use zeroize::ZeroizeOnDrop;

//
// Helper functions
//

/// A valid proof with its secret key, if known, public key, input and output, as bytes.
#[derive(Clone, Copy, Debug)]
struct Vector {
    sk: Option<[u8; 32]>,
    pk: [u8; 32],
    alpha: &'static [u8],
    proof: [u8; PROOF_LENGTH],
    output: [u8; 64],
}

const VECTORS: [Vector; 3] = [
    // The vector of ecvrf-cli's tests.
    Vector {
        sk: Some(hex!("b057530c45b7b0f4b96f9b21b011072b2a513f45dd9537ad796acf571055550f")),
        pk: hex!("42250302396453b168c42d5b91e162b848b1b4f90f37818cb4798944095de557"),
        alpha: &hex!("01020304"),
        proof: hex!("2640d12c11a372c726348d60ec74ac80320960ba541fb3e66af0a21590c0a75bf5ccf408d5070c5de77f87c733512f575b4a03511d0031dc2e78ab1582fbbef919b52732c8cb1f44b27ad1d1293dec0f"),
        output: hex!("84588b918a6c9f5b8b74e56a305bb1c2d44e73f68457e991a1dc8defd51672c36b07a2fa95b9f1e701d0152b35d373ab8c48468f0de4bb5abfe84504319fd00c"),
    },
    // The vector of Sui's Move tests (sui::ecvrf_tests), without its secret key.
    Vector {
        sk: None,
        pk: hex!("1ea6f0f467574295a2cd5d21a3fd3a712ade354d520d3bd0fe6088d7b7c2e00e"),
        alpha: b"Hello, world!",
        proof: hex!("d8ad2eafb4f2eaf317447726e541359f26dfce248431fe09984fdc73144abb6ceb006c57a29a742eae5a81dd04239870769e310a81046cbbaff8b0bd27a6d6affee167ebba50549b58ffdf9aa192f506"),
        output: hex!("4fad431c7402fa1d4a7652e975aeb9a2b746540eca0b1b1e59c8d19c14a7701918a8249136e355455b8bc73851f7fc62c84f2e39f685b281e681043970026ed8"),
    },
    // The example of Sui's documentation of ECVRF.
    Vector {
        sk: Some(hex!("c0cbc5bf0b2f992fe14fee0327463c7b03d14cbbcb38ce2584d95ee0c112b40b")),
        pk: hex!("928744da5ffa614d65dd1d5659a8e9dd558e68f8565946ef3d54215d90cba015"),
        alpha: b"Hello, world!",
        proof: hex!("18ccf8bf316f00b387fc6e7b26f2d3ddadbf5e9c66d3a30986f12b208108551f9c6da87793a857d79261338a50430074b1dbc7f8f05e492149c51313381248b4229ebdda367146dbbbf95809c7fb330d"),
        output: hex!("2b7e45821d80567761e8bb3fc519efe5ad80cdb4423227289f960319bbcf6eea1aef30c023617d73f589f98272b87563c6669f82b51dafbeb5b9cf3b17c73437"),
    },
];

/// The wrong output of Sui's Move tests.
const INVALID_OUTPUT: &[u8; 64] =
    b"invalid hash, invalid hash, invalid hash, invalid hash, invalid ";

/// Sui's `ecvrf_verify` Move native (sui-move-natives, crypto/ecvrf.rs).
fn sui_ecvrf_verify(hash: &[u8], alpha: &[u8], pk: &[u8], proof: &[u8]) -> Result<bool, u64> {
    let hash: [u8; 64] = hash.try_into().map_err(|_| INVALID_HASH_LENGTH)?;
    let pk = bcs::from_bytes::<ECVRFPublicKey>(pk).map_err(|_| INVALID_PUBLIC_KEY)?;
    let proof = bcs::from_bytes::<ECVRFProof>(proof).map_err(|_| INVALID_PROOF)?;
    Ok(proof.verify_output(alpha, &pk, &hash).is_ok())
}

/// Checks that Sui's native gives the reference's result and returns it. If the key and the proof
/// decode, also checks that `to_hash` hashes gamma, valid or not, and that `verify` agrees with the
/// reference and fails with `InvalidInput` exactly for the identity key.
fn check(hash: &[u8], alpha: &[u8], pk: &[u8], proof: &[u8]) -> Result<bool, u64> {
    let expected = reference::sui_ecvrf_verify(hash, alpha, pk, proof);
    assert_eq!(sui_ecvrf_verify(hash, alpha, pk, proof), expected);
    if let (Ok(key), Ok(decoded)) = (
        bcs::from_bytes::<ECVRFPublicKey>(pk),
        bcs::from_bytes::<ECVRFProof>(proof),
    ) {
        let (gamma, _, _) = reference::decode_proof(proof).unwrap();
        assert_eq!(decoded.to_hash(), reference::proof_to_hash(&gamma));
        let valid = expected == Ok(true) || reference::verify(pk, alpha, proof).is_some();
        let error = if pk == [0; 32] {
            InvalidInput
        } else {
            GeneralOpaqueError
        };
        assert_eq!(
            decoded.verify(alpha, &key),
            if valid { Ok(()) } else { Err(error) }
        );
    }
    expected
}

fn key_pair(sk: &[u8; 32]) -> ECVRFKeyPair {
    ECVRFKeyPair::from(bcs::from_bytes::<ECVRFPrivateKey>(sk).unwrap())
}

fn to_bytes(proof: &ECVRFProof) -> [u8; PROOF_LENGTH] {
    bcs::to_bytes(proof).unwrap().try_into().unwrap()
}

/// The bytes with those at `offset` replaced.
fn replace<const N: usize>(bytes: &[u8; N], offset: usize, new: &[u8]) -> [u8; N] {
    let mut bytes = *bytes;
    bytes[offset..offset + new.len()].copy_from_slice(new);
    bytes
}

/// The bytes with one bit flipped.
fn flip<const N: usize>(bytes: &[u8; N], bit: usize) -> [u8; N] {
    let mut bytes = *bytes;
    bytes[bit / 8] ^= 1 << (bit % 8);
    bytes
}

/// A proof made by the reference, with the given nonce or the RFC's.
fn reference_vector(x: &Scalar, alpha: &'static [u8], k: Option<&Scalar>) -> Vector {
    let proof = match k {
        Some(k) => reference::prove_with_nonce(x, alpha, k),
        None => reference::prove(x, alpha),
    };
    let gamma = Point::decode(proof[..32].try_into().unwrap()).unwrap();
    Vector {
        sk: Some(encode_scalar(x)),
        pk: reference::public_key(x),
        alpha,
        proof,
        output: reference::proof_to_hash(&gamma),
    }
}

/// The scalars x = 1 (whose key is the generator), l - 1 and another one, and two inputs.
fn keys_and_inputs() -> impl Iterator<Item = (Scalar, &'static [u8])> {
    let one = Scalar::one();
    [one, -one, reduce_scalar(b"ecvrf")]
        .into_iter()
        .flat_map(|x| [(x, b"".as_slice()), (x, b"alpha".as_slice())])
}

/// The fixed vectors and proofs made by the reference for [keys_and_inputs].
static VALID: Lazy<Vec<Vector>> = Lazy::new(|| {
    let made = keys_and_inputs().map(|(x, alpha)| reference_vector(&x, alpha, None));
    VECTORS.into_iter().chain(made).collect()
});

/// Valid proofs with the nonces 0 and 1 instead of the RFC's, for [keys_and_inputs].
static OTHER_NONCES: Lazy<Vec<Vector>> = Lazy::new(|| {
    keys_and_inputs()
        .flat_map(|(x, alpha)| {
            [Scalar::zero(), Scalar::one()].map(|k| reference_vector(&x, alpha, Some(&k)))
        })
        .collect()
});

//
// Serialization tests
//

#[test]
fn test_serde() {
    // BCS and bincode encode keys, key pairs and proofs as their bytes, without lengths.
    let vector = &VECTORS[0];
    let sk = vector.sk.unwrap();
    let kp = key_pair(&sk);
    let proof = kp.prove(vector.alpha);
    verify_serialization(&kp.pk, Some(&vector.pk));
    verify_serialization(&kp.sk, Some(&sk));
    verify_serialization(&kp, Some(&[vector.pk, sk].concat()));
    verify_serialization(&proof, Some(&vector.proof));
    let generated = ECVRFKeyPair::generate(&mut StdRng::from_seed([8; 32]));
    verify_serialization(&generated.pk, None);
    verify_serialization(&generated.sk, None);
    verify_serialization(&generated.prove(b""), None);
    verify_serialization(&generated, None);

    // JSON encodes points and scalars as Base64 (see the ristretto255 tests), and c as a list of
    // numbers.
    const KEY_PAIR: &str = r#"{"pk":"QiUDAjlkU7FoxC1bkeFiuEixtPkPN4GMtHmJRAld5Vc=","sk":"sFdTDEW3sPS5b5shsBEHKypRP0XdlTeteWrPVxBVVQ8="}"#;
    const PROOF: &str = r#"{"gamma":"JkDRLBGjcscmNI1g7HSsgDIJYLpUH7PmavCiFZDAp1s=","c":[245,204,244,8,213,7,12,93,231,127,135,199,51,81,47,87],"s":"W0oDUR0AMdwueKsVgvu++Rm1JzLIyx9EsnrR0Sk97A8="}"#;
    assert_eq!(serde_json::to_string(&kp).unwrap(), KEY_PAIR);
    assert_eq!(serde_json::to_string(&proof).unwrap(), PROOF);
    assert_eq!(serde_json::from_str::<ECVRFKeyPair>(KEY_PAIR).unwrap(), kp);
    assert_eq!(serde_json::from_str::<ECVRFProof>(PROOF).unwrap(), proof);
    // c must be 16 numbers below 256.
    for c in ["245,", "245,204,204,", "256,204,"] {
        let changed = PROOF.replacen("245,204,", c, 1);
        assert!(serde_json::from_str::<ECVRFProof>(&changed).is_err());
    }

    // The secret key is not printed, and it is zeroized when dropped.
    let debug = format!("{kp:?} {:?}", kp.sk);
    assert!(debug.contains("<elided secret for ECVRFPrivateKey>"));
    assert!(!debug.contains(&format!("{sk:?}")));
    fn zeroize_on_drop<T: ZeroizeOnDrop>() {}
    zeroize_on_drop::<ECVRFPrivateKey>();
}

#[test]
fn test_decode() {
    let Vector {
        pk,
        alpha,
        proof,
        output,
        ..
    } = VECTORS[0];

    // Sui's native checks the length of the hash, then decodes the key, then the proof.
    for length in 0..=PROOF_LENGTH + 1 {
        let mut bytes = proof.to_vec();
        bytes.resize(length, 0);
        let expected = if length == PROOF_LENGTH {
            Ok(true)
        } else {
            Err(INVALID_PROOF)
        };
        assert_eq!(check(&output, alpha, &pk, &bytes), expected);
    }
    for length in [0, 63, 65] {
        let mut hash = output.to_vec();
        hash.resize(length, 0);
        assert_eq!(check(&hash, alpha, &pk, &proof), Err(INVALID_HASH_LENGTH));
    }
    assert_eq!(
        check(&[0; 63], alpha, &[0; 31], &[]),
        Err(INVALID_HASH_LENGTH)
    );
    assert_eq!(
        check(&output, alpha, &[0; 31], &[]),
        Err(INVALID_PUBLIC_KEY)
    );
    // The identity key decodes, so this is an invalid proof and not an invalid key.
    assert_eq!(check(&output, alpha, &[0; 32], &[]), Err(INVALID_PROOF));

    // Gamma and keys are decoded as points, which the ristretto255 tests cover: the identity and
    // other points decode, and an encoding with the top bit set does not.
    let points = [
        ([0; 32], true),
        (Point::generator().encode(), true),
        (flip(&pk, 255), false),
    ];
    for (encoding, decodes) in points {
        let expected = |error| if decodes { Ok(false) } else { Err(error) };
        let changed = replace(&proof, 0, &encoding);
        assert_eq!(
            check(&output, alpha, &pk, &changed),
            expected(INVALID_PROOF)
        );
        assert_eq!(
            check(&output, alpha, &encoding, &proof),
            expected(INVALID_PUBLIC_KEY)
        );
    }

    // s and secret keys are decoded as canonical scalars, so they are not reduced modulo l. Every c
    // decodes.
    let scalars = [
        ([0; 32], true),
        (GROUP_ORDER_MINUS_ONE, true),
        (GROUP_ORDER, false),
    ];
    for (s, decodes) in scalars {
        let expected = if decodes {
            Ok(false)
        } else {
            Err(INVALID_PROOF)
        };
        assert_eq!(
            check(&output, alpha, &pk, &replace(&proof, 48, &s)),
            expected
        );
    }
    for c in [[0; 16], [0xff; 16]] {
        assert_eq!(
            check(&output, alpha, &pk, &replace(&proof, 32, &c)),
            Ok(false)
        );
    }

    for (sk, decodes) in scalars {
        assert_eq!(bcs::from_bytes::<ECVRFPrivateKey>(&sk).is_ok(), decodes);
    }
}

#[test]
fn test_key_pair_with_other_public_key() {
    // A key pair decodes also if its public key is not G * sk. Proving then hashes the input with
    // that key, so the proofs are valid for neither key.
    let (a, b) = (&VECTORS[0], &VECTORS[2]);
    let sk = a.sk.unwrap();
    let kp: ECVRFKeyPair = bcs::from_bytes(&[b.pk, sk].concat()).unwrap();
    let json = format!(
        r#"{{"pk":"{}","sk":"{}"}}"#,
        Base64::encode(b.pk),
        Base64::encode(sk)
    );
    assert_eq!(serde_json::from_str::<ECVRFKeyPair>(&json).unwrap(), kp);
    assert_ne!(kp, key_pair(&sk));

    let (output, proof) = kp.output(a.alpha);
    let proof = to_bytes(&proof);
    let x = decode_scalar(&sk).unwrap();
    let h = reference::encode_to_curve(&b.pk, a.alpha);
    assert_eq!(proof[..32], (h * x).encode());
    for pk in [a.pk, b.pk] {
        assert_eq!(check(&output, a.alpha, &pk, &proof), Ok(false));
    }
}

//
// Prove and verify tests
//

#[test]
fn test_vectors() {
    for vector in &VECTORS {
        let Vector {
            pk,
            alpha,
            proof,
            output,
            ..
        } = *vector;
        assert_eq!(check(&output, alpha, &pk, &proof), Ok(true));
        assert_eq!(check(INVALID_OUTPUT, alpha, &pk, &proof), Ok(false));

        if let Some(sk) = vector.sk {
            let kp = key_pair(&sk);
            assert_eq!(bcs::to_bytes(&kp.pk).unwrap(), pk);
            let (actual_output, actual_proof) = kp.output(alpha);
            assert_eq!(to_bytes(&actual_proof), proof);
            assert_eq!(actual_output, output);

            let x = decode_scalar(&sk).unwrap();
            assert_eq!(reference::public_key(&x), pk);
            assert_eq!(reference::prove(&x, alpha), proof);
        }
    }
}

#[test]
fn test_prove_and_verify() {
    let mut rng = StdRng::from_seed([7; 32]);
    let kp = ECVRFKeyPair::generate(&mut rng);
    let sk = hex!("76a08a852248c6ce5d94c8e60dfdbdec5ec18fc896e8ab3208e2bbffe5a09e09");
    let pk = hex!("46dc35b41237542a57d48cb0cf48509ccac0d05f04bacd526fe76d4825d45740");
    assert_eq!(bcs::to_bytes(&kp.sk).unwrap(), sk);
    assert_eq!(bcs::to_bytes(&kp.pk).unwrap(), pk);
    assert_ne!(ECVRFKeyPair::generate(&mut rng), kp);
    let x = decode_scalar(&sk).unwrap();
    assert_eq!(reference::public_key(&x), pk);

    // The empty input and the largest vector in Move.
    let mut outputs = vec![];
    for length in [0, 256 * 1024] {
        let alpha = vec![0xab; length];
        let (output, proof) = kp.output(&alpha);
        assert_eq!(proof.to_hash(), output);
        assert_eq!(kp.prove(&alpha), proof);
        let proof = to_bytes(&proof);
        assert_eq!(proof, reference::prove(&x, &alpha));
        assert_eq!(check(&output, &alpha, &pk, &proof), Ok(true));
        outputs.push(output);
    }

    let (input1, input2) = (b"Hello, world!".as_slice(), b"Farewell, world!".as_slice());
    let (output1, proof1) = kp.output(input1);
    let (output2, proof2) = kp.output(input2);
    assert_ne!(output1, output2);
    assert!(proof1.verify_output(input1, &kp.pk, &output1).is_ok());
    assert!(proof2.verify_output(input2, &kp.pk, &output2).is_ok());
    assert_eq!(
        proof1.verify_output(input1, &kp.pk, &output2),
        Err(GeneralOpaqueError)
    );
    assert_eq!(proof1.verify(input2, &kp.pk), Err(GeneralOpaqueError));
    outputs.extend([output1, output2]);
    outputs.sort();
    outputs.dedup();
    assert_eq!(outputs.len(), 4);
}

#[test]
fn test_invalid_proofs() {
    let Vector {
        pk,
        alpha,
        proof,
        output,
        ..
    } = VECTORS[0];
    let key: ECVRFPublicKey = bcs::from_bytes(&pk).unwrap();
    let decoded: ECVRFProof = bcs::from_bytes(&proof).unwrap();
    assert_eq!(decoded.verify_output(alpha, &key, &output), Ok(()));

    // A proof with any part changed is invalid (check also requires GeneralOpaqueError).
    let gamma = Point::decode(proof[..32].try_into().unwrap()).unwrap();
    let s = decode_scalar(proof[48..].try_into().unwrap()).unwrap();
    let one = Scalar::one();
    let changed = [
        replace(&proof, 0, &[0; 32]),
        replace(&proof, 0, &Point::generator().encode()),
        replace(&proof, 0, &(-gamma).encode()),
        replace(&proof, 0, &(gamma + Point::generator()).encode()),
        flip(&proof, 32 * 8),
        flip(&proof, 48 * 8 - 1),
        replace(&proof, 32, &[0; 16]),
        replace(&proof, 48, &[0; 32]),
        replace(&proof, 48, &encode_scalar(&(s + one))),
        replace(&proof, 48, &encode_scalar(&(s - one))),
        replace(&proof, 48, &encode_scalar(&-s)),
    ];
    for changed in changed {
        assert_eq!(check(&output, alpha, &pk, &changed), Ok(false));
    }
    assert_eq!(
        check(&output, &[alpha, &[0]].concat(), &pk, &proof),
        Ok(false)
    );
    assert_eq!(check(&output, &alpha[1..], &pk, &proof), Ok(false));
    assert_eq!(check(&output, alpha, &VECTORS[2].pk, &proof), Ok(false));

    // A wrong output.
    for bit in [0, 511] {
        let wrong = flip(&output, bit);
        assert_eq!(
            decoded.verify_output(alpha, &key, &wrong),
            Err(GeneralOpaqueError)
        );
        assert_eq!(check(&wrong, alpha, &pk, &proof), Ok(false));
    }

    // The identity key is rejected with InvalidInput, also for the proofs of the secret key 0,
    // whose public key it is, and whose gamma is the identity.
    let zero = key_pair(&[0; 32]);
    assert_eq!(bcs::to_bytes(&zero.pk).unwrap(), [0; 32]);
    let (zero_output, zero_proof) = zero.output(alpha);
    assert_eq!(zero_proof.verify(alpha, &zero.pk), Err(InvalidInput));
    assert_eq!(
        zero_proof.verify_output(alpha, &zero.pk, &zero_output),
        Err(InvalidInput)
    );
    let zero_proof = to_bytes(&zero_proof);
    assert_eq!(zero_proof[..32], [0; 32]);
    assert_eq!(check(&zero_output, alpha, &[0; 32], &zero_proof), Ok(false));
    assert_eq!(check(&output, alpha, &[0; 32], &proof), Ok(false));
}

#[test]
fn test_output_is_unique() {
    for vector in VECTORS.iter().filter(|v| v.sk.is_some()) {
        let Vector {
            pk,
            alpha,
            proof,
            output,
            ..
        } = *vector;
        let x = decode_scalar(&vector.sk.unwrap()).unwrap();

        // Whoever knows x can make a valid proof with any nonce. Each has the same gamma, so the
        // output is unique but the proof is not.
        let one = Scalar::one();
        for k in [Scalar::zero(), one, -one, reduce_scalar(&[0xff; 16])] {
            let other = reference::prove_with_nonce(&x, alpha, &k);
            assert_ne!(other, proof);
            assert_eq!(other[..32], proof[..32]);
            assert_eq!(check(&output, alpha, &pk, &other), Ok(true));
        }

        // A proof for another gamma, with c and s computed for it with the secret key, is invalid,
        // also with the output of that gamma.
        let (b, y) = (Point::generator(), Point::generator() * x);
        let h = reference::encode_to_curve(&pk, alpha);
        let k = reference::nonce(&x, &h.encode());
        for gamma in [h * (x + one), h * x + b, b, Point::identity()] {
            let c = reference::challenge([&y, &h, &gamma, &(b * k), &(h * k)]);
            let s = k + reduce_scalar(&c) * x;
            let forged = [gamma.encode().as_slice(), &c, &encode_scalar(&s)].concat();
            let forged_output = reference::proof_to_hash(&gamma);
            assert_eq!(check(&forged_output, alpha, &pk, &forged), Ok(false));
        }
    }
}

//
// Proptests
//

/// The inputs of Sui's native: hash, alpha, key and proof.
type Input = (Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>);

/// Starts from a valid proof, made with the RFC's nonce or another one, and changes nothing (one in
/// four) or one part: gamma (one in six), c or s, the key, the input, the hash, the length of the
/// proof, or one bit of the hash, key or proof. New points and scalars come from [arb_bytes]: canonical and non-canonical
/// encodings, the identity, and integers near l.
fn arb_input() -> impl Strategy<Value = Input> {
    let valid = prop_oneof![
        prop::sample::select(VALID.clone()),
        prop::sample::select(OTHER_NONCES.clone()),
    ];
    // The identity is not among the 32-byte strings of arb_bytes often enough.
    let bytes = prop_oneof![9 => arb_bytes(), 1 => Just([0; 32])];
    (
        valid,
        0..12usize,
        bytes,
        any::<[u8; 16]>(),
        prop::collection::vec(any::<u8>(), 0..70),
        any::<usize>(),
    )
        .prop_map(|(vector, change, bytes, c, other, n)| {
            let mut hash = vector.output.to_vec();
            let mut alpha = vector.alpha.to_vec();
            let mut pk = vector.pk.to_vec();
            let mut proof = vector.proof.to_vec();
            match change {
                0..=2 => (),
                3 | 4 => proof[..32].copy_from_slice(&bytes),
                5 => proof[32..48].copy_from_slice(&c),
                6 => proof[48..].copy_from_slice(&bytes),
                7 => pk = bytes.to_vec(),
                8 => alpha = other,
                9 => hash = other,
                10 => proof.resize(n % (PROOF_LENGTH + 2), 0),
                _ => {
                    let mut all = [hash, pk, proof].concat();
                    let bit = n % (all.len() * 8);
                    all[bit / 8] ^= 1 << (bit % 8);
                    proof = all.split_off(96);
                    pk = all.split_off(64);
                    hash = all;
                }
            }
            (hash, alpha, pk, proof)
        })
}

proptest! {
    // The reference is slow in debug builds.
    #![proptest_config(ProptestConfig::with_cases(64))]

    #[test]
    fn test_verify_proptest((hash, alpha, pk, proof) in arb_input()) {
        // check compares everything with the reference.
        let _ = check(&hash, &alpha, &pk, &proof);
    }

    #[test]
    fn test_prove_proptest(x in arb_scalar(), alpha in prop::collection::vec(any::<u8>(), 0..300)) {
        let kp = key_pair(&encode_scalar(&x));
        let (output, proof) = kp.output(&alpha);
        let expected = reference::prove(&x, &alpha);
        prop_assert_eq!(to_bytes(&proof), expected);
        let pk = reference::public_key(&x);
        prop_assert_eq!(bcs::to_bytes(&kp.pk).unwrap(), pk);
        // Valid, except for x = 0, whose key is the identity.
        prop_assert_eq!(check(&output, &alpha, &pk, &expected), Ok(!x.is_zero()));
    }
}

#[test]
fn test_proptest_strategies_are_not_vacuous() {
    // The strategies hit the edge cases often enough for the 64 cases of the proptests.
    const SAMPLES: usize = 1000;
    let mut runner = TestRunner::deterministic();
    let check = |name: &str, hits: usize, min: usize| {
        println!("{name}: {hits}");
        assert!(hits >= min);
    };

    let inputs = samples(arb_input(), SAMPLES, &mut runner);
    let is = |vectors: &[Vector], (hash, alpha, pk, proof): &Input| {
        vectors.iter().any(|v| {
            v.output == hash[..] && v.alpha == alpha && v.pk == pk[..] && v.proof == proof[..]
        })
    };
    check("valid", count(&inputs, |i| is(&VALID, i)), 70);
    check("other nonce", count(&inputs, |i| is(&OTHER_NONCES, i)), 50);
    check("wrong hash length", count(&inputs, |i| i.0.len() != 64), 40);
    let point = |bytes: &[u8]| <&[u8; 32]>::try_from(bytes).ok().and_then(Point::decode);
    check("invalid key", count(&inputs, |i| point(&i.2).is_none()), 30);
    check("identity key", count(&inputs, |i| i.2 == [0; 32]), 3);
    let full = |i: &Input| i.0.len() == 64 && i.3.len() == PROOF_LENGTH;
    check(
        "wrong proof length",
        count(&inputs, |i| i.3.len() != PROOF_LENGTH),
        40,
    );
    check(
        "invalid gamma",
        count(&inputs, |i| full(i) && point(&i.3[..32]).is_none()),
        70,
    );
    check(
        "identity gamma",
        count(&inputs, |i| full(i) && i.3[..32] == [0; 32]),
        10,
    );
    // Another valid gamma with the c and s of a valid proof.
    let other_gamma = |i: &Input| {
        full(i)
            && point(&i.3[..32]).is_some()
            && VALID
                .iter()
                .chain(OTHER_NONCES.iter())
                .any(|v| v.proof[32..] == i.3[32..] && v.proof[..32] != i.3[..32])
    };
    check("other gamma", count(&inputs, other_gamma), 25);
    let s = |i: &Input| decode_scalar(i.3[48..].try_into().unwrap()).is_none();
    check("s at least l", count(&inputs, |i| full(i) && s(i)), 30);
}

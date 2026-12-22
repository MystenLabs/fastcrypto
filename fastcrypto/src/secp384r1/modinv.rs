// Copyright (c) 2022, Mysten Labs, Inc.
// SPDX-License-Identifier: Apache-2.0

//! Inversion of a secp384r1 scalar in variable time, for signature verification.
//!
//! p384 inverts a scalar in constant time. The binary extended Euclidean algorithm takes less
//! time, but its steps depend on the bits of its input, so it is for public scalars only, which
//! the s of a signature is.

use p384::elliptic_curve::ops::Invert;
use p384::elliptic_curve::Curve;
use p384::{NistP384, NonZeroScalar, Scalar, U384};
use std::cmp::Ordering;

/// Returns the inverse of the scalar.
///
/// The value from [binary_inverse] is used only if its product with the scalar is one, and
/// otherwise the inverse comes from p384. A scalar has one inverse, so the result is the one of
/// p384 in every case, and it does not depend on the correctness of [binary_inverse].
pub(super) fn invert_vartime(scalar: &NonZeroScalar) -> Scalar {
    binary_inverse(&U384::from(**scalar), &NistP384::ORDER)
        .and_then(|inverse| Scalar::from_uint(inverse).into())
        .filter(|inverse| *inverse * **scalar == Scalar::ONE)
        .unwrap_or_else(|| *scalar.invert_vartime())
}

/// Returns the inverse of a modulo an odd modulus, or none if a has no inverse, if a is not
/// smaller than the modulus or if the modulus is even.
///
/// This is the binary algorithm for inversion, Algorithm 2.22 of Hankerson, Menezes and Vanstone,
/// Guide to Elliptic Curve Cryptography. Its steps are shifts, additions and subtractions. The
/// book states it for a prime modulus. For another odd modulus, the function also returns none
/// if a and the modulus have a common divisor.
fn binary_inverse(a: &U384, modulus: &U384) -> Option<U384> {
    if *a == U384::ZERO || a >= modulus || is_even(modulus) {
        return None;
    }
    // (modulus + 1) / 2
    let half = modulus.shr_vartime(1).wrapping_add(&U384::ONE);
    // Returns x / 2 modulo the modulus: x / 2 for an even x, and (x + modulus) / 2 for an odd x,
    // which is (x - 1) / 2 + (modulus + 1) / 2.
    let halve = |x: &U384| {
        if is_even(x) {
            x.shr_vartime(1)
        } else {
            x.shr_vartime(1).wrapping_add(&half)
        }
    };

    // In every step, u = x1 * a and v = x2 * a modulo the modulus, x1 and x2 are smaller than
    // the modulus, u and v are not zero, and they have the greatest common divisor of a and
    // the modulus.
    let (mut u, mut v) = (*a, *modulus);
    let (mut x1, mut x2) = (U384::ONE, U384::ZERO);
    while u != U384::ONE && v != U384::ONE {
        while is_even(&u) {
            u = u.shr_vartime(1);
            x1 = halve(&x1);
        }
        while is_even(&v) {
            v = v.shr_vartime(1);
            x2 = halve(&x2);
        }
        match u.cmp_vartime(&v) {
            Ordering::Greater => {
                u = u.wrapping_sub(&v);
                x1 = x1.sub_mod(&x2, modulus);
            }
            Ordering::Less => {
                v = v.wrapping_sub(&u);
                x2 = x2.sub_mod(&x1, modulus);
            }
            // u is the greatest common divisor of a and the modulus. It is not one: neither u
            // nor v was one at the start of this step, and at most one of them was halved in it.
            Ordering::Equal => return None,
        }
    }
    Some(if u == U384::ONE { x1 } else { x2 })
}

fn is_even(x: &U384) -> bool {
    !x.bit_vartime(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use p384::elliptic_curve::Field;
    use rand::thread_rng;

    #[test]
    fn invert_vartime_matches_p384() {
        let mut scalars = vec![
            Scalar::ONE,
            Scalar::from(2u64),
            -Scalar::ONE,
            Scalar::from(u64::MAX),
        ];
        scalars.extend((0..100).map(|_| Scalar::random(thread_rng())));
        for scalar in scalars {
            let scalar = NonZeroScalar::new(scalar).unwrap();
            let expected = scalar.invert();
            assert_eq!(invert_vartime(&scalar), *expected);
            assert_eq!(
                binary_inverse(&U384::from(*scalar), &NistP384::ORDER),
                Some(U384::from(*expected))
            );
        }
    }

    #[test]
    fn binary_inverse_rejects_values_without_an_inverse() {
        let n = NistP384::ORDER;
        assert_eq!(binary_inverse(&U384::ZERO, &n), None);
        assert_eq!(binary_inverse(&n, &n), None);
        assert_eq!(binary_inverse(&U384::MAX, &n), None);

        let u = U384::from_u64;
        assert_eq!(binary_inverse(&u(2), &u(9)), Some(u(5)));
        assert_eq!(binary_inverse(&u(8), &u(9)), Some(u(8)));
        // Not coprime to the modulus.
        assert_eq!(binary_inverse(&u(3), &u(9)), None);
        assert_eq!(binary_inverse(&u(6), &u(9)), None);
        // An even modulus.
        assert_eq!(binary_inverse(&u(3), &u(8)), None);
        assert_eq!(binary_inverse(&u(1), &u(0)), None);
    }
}

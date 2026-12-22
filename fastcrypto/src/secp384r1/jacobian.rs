// Copyright (c) 2022, Mysten Labs, Inc.
// SPDX-License-Identifier: Apache-2.0

//! Arithmetic on secp384r1 in Jacobian coordinates, for signature verification.
//!
//! A triple (X, Y, Z) with Z != 0 stands for the affine point (X / Z^2, Y / Z^3), and a triple
//! with Z = 0 stands for the identity. A doubling or an addition in these coordinates needs no
//! inversion in the field.
//!
//! The functions of this module branch on the values of their inputs, so they run in variable
//! time. They are for public inputs only, which the inputs of a signature verification are. The
//! field arithmetic is the one of p384.

use super::wnaf::wnaf;
use lazy_static::lazy_static;
use p384::elliptic_curve::sec1::ToEncodedPoint;
use p384::elliptic_curve::Group;
use p384::{AffinePoint, FieldElement, ProjectivePoint, Scalar, U384};
use std::iter::successors;
use std::ops::Neg;

/// A point that is not the identity, in affine coordinates.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(super) struct Affine {
    x: FieldElement,
    y: FieldElement,
}

impl Affine {
    /// Returns none for the identity, which has no affine coordinates.
    pub(super) fn from_p384(point: &AffinePoint) -> Option<Self> {
        let encoded = point.to_encoded_point(false);
        let x = FieldElement::from_bytes(encoded.x()?);
        let y = FieldElement::from_bytes(encoded.y()?);
        Some(Affine {
            x: Option::from(x)?,
            y: Option::from(y)?,
        })
    }
}

impl Neg for Affine {
    type Output = Self;

    fn neg(self) -> Self {
        Affine {
            x: self.x,
            y: -self.y,
        }
    }
}

/// A point in Jacobian coordinates.
#[derive(Clone, Copy)]
pub(super) struct Jacobian {
    x: FieldElement,
    y: FieldElement,
    z: FieldElement,
}

impl From<&Affine> for Jacobian {
    fn from(point: &Affine) -> Self {
        Jacobian {
            x: point.x,
            y: point.y,
            z: FieldElement::ONE,
        }
    }
}

impl Neg for Jacobian {
    type Output = Self;

    fn neg(self) -> Self {
        Jacobian {
            x: self.x,
            y: -self.y,
            z: self.z,
        }
    }
}

impl Jacobian {
    const IDENTITY: Self = Jacobian {
        x: FieldElement::ONE,
        y: FieldElement::ONE,
        z: FieldElement::ZERO,
    };

    fn is_identity(&self) -> bool {
        self.z == FieldElement::ZERO
    }

    /// Returns true if the point is not the identity and the integer x is its affine
    /// x-coordinate.
    pub(super) fn has_x(&self, x: &U384) -> bool {
        // `from_uint` returns none for an integer that is not smaller than p. Such an integer is
        // not a coordinate of a point.
        let Some(x) = Option::<FieldElement>::from(FieldElement::from_uint(*x)) else {
            return false;
        };
        // The affine x-coordinate is X / Z^2. Comparing x * Z^2 with X needs no inversion of Z.
        !self.is_identity() && x * self.z.square() == self.x
    }

    /// Returns the point added to itself.
    ///
    /// The formulas are "dbl-2001-b" of the Explicit-Formulas Database for a curve with a = -3,
    /// with Z3 computed as 2 * Y1 * Z1. They take 4 multiplications and 4 squarings. They hold
    /// for every point, including the identity, for which Z3 is zero.
    fn double(&self) -> Self {
        let zz = self.z.square();
        // 2 * Y1^2
        let yy2 = self.y.square().double();
        // S = 4 * X1 * Y1^2
        let s = self.x.double() * yy2;
        // M = 3 * (X1 - Z1^2) * (X1 + Z1^2), which is 3 * X1^2 + a * Z1^4 for a = -3.
        let t = (self.x - zz) * (self.x + zz);
        let m = t.double() + t;
        // X3 = M^2 - 2 * S
        let x = m.square() - s.double();
        // Y3 = M * (S - X3) - 8 * Y1^4
        let y = m * (s - x) - yy2.square().double();
        // Z3 = 2 * Y1 * Z1
        let z = (self.y * self.z).double();
        Jacobian { x, y, z }
    }

    /// Returns the sum of the point and a point in affine coordinates.
    ///
    /// The formulas are "madd-2004-hmv" of the Explicit-Formulas Database. They take 8
    /// multiplications and 3 squarings. They do not hold if the point is the identity or if the
    /// two points have the same x-coordinate, so these cases are handled apart.
    fn add_affine(&self, rhs: &Affine) -> Self {
        if self.is_identity() {
            return rhs.into();
        }
        let z1z1 = self.z.square();
        // The coordinates of rhs with the Z of the point: (U2 / Z1^2, S2 / Z1^3).
        let u2 = rhs.x * z1z1;
        let s2 = rhs.y * self.z * z1z1;
        let h = u2 - self.x;
        let r = s2 - self.y;
        if h == FieldElement::ZERO {
            // Two points with the same x-coordinate are equal or the negation of each other.
            return if r == FieldElement::ZERO {
                self.double()
            } else {
                Self::IDENTITY
            };
        }
        let hh = h.square();
        let hhh = h * hh;
        let v = self.x * hh;
        let x = r.square() - hhh - v.double();
        let y = r * (v - x) - self.y * hhh;
        let z = self.z * h;
        Jacobian { x, y, z }
    }

    /// Returns the sum of two points.
    ///
    /// The formulas are the addition for Jacobian coordinates in the Explicit-Formulas Database
    /// that takes 12 multiplications and 4 squarings. They do not hold if a point is the identity
    /// or if the two points have the same x-coordinate, so these cases are handled apart.
    fn add(&self, rhs: &Self) -> Self {
        if self.is_identity() {
            return *rhs;
        }
        if rhs.is_identity() {
            return *self;
        }
        let z1z1 = self.z.square();
        let z2z2 = rhs.z.square();
        // The coordinates of the two points with the same Z: (U / (Z1 * Z2)^2, S / (Z1 * Z2)^3).
        let u1 = self.x * z2z2;
        let u2 = rhs.x * z1z1;
        let s1 = self.y * rhs.z * z2z2;
        let s2 = rhs.y * self.z * z1z1;
        let h = u2 - u1;
        let r = s2 - s1;
        if h == FieldElement::ZERO {
            // Two points with the same x-coordinate are equal or the negation of each other.
            return if r == FieldElement::ZERO {
                self.double()
            } else {
                Self::IDENTITY
            };
        }
        let hh = h.square();
        let hhh = h * hh;
        let v = u1 * hh;
        let x = r.square() - hhh - v.double();
        let y = r * (v - x) - s1 * hhh;
        let z = self.z * rhs.z * h;
        Jacobian { x, y, z }
    }
}

/// The width of the non-adjacent form of the scalar that multiplies the generator.
const GENERATOR_WIDTH: usize = 8;

/// The width of the non-adjacent form of the scalar that multiplies the public key.
const KEY_WIDTH: usize = 5;

/// The sizes of the tables of multiples of the two points. A non-zero digit of a width-w form is
/// odd and smaller than 2^(w - 1) in absolute value, and the multiple for a negative digit is the
/// negation of the multiple for its absolute value, so a table holds the 2^(w - 2) odd multiples
/// P, 3P, ..., (2^(w - 1) - 1)P.
const GENERATOR_TABLE_SIZE: usize = 1 << (GENERATOR_WIDTH - 2);
const KEY_TABLE_SIZE: usize = 1 << (KEY_WIDTH - 2);

lazy_static! {
    /// The odd multiples G, 3G, ..., 127G of the generator, computed with p384. None of them is
    /// the identity, because the group order is a prime larger than 127, so the table is present.
    static ref GENERATOR_TABLE: Option<Vec<Affine>> = {
        let double = ProjectivePoint::GENERATOR.double();
        successors(Some(ProjectivePoint::GENERATOR), |multiple| Some(*multiple + double))
            .take(GENERATOR_TABLE_SIZE)
            .map(|multiple| Affine::from_p384(&multiple.to_affine()))
            .collect()
    };
}

/// Returns the odd multiples Q, 3Q, ..., 15Q of the point.
fn odd_multiples(point: &Affine) -> [Jacobian; KEY_TABLE_SIZE] {
    let point = Jacobian::from(point);
    let double = point.double();
    let mut multiple = point;
    let mut table = [point; KEY_TABLE_SIZE];
    for entry in table.iter_mut().skip(1) {
        multiple = multiple.add(&double);
        *entry = multiple;
    }
    table
}

/// Returns digit * P for an odd digit, from a table of the odd multiples P, 3P, 5P, ... of a
/// point P. Returns none if the table has no entry for the digit.
fn lookup<T: Copy + Neg<Output = T>>(table: &[T], digit: i8) -> Option<T> {
    let multiple = *table.get(usize::from(digit.unsigned_abs() >> 1))?;
    Some(if digit > 0 { multiple } else { -multiple })
}

/// Returns u1 * G + u2 * Q, where G is the generator.
///
/// The function goes through the digits of the non-adjacent forms of the two scalars together,
/// from the most significant one, with one doubling for each position and one addition for each
/// non-zero digit. This is Straus's method. The multiples of G come from a table that is computed
/// once, and the multiples of Q from a table that is computed in each call.
///
/// Returns none if a table has no entry for a digit, which does not happen: a digit of a width-w
/// form is smaller than 2^(w - 1) in absolute value, and the tables have 2^(w - 2) entries.
pub(super) fn double_scalar_mul(u1: &Scalar, q: &Affine, u2: &Scalar) -> Option<Jacobian> {
    let generator_table = GENERATOR_TABLE.as_ref()?;
    let key_table = odd_multiples(q);
    let digits1 = wnaf::<GENERATOR_WIDTH>(u1);
    let digits2 = wnaf::<KEY_WIDTH>(u2);

    let mut sum = Jacobian::IDENTITY;
    for (digit1, digit2) in digits1.iter().zip(&digits2).rev() {
        sum = sum.double();
        if *digit1 != 0 {
            sum = sum.add_affine(&lookup(generator_table, *digit1)?);
        }
        if *digit2 != 0 {
            sum = sum.add(&lookup(&key_table, *digit2)?);
        }
    }
    Some(sum)
}

#[cfg(test)]
mod tests {
    use super::*;
    use p384::elliptic_curve::point::DecompressPoint;
    use p384::elliptic_curve::subtle::Choice;
    use p384::elliptic_curve::{Field, PrimeField};
    use p384::FieldBytes;
    use rand::thread_rng;

    // Helper functions

    fn random_point() -> ProjectivePoint {
        ProjectivePoint::GENERATOR * Scalar::random(thread_rng())
    }

    /// The affine coordinates of a p384 point, or none for the identity.
    fn affine(point: &ProjectivePoint) -> Option<Affine> {
        Affine::from_p384(&point.to_affine())
    }

    /// A p384 point in Jacobian coordinates with a random Z.
    fn jacobian(point: &ProjectivePoint) -> Jacobian {
        let z = FieldElement::random(thread_rng());
        match affine(point) {
            Some(Affine { x, y }) => Jacobian {
                x: x * z.square(),
                y: y * z.square() * z,
                z,
            },
            None => Jacobian {
                x: z.square(),
                y: z.square() * z,
                z: FieldElement::ZERO,
            },
        }
    }

    /// The affine coordinates of a point in Jacobian coordinates, or none for the identity.
    fn normalize(point: &Jacobian) -> Option<Affine> {
        let z_inverse = Option::<FieldElement>::from(point.z.invert())?;
        Some(Affine {
            x: point.x * z_inverse.square(),
            y: point.y * z_inverse.square() * z_inverse,
        })
    }

    // Tests

    #[test]
    fn formulas_match_p384() {
        let identity = ProjectivePoint::IDENTITY;
        for _ in 0..5 {
            let (p, q) = (random_point(), random_point());
            // The pairs after the first one are the cases that the addition formulas do not cover.
            for (a, b) in [(p, q), (p, p), (p, -p), (identity, q), (p, identity)] {
                assert_eq!(normalize(&jacobian(&a)), affine(&a));
                assert_eq!(normalize(&-jacobian(&a)), affine(&-a));
                assert_eq!(normalize(&jacobian(&a).double()), affine(&a.double()));
                assert_eq!(
                    normalize(&jacobian(&a).add(&jacobian(&b))),
                    affine(&(a + b))
                );
                if let Some(b_affine) = affine(&b) {
                    assert_eq!(
                        normalize(&jacobian(&a).add_affine(&b_affine)),
                        affine(&(a + b))
                    );
                    assert_eq!(
                        normalize(&jacobian(&a).add_affine(&-b_affine)),
                        affine(&(a - b))
                    );
                }
            }
        }
    }

    #[test]
    fn has_x_compares_the_affine_x_coordinate() {
        let point = random_point();
        let x = affine(&point).unwrap().x.to_canonical();
        assert!(jacobian(&point).has_x(&x));
        assert!(jacobian(&-point).has_x(&x));
        assert!(!jacobian(&point).has_x(&x.wrapping_add(&U384::ONE)));
        assert!(!jacobian(&point.double()).has_x(&x));
        assert!(!jacobian(&ProjectivePoint::IDENTITY).has_x(&x));
        assert!(!Jacobian::IDENTITY.has_x(&U384::ONE));

        // An integer that is not smaller than p is not a coordinate, also if it is one modulo p.
        // The curve has a point with the x-coordinate 0.
        let zero = AffinePoint::decompress(&FieldBytes::default(), Choice::from(0)).unwrap();
        let p = U384::from_be_hex(FieldElement::MODULUS);
        assert!(jacobian(&zero.into()).has_x(&U384::ZERO));
        assert!(!jacobian(&zero.into()).has_x(&p));
        assert!(!jacobian(&zero.into()).has_x(&U384::MAX));
    }

    #[test]
    fn double_scalar_mul_matches_p384() {
        let generator = ProjectivePoint::GENERATOR;
        let scalars = [
            Scalar::ZERO,
            Scalar::ONE,
            -Scalar::ONE,
            Scalar::random(thread_rng()),
        ];
        // With Q = G and Q = -G, the sum meets the cases that the addition formulas do not cover.
        for q in [generator, -generator, random_point()] {
            let q_affine = affine(&q).unwrap();
            for (u1, u2) in itertools::iproduct!(scalars, scalars) {
                assert_eq!(
                    double_scalar_mul(&u1, &q_affine, &u2).map(|point| normalize(&point)),
                    Some(affine(&(generator * u1 + q * u2)))
                );
            }
        }
    }
}

// Copyright (c) 2022, Mysten Labs, Inc.
// SPDX-License-Identifier: Apache-2.0

//! The width-w non-adjacent form (wNAF) of a secp384r1 scalar.
//!
//! The form writes a scalar as a sum of signed digits times powers of two, in which at most one
//! of any w consecutive digits is non-zero. On average one digit in w + 1 is non-zero, so a
//! scalar multiplication that uses the form makes about 384 / (w + 1) additions.
//!
//! The digits are computed in variable time, so the form is for public scalars only.

use p384::Scalar;

/// The number of digits. The form of a 384-bit scalar can be one digit longer than the scalar.
pub(super) const DIGITS: usize = 385;

/// Returns the width-W non-adjacent form of the scalar: digits d_0, ..., d_384 such that the sum
/// of d_i * 2^i is the scalar. A non-zero digit is odd and smaller than 2^(W - 1) in absolute
/// value, and at least W - 1 zeros follow it.
pub(super) fn wnaf<const W: usize>(scalar: &Scalar) -> [i8; DIGITS] {
    // Checked at compile time. A digit of a width up to 8 fits in an i8.
    const { assert!(W >= 2 && W <= 8) };

    let mut bytes: [u8; 48] = scalar.to_bytes().into();
    // Little-endian, so the bit at a position is in the byte at position / 8.
    bytes.reverse();
    // The W bits of the scalar that start at the position. The bits past the end are zero.
    let window = |position: usize| -> i32 {
        let byte = |i: usize| bytes.get(i).map_or(0, |byte| i32::from(*byte));
        let pair = byte(position / 8) | (byte(position / 8 + 1) << 8);
        (pair >> (position % 8)) & ((1 << W) - 1)
    };

    let mut digits = [0; DIGITS];
    // The carry is 0 or 1. A negative digit is the value of its window minus 2^W, and the carry
    // adds the 2^W at the position after the window.
    let mut carry = 0;
    let mut zeros = 0;
    for (position, digit) in digits.iter_mut().enumerate() {
        if zeros > 0 {
            zeros -= 1;
            continue;
        }
        let value = window(position) + carry;
        // An even value gives the digit zero and leaves the carry as it is.
        if value & 1 == 1 {
            // The value is odd and smaller than 2^W. If it is larger than 2^(W - 1), the digit is
            // the value minus 2^W, and the 2^W is carried to the position after the window.
            carry = value >> (W - 1);
            *digit = (value - (carry << W)) as i8;
            zeros = W - 1;
        }
    }
    // No carry is left. A window that reaches past bit 383 is smaller than 2^(W - 1), because
    // the bits past the end are zero, so its digit is positive.
    digits
}

#[cfg(test)]
mod tests {
    use super::*;
    use p384::elliptic_curve::Field;
    use rand::thread_rng;

    fn check<const W: usize>(scalar: &Scalar) {
        let digits = wnaf::<W>(scalar);

        let mut sum = Scalar::ZERO;
        for digit in digits.iter().rev() {
            let magnitude = Scalar::from(u64::from(digit.unsigned_abs()));
            sum = sum.double() + if *digit < 0 { -magnitude } else { magnitude };
        }
        assert_eq!(sum, *scalar);

        let mut zeros_needed = 0;
        for digit in digits {
            if digit == 0 {
                zeros_needed = usize::max(zeros_needed, 1) - 1;
            } else {
                assert_eq!(zeros_needed, 0);
                assert!(digit % 2 != 0 && digit.unsigned_abs() < 1 << (W - 1));
                zeros_needed = W - 1;
            }
        }
    }

    #[test]
    fn digits_represent_the_scalar() {
        let mut scalars = vec![
            Scalar::ZERO,
            Scalar::ONE,
            -Scalar::ONE,
            Scalar::from(u64::MAX),
        ];
        scalars.extend((0..100).map(|_| Scalar::random(thread_rng())));
        for scalar in scalars {
            check::<2>(&scalar);
            check::<5>(&scalar);
            check::<8>(&scalar);
        }
    }
}

// Copyright (c) 2022, Mysten Labs, Inc.
// SPDX-License-Identifier: Apache-2.0

//! Vectors of group elements with element-wise addition.

use crate::groups::{FromXof, HashToGroupElement};
use serde::{Deserialize, Serialize};
use serde_with::serde_as;
use sha3::digest::{ExtendableOutput, Update};
use std::ops::{AddAssign, SubAssign};

/// A vector of `N` elements of `T` with element-wise addition and subtraction.
#[serde_as]
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(bound(serialize = "T: Serialize", deserialize = "T: Deserialize<'de>"))]
pub struct VectorGroup<T, const N: usize> {
    #[serde_as(as = "[_; N]")]
    elements: [T; N],
}

impl<T: Default, const N: usize> Default for VectorGroup<T, N> {
    fn default() -> Self {
        Self {
            elements: std::array::from_fn(|_| T::default()),
        }
    }
}

impl<T: AddAssign, const N: usize> AddAssign for VectorGroup<T, N> {
    fn add_assign(&mut self, other: Self) {
        self.elements
            .iter_mut()
            .zip(other.elements)
            .for_each(|(a, b)| *a += b);
    }
}

impl<T: SubAssign, const N: usize> SubAssign for VectorGroup<T, N> {
    fn sub_assign(&mut self, other: Self) {
        self.elements
            .iter_mut()
            .zip(other.elements)
            .for_each(|(a, b)| *a -= b);
    }
}

/// Domain separation tag for [VectorGroup::hash_to_group_element].
const DST: &[u8] = b"FASTCRYPTO_VECTOR_GROUP_SHAKE256";

impl<T: FromXof, const N: usize> HashToGroupElement for VectorGroup<T, N> {
    /// Elements are sampled one at a time from SHAKE256 of the domain separation tag, the length
    /// `N`, the length of the element tag, the element tag and the message. Lengths are
    /// little-endian u64s.
    fn hash_to_group_element(msg: &[u8]) -> Self {
        let mut xof = sha3::Shake256::default();
        xof.update(DST);
        xof.update(&(N as u64).to_le_bytes());
        xof.update(&(T::TAG.len() as u64).to_le_bytes());
        xof.update(T::TAG);
        xof.update(msg);
        let mut reader = xof.finalize_xof();
        Self {
            elements: std::array::from_fn(|_| {
                T::from_xof(&mut reader).expect("SHAKE256 output is unbounded")
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::groups::zq::{Zq32, Zq64};

    /// Regression tests for [VectorGroup::hash_to_group_element] and the bincode serialization of
    /// its output. The LtHashQ32 and LtHashQ64 digests depend on both.
    #[test]
    fn test_hash_to_group_element_regression() {
        let element = VectorGroup::<Zq32<0xFFFF_FFFB>, 8>::hash_to_group_element(b"Hello");
        assert_eq!(
            hex::encode(bincode::serialize(&element).unwrap()),
            "12c6b92fa7d8432c77843074d537d2cdfae3b080164ca29ceac4e74a8d69f7d8"
        );

        let element =
            VectorGroup::<Zq64<0xFFFF_FFFF_FFFF_FFC5>, 4>::hash_to_group_element(b"Hello");
        assert_eq!(
            hex::encode(bincode::serialize(&element).unwrap()),
            "e9e079de2028cf145ecb2d5a92901b5819b17a70d11460e29a457b5e737c66ed"
        );
    }
}

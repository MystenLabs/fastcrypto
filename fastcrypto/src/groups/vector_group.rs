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
    /// Elements are sampled one at a time from SHAKE256 of the BCS serialization of the tuple
    /// (domain separation tag, `N` as a u64, element tag, message).
    fn hash_to_group_element(msg: &[u8]) -> Self {
        let input = bcs::to_bytes(&(DST, N as u64, T::TAG, msg)).expect("serialization succeeds");
        let mut xof = sha3::Shake256::default();
        xof.update(&input);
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
            "c2954c29f2d838375afc0b595f2a7798d5489d461343995766a8d55caaf4fe37"
        );

        let element =
            VectorGroup::<Zq64<0xFFFF_FFFF_FFFF_FFC5>, 4>::hash_to_group_element(b"Hello");
        assert_eq!(
            hex::encode(bincode::serialize(&element).unwrap()),
            "851e6b5b5021d3bd17a6a7551e1705f05b15bd85be5f4ec44dcd2741aa687d87"
        );
    }
}

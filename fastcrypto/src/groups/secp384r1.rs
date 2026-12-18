// Copyright (c) 2022, Mysten Labs, Inc.
// SPDX-License-Identifier: Apache-2.0

//! Implementations of the traits that the scalar multipliers in [crate::groups::multiplier] need
//! for the points and scalars of the Secp384r1 (aka P-384) curve from the
//! [p384](https://docs.rs/p384) crate. p384 provides the addition.

use crate::groups::multiplier::ToLittleEndianBytes;
use crate::groups::Doubling;
use p384::elliptic_curve::group::Group;
use p384::{ProjectivePoint, Scalar};

impl Doubling for ProjectivePoint {
    fn double(self) -> Self {
        Group::double(&self)
    }
}

impl ToLittleEndianBytes for Scalar {
    fn to_le_bytes(&self) -> Vec<u8> {
        let mut bytes = self.to_bytes().to_vec();
        bytes.reverse();
        bytes
    }
}

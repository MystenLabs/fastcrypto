// Copyright (c) 2022, Mysten Labs, Inc.
// SPDX-License-Identifier: Apache-2.0

//! Integers modulo `Q`.

use crate::error::FastCryptoError;
use crate::groups::RejectionSample;
use serde::{Deserialize, Serialize};
use std::ops::{AddAssign, SubAssign};

/// An integer modulo `Q`, stored as a reduced `u32`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "u32", into = "u32")]
pub struct Zq32<const Q: u32>(u32);

impl<const Q: u32> TryFrom<u32> for Zq32<Q> {
    type Error = FastCryptoError;

    fn try_from(value: u32) -> Result<Self, Self::Error> {
        if value >= Q {
            return Err(FastCryptoError::InvalidInput);
        }
        Ok(Self(value))
    }
}

impl<const Q: u32> From<Zq32<Q>> for u32 {
    fn from(value: Zq32<Q>) -> Self {
        value.0
    }
}

impl<const Q: u32> AddAssign for Zq32<Q> {
    /// Both inputs are below `Q`, so the sum is below 2Q and at most one subtraction of `Q` is
    /// needed.
    fn add_assign(&mut self, other: Self) {
        let (mut s, overflow) = self.0.overflowing_add(other.0);
        // Without overflow, the result is s - Q if s >= Q. With overflow, the sum is s + 2^32 and
        // s < Q, so s.wrapping_sub(Q) gives s + 2^32 - Q.
        if overflow || s >= Q {
            s = s.wrapping_sub(Q);
        }
        self.0 = s;
    }
}

impl<const Q: u32> SubAssign for Zq32<Q> {
    fn sub_assign(&mut self, other: Self) {
        let (d, borrow) = self.0.overflowing_sub(other.0);
        self.0 = if borrow { d.wrapping_add(Q) } else { d };
    }
}

impl<const Q: u32> Zq32<Q> {
    const TAG: [u8; 8] = {
        let q = Q.to_le_bytes();
        [b'Z', b'Q', b'3', b'2', q[0], q[1], q[2], q[3]]
    };
}

impl<const Q: u32> RejectionSample for Zq32<Q> {
    /// The bytes `ZQ32` followed by `Q` as a little-endian u32.
    const DST: &'static [u8] = &Self::TAG;

    /// Samples little-endian u32s and rejects values that are not below `Q`.
    fn sample<R: std::io::Read>(reader: &mut R) -> std::io::Result<Self> {
        loop {
            let mut bytes = [0u8; 4];
            reader.read_exact(&mut bytes)?;
            let value = u32::from_le_bytes(bytes);
            if value < Q {
                return Ok(Self(value));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const Q: u32 = 0xFFFF_FFFB;
    type Z = Zq32<Q>;

    fn z(value: u32) -> Z {
        Z::try_from(value).unwrap()
    }

    fn add(a: u32, b: u32) -> u32 {
        let mut x = z(a);
        x += z(b);
        x.into()
    }

    fn sub(a: u32, b: u32) -> u32 {
        let mut x = z(a);
        x -= z(b);
        x.into()
    }

    fn reference_add(a: u32, b: u32) -> u32 {
        ((a as u64 + b as u64) % Q as u64) as u32
    }

    fn reference_sub(a: u32, b: u32) -> u32 {
        ((a as u64 + Q as u64 - b as u64) % Q as u64) as u32
    }

    #[test]
    fn test_try_from() {
        assert!(Z::try_from(0).is_ok());
        assert!(Z::try_from(Q - 1).is_ok());
        assert!(Z::try_from(Q).is_err());
        assert!(Z::try_from(u32::MAX).is_err());
    }

    #[test]
    fn test_add() {
        // No reduction.
        assert_eq!(add(1, 2), 3);
        // The sum equals Q without overflowing a u32.
        assert_eq!(add(Q - 1, 1), 0);
        // The sum is in [Q, 2^32) without overflowing a u32.
        assert_eq!(add(Q - 1, 4), 3);
        // The sum overflows a u32.
        assert_eq!(add(Q - 1, Q - 1), Q - 2);
        // 2^32 mod Q = 5.
        assert_eq!(add(1 << 31, 1 << 31), 5);
    }

    #[test]
    fn test_sub() {
        assert_eq!(sub(3, 2), 1);
        assert_eq!(sub(2, 2), 0);
        // The difference borrows.
        assert_eq!(sub(0, 1), Q - 1);
        assert_eq!(sub(0, Q - 1), 1);
        assert_eq!(sub(1, Q - 1), 2);
    }

    #[test]
    fn test_against_reference() {
        let values = [
            0,
            1,
            2,
            4,
            5,
            (1 << 31) - 1,
            1 << 31,
            (1 << 31) + 1,
            Q - 5,
            Q - 4,
            Q - 2,
            Q - 1,
        ];
        for a in values {
            for b in values {
                assert_eq!(add(a, b), reference_add(a, b), "{a} + {b}");
                assert_eq!(sub(a, b), reference_sub(a, b), "{a} - {b}");
                let mut x = z(a);
                x += z(b);
                x -= z(b);
                assert_eq!(x, z(a), "{a} + {b} - {b}");
            }
        }
    }

    #[test]
    fn test_rejection_sample() {
        let mut bytes = Vec::new();
        // Q and u32::MAX are rejected, and Q - 1 is accepted.
        bytes.extend_from_slice(&Q.to_le_bytes());
        bytes.extend_from_slice(&u32::MAX.to_le_bytes());
        bytes.extend_from_slice(&(Q - 1).to_le_bytes());
        // 0 is accepted.
        bytes.extend_from_slice(&0u32.to_le_bytes());
        // Q + 1 is rejected and the reader runs out of bytes.
        bytes.extend_from_slice(&(Q + 1).to_le_bytes());

        let mut reader = bytes.as_slice();
        assert_eq!(Z::sample(&mut reader).unwrap(), z(Q - 1));
        assert_eq!(Z::sample(&mut reader).unwrap(), z(0));
        assert!(Z::sample(&mut reader).is_err());
    }

    #[test]
    fn test_rejection_sample_short_read() {
        let mut reader: &[u8] = &[1, 2, 3];
        assert!(Z::sample(&mut reader).is_err());
    }
}

// Copyright (c) 2022, Mysten Labs, Inc.
// SPDX-License-Identifier: Apache-2.0

//! Integers modulo `Q`.

use crate::error::FastCryptoError;
use crate::groups::FromXof;
use serde::{Deserialize, Serialize};
use std::ops::{AddAssign, SubAssign};

macro_rules! zq {
    ($name:ident, $word:ty, $word_str:literal, $bits:literal) => {
        #[doc = concat!("An integer modulo `Q`, stored as a reduced `", $word_str, "`.")]
        ///
        #[doc = concat!("`Q` must be above 2^", $bits, " / 2. [FromXof::from_xof] reads a `", $word_str, "` and rejects it if it")]
        #[doc = concat!("is not below `Q`, so it reads 2^", $bits, " / `Q` words per element on average.")]
        #[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
        #[serde(try_from = $word_str, into = $word_str)]
        pub struct $name<const Q: $word>($word);

        impl<const Q: $word> TryFrom<$word> for $name<Q> {
            type Error = FastCryptoError;

            fn try_from(value: $word) -> Result<Self, Self::Error> {
                if value >= Q {
                    return Err(FastCryptoError::InvalidInput);
                }
                Ok(Self(value))
            }
        }

        impl<const Q: $word> From<$name<Q>> for $word {
            fn from(value: $name<Q>) -> Self {
                value.0
            }
        }

        impl<const Q: $word> AddAssign for $name<Q> {
            fn add_assign(&mut self, other: Self) {
                let (mut s, overflow) = self.0.overflowing_add(other.0);
                // Without overflow, the result is s - Q if s >= Q. With overflow, the sum is
                // s + 2^bits and s < Q, so s.wrapping_sub(Q) gives s + 2^bits - Q.
                if overflow || s >= Q {
                    s = s.wrapping_sub(Q);
                }
                self.0 = s;
            }
        }

        impl<const Q: $word> SubAssign for $name<Q> {
            fn sub_assign(&mut self, other: Self) {
                let (d, borrow) = self.0.overflowing_sub(other.0);
                self.0 = if borrow { d.wrapping_add(Q) } else { d };
            }
        }

        impl<const Q: $word> FromXof for $name<Q> {
            #[doc = concat!("The bytes `ZQ", $bits, "` followed by `Q` as a little-endian ", $word_str, ".")]
            const TAG: &'static [u8] = &{
                let prefix = concat!("ZQ", $bits).as_bytes();
                let q = Q.to_le_bytes();
                let mut tag = [0u8; 4 + <$word>::BITS as usize / 8];
                let mut i = 0;
                while i < tag.len() {
                    tag[i] = if i < 4 { prefix[i] } else { q[i - 4] };
                    i += 1;
                }
                tag
            };

            fn from_xof(reader: &mut impl std::io::Read) -> std::io::Result<Self> {
                // Rejection sampling needs Q close to 2^bits to terminate quickly.
                const { assert!(Q > <$word>::MAX / 2) };
                loop {
                    let mut bytes = [0u8; <$word>::BITS as usize / 8];
                    reader.read_exact(&mut bytes)?;
                    let value = <$word>::from_le_bytes(bytes);
                    if value < Q {
                        return Ok(Self(value));
                    }
                }
            }
        }
    };
}

zq!(Zq32, u32, "u32", "32");
zq!(Zq64, u64, "u64", "64");

#[cfg(test)]
mod tests {
    use super::*;

    macro_rules! zq_tests {
        ($module:ident, $name:ident, $word:ty, $double:ty, $q:expr) => {
            mod $module {
                use super::*;

                const Q: $word = $q;
                const HALF: $word = 1 << (<$word>::BITS - 1);
                type Z = $name<Q>;

                fn z(value: $word) -> Z {
                    Z::try_from(value).unwrap()
                }

                fn add(a: $word, b: $word) -> $word {
                    let mut x = z(a);
                    x += z(b);
                    x.into()
                }

                fn sub(a: $word, b: $word) -> $word {
                    let mut x = z(a);
                    x -= z(b);
                    x.into()
                }

                fn reference_add(a: $word, b: $word) -> $word {
                    ((a as $double + b as $double) % Q as $double) as $word
                }

                fn reference_sub(a: $word, b: $word) -> $word {
                    ((a as $double + Q as $double - b as $double) % Q as $double) as $word
                }

                #[test]
                fn test_try_from() {
                    assert!(Z::try_from(0).is_ok());
                    assert!(Z::try_from(Q - 1).is_ok());
                    assert!(Z::try_from(Q).is_err());
                    assert!(Z::try_from(<$word>::MAX).is_err());
                }

                #[test]
                fn test_add() {
                    // No reduction.
                    assert_eq!(add(1, 2), 3);
                    // The sum equals Q without overflowing.
                    assert_eq!(add(Q - 1, 1), 0);
                    // The sum is in [Q, 2^BITS) without overflowing.
                    assert_eq!(add(Q - 1, 4), 3);
                    // The sum overflows.
                    assert_eq!(add(Q - 1, Q - 1), Q - 2);
                    // 2^BITS mod Q = 2^BITS - Q.
                    assert_eq!(add(HALF, HALF), Q.wrapping_neg());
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
                        HALF - 1,
                        HALF,
                        HALF + 1,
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
                    // Q and MAX are rejected, and Q - 1 is accepted.
                    bytes.extend_from_slice(&Q.to_le_bytes());
                    bytes.extend_from_slice(&<$word>::MAX.to_le_bytes());
                    bytes.extend_from_slice(&(Q - 1).to_le_bytes());
                    // 0 is accepted.
                    bytes.extend_from_slice(&(0 as $word).to_le_bytes());
                    // Q + 1 is rejected and the reader runs out of bytes.
                    bytes.extend_from_slice(&(Q + 1).to_le_bytes());

                    let mut reader = bytes.as_slice();
                    assert_eq!(Z::from_xof(&mut reader).unwrap(), z(Q - 1));
                    assert_eq!(Z::from_xof(&mut reader).unwrap(), z(0));
                    assert!(Z::from_xof(&mut reader).is_err());
                }

                #[test]
                fn test_rejection_sample_short_read() {
                    let mut reader: &[u8] = &[1, 2, 3];
                    assert!(Z::from_xof(&mut reader).is_err());
                }
            }
        };
    }

    zq_tests!(zq32, Zq32, u32, u64, 0xFFFF_FFFB);
    zq_tests!(zq64, Zq64, u64, u128, 0xFFFF_FFFF_FFFF_FFC5);

    #[test]
    fn test_tags() {
        assert_eq!(Zq32::<0xFFFF_FFFB>::TAG, b"ZQ32\xfb\xff\xff\xff".as_slice());
        assert_eq!(
            Zq64::<0xFFFF_FFFF_FFFF_FFC5>::TAG,
            b"ZQ64\xc5\xff\xff\xff\xff\xff\xff\xff".as_slice()
        );
    }
}

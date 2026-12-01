// Copyright (c) 2022, Mysten Labs, Inc.
// SPDX-License-Identifier: Apache-2.0

//! Keccak written directly from FIPS 202. It shares no code with the sha3 crate, so it is an
//! independent oracle for [Sha3_256](crate::hash::Sha3_256), [Sha3_512](crate::hash::Sha3_512),
//! [Keccak256](crate::hash::Keccak256) and HMAC-SHA3-256. It is slow.

/// The first padding byte of SHA-3: the domain bits 01 followed by the first bit of pad10*1 (FIPS
/// 202, section 6.1, bits read from the least significant one). The original Keccak, used by
/// Ethereum and by [Keccak256](crate::hash::Keccak256), has no domain bits.
pub const SHA3_PADDING: u8 = 0x06;
pub const KECCAK_PADDING: u8 = 0x01;

/// Keccak[c] with c = 2 * output_len (FIPS 202, sections 3 to 5). The lanes are a[x + 5y], the
/// round constants are the outputs of the LFSR rc(t) of algorithm 5, and the ρ offsets and the π
/// moves come from the (x, y) walk of algorithms 2 and 3.
pub fn keccak(message: &[u8], output_len: usize, padding: u8) -> Vec<u8> {
    let rate = 200 - 2 * output_len;
    let mut padded = [message, &[padding]].concat();
    padded.resize(padded.len().div_ceil(rate) * rate, 0);
    *padded.last_mut().unwrap() |= 0x80;

    let mut a = [0u64; 25];
    for block in padded.chunks(rate) {
        for (lane, bytes) in a.iter_mut().zip(block.chunks(8)) {
            *lane ^= u64::from_le_bytes(bytes.try_into().unwrap());
        }
        let mut lfsr = 1u8;
        for _round in 0..24 {
            // θ
            let c: [u64; 5] = std::array::from_fn(|x| (0..5).fold(0, |c, y| c ^ a[x + 5 * y]));
            for x in 0..5 {
                let d = c[(x + 4) % 5] ^ c[(x + 1) % 5].rotate_left(1);
                (0..5).for_each(|y| a[x + 5 * y] ^= d);
            }
            // ρ and π: the t-th lane of the walk from (1, 0) is rotated by (t + 1)(t + 2) / 2 and
            // moved to the next position of the walk.
            let (mut x, mut y, mut lane) = (1, 0, a[1]);
            for t in 0..24 {
                (x, y) = (y, (2 * x + 3 * y) % 5);
                lane = std::mem::replace(
                    &mut a[x + 5 * y],
                    lane.rotate_left((t + 1) * (t + 2) / 2 % 64),
                );
            }
            // χ
            for y in 0..5 {
                let row: [u64; 5] = std::array::from_fn(|x| a[x + 5 * y]);
                for x in 0..5 {
                    a[x + 5 * y] = row[x] ^ (!row[(x + 1) % 5] & row[(x + 2) % 5]);
                }
            }
            // ι: bit 2^j - 1 of the round constant is the next output of the LFSR.
            for j in 0..7 {
                if lfsr & 1 == 1 {
                    a[0] ^= 1 << ((1 << j) - 1);
                }
                lfsr = (lfsr << 1) ^ if lfsr & 0x80 != 0 { 0x71 } else { 0 };
            }
        }
    }
    a.iter()
        .flat_map(|lane| lane.to_le_bytes())
        .take(output_len)
        .collect()
}

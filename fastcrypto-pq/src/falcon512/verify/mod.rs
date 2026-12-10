// Copyright (c) 2022, Mysten Labs, Inc.
// SPDX-License-Identifier: Apache-2.0
//
// The verifier in this module is a Rust port of the verify path of the
// Falcon reference implementation, as packaged in PQClean
// (crypto_sign/falcon-512/clean: vrfy.c, codec.c, common.c), with the
// twiddle tables carried over verbatim. The reference code is:
//
//   Copyright (c) 2017-2019  Falcon Project
//
//   Permission is hereby granted, free of charge, to any person obtaining
//   a copy of this software and associated documentation files (the
//   "Software"), to deal in the Software without restriction, including
//   without limitation the rights to use, copy, modify, merge, publish,
//   distribute, sublicense, and/or sell copies of the Software, and to
//   permit persons to whom the Software is furnished to do so, subject to
//   the following conditions:
//
//   The above copyright notice and this permission notice shall be
//   included in all copies or substantial portions of the Software.
//
//   THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND,
//   EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF
//   MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT.
//   IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY
//   CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT,
//   TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE
//   SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.
//
//   author: Thomas Pornin <thomas.pornin@nccgroup.com>

//! Falcon-512 verification in pure Rust, ported from the reference implementation (license
//! above). The 100 NIST Round-3 KATs in `tests/vectors/falcon512-KAT.rsp` gate it. Keygen and
//! signing need Falcon's floating-point sampler and live in `sign`.
//!
//! - [`verify`] accepts both encodings, `0x29` compressed and `0x39` padded. It is for interop.
//! - [`verify_strict`] accepts only the padded form (666 bytes, `0x39`, zero tail). Transaction
//!   authenticators must use it, or a re-encoded signature changes the tx digest.
//!
//! Spec: <https://falcon-sign.info/falcon.pdf>

// Crate-visible so `sign` encodes keys with the codec the verifier parses.
pub(crate) mod codec;
mod ntt;
mod verify;

// The permissive `verify` is only used by tests.
#[allow(unused_imports)]
pub use self::verify::{
    derive_public_key, validate_public_key, validate_secret_key, verify, verify_strict,
};

// === Falcon-512 parameters (fixed by the NIST submission) ===

/// Ring degree n = 2^9.
pub const N: usize = 512;

/// The Falcon ring modulus. q ≡ 1 mod 2n, so the negacyclic NTT exists.
pub const Q: u32 = 12289;

/// Public-key length: 1 header byte + 512 coefficients at 14 bits each.
pub const PUBKEY_LEN: usize = 897;

/// Smallest acceptable signature: header(1) + nonce(40) + 1 body byte.
pub const SIG_MIN_LEN: usize = 42;

/// Largest acceptable signature. The 666-byte cap forbids the 809-byte
/// constant-time format by construction; its decoder does not exist here.
pub const SIG_MAX_LEN: usize = 666;

/// The fixed "padded" signature size (header + nonce + zero-padded body).
pub const SIG_PADDED_LEN: usize = 666;

/// PQClean secret-key length: header byte `0x59`, then f and g at 6 bits per
/// coefficient and F at 8 bits per coefficient (1 + 384 + 384 + 512).
pub const SECKEY_LEN: usize = 1281;

/// Squared L2-norm bound for a valid Falcon-512 signature (spec parameter).
pub const L2_BOUND: u32 = 34034726;

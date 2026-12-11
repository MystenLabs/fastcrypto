// Copyright (c) 2022, Mysten Labs, Inc.
// SPDX-License-Identifier: Apache-2.0
#![forbid(unsafe_code)]
#![warn(
    future_incompatible,
    nonstandard_style,
    rust_2018_idioms,
    rust_2021_compatibility
)]

//! Post-quantum signature schemes
//!
//! Kept out of the core `fastcrypto` crate deliberately: the C backend (mldsa-native) is
//! compiled by the `mysten-mldsa-native-rs` wrapper crate this one depends on, which needs a
//! C toolchain. That requirement should not apply to consumers who only need the classical
//! schemes.
//!
//! Currently implements ML-DSA-65 and, behind the `mldsa44` feature, ML-DSA-44 (FIPS 204). The
//! exact mldsa-native pin and its update procedure are documented in the wrapper crate's
//! PROVENANCE.md.
//!
//! Behind the `fndsa512` feature it also implements a custom signature scheme based on FN-DSA-512,
//! in pure Rust through the `fn-dsa` crates. FIPS 206 is not final, so it does not follow a standard.

// Each scheme is a self-contained module directory; a new scheme is a sibling directory plus
// one line here, and its tests in src/tests/<scheme>_tests.rs.
#[cfg(feature = "fndsa512")]
pub mod fndsa512;
#[cfg(feature = "mldsa44")]
pub mod mldsa44;
pub mod mldsa65;
pub mod slip10;
pub mod sphincs;

#[cfg(all(test, feature = "fndsa512"))]
#[path = "tests/fndsa512_tests.rs"]
pub mod fndsa512_tests;

#[cfg(all(test, feature = "mldsa44"))]
#[path = "tests/mldsa44_tests.rs"]
pub mod mldsa44_tests;

#[cfg(test)]
#[path = "tests/mldsa65_tests.rs"]
pub mod mldsa65_tests;

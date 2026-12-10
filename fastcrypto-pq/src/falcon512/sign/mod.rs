// Copyright (c) 2022, Mysten Labs, Inc.
// SPDX-License-Identifier: Apache-2.0

//! Falcon-512 keygen and signing through PQClean `falcon-padded-512` (via `pqcrypto-falcon`,
//! portable C only). Verification always uses `super::verify`.
//!
//! # Seeded key generation
//!
//! [`keygen_from_seed`] absorbs a 48-byte seed into SHAKE256 and runs the reference keygen on
//! that stream, as PQClean does with its OS seed. The C code emulates floating point in integers,
//! so the output is the same on every platform. A test pins it to the 100 NIST Round-3 KATs. This
//! map is the source of truth for mnemonic-derived accounts.
//!
//! `@noble/post-quantum` 0.6.1 agrees on most seeds but not all: about 1 in 1000 give a different
//! valid key, because noble's NTRU solver uses its own bounds. Check TS-derived keys against this
//! module. Signatures cross-verify either way.
//!
//! FIPS 206 is expected to drop seeds as a portable key format, and the `fn-dsa` crate uses a
//! different keygen. So the map is tied to the pinned PQClean sources (`=0.4.1`): `fn-dsa` can
//! take over signing later, but not key derivation.
//!
//! Signatures are randomized.
//!
//! # Example
//! ```rust
//! use fastcrypto_pq::falcon512::sign::{keygen_from_seed, sign};
//! use fastcrypto_pq::falcon512::Falcon512PublicKey;
//! use fastcrypto::traits::{ToFromBytes, VerifyingKey};
//! let (sk, pk) = keygen_from_seed(&[7u8; 48]);
//! assert_eq!(keygen_from_seed(&[7u8; 48]), (sk, pk)); // same seed, same keys
//! let sig = sign(&sk, &pk, b"Hello, world!").unwrap();
//! let pk = Falcon512PublicKey::from_bytes(&pk).unwrap();
//! let sig = <fastcrypto_pq::falcon512::Falcon512Signature as ToFromBytes>::from_bytes(&sig).unwrap();
//! assert!(pk.verify(b"Hello, world!", &sig).is_ok());
//! ```

use fastcrypto::error::FastCryptoError;
use pqcrypto_falcon::falconpadded512;
use pqcrypto_traits::sign::{DetachedSignature as _, SecretKey as _};
use rand::RngCore as _;
use std::os::raw::c_uint;
use zeroize::Zeroize as _;

use super::verify;
use super::verify::{codec, N, PUBKEY_LEN, SECKEY_LEN, SIG_PADDED_LEN};

/// The reference keygen's seed size, also used by PQClean and noble. Not 32 as in the other
/// schemes: another length changes the SHAKE input and breaks compatibility with both.
pub const KEYGEN_SEED_LEN: usize = 48;

/// `FALCON_KEYGEN_TEMP_9` from PQClean's inner.h: keygen scratch for
/// logn = 9, which the C code requires to be 64-bit aligned.
const KEYGEN_TMP_LEN: usize = 14336;

/// PQClean's `shake256incctx`: 25 Keccak lanes plus the buffer position. Its C release function
/// is a no-op here, so zeroizing and dropping it is enough.
#[repr(C)]
struct Shake256IncCtx {
    ctx: [u64; 26],
}

// pqcrypto-falcon has no seeded keypair, so this binds PQClean's internal symbols directly. It
// relies on the exact `=0.4.1` pin, which fixes these signatures and the array-based
// `shake256incctx` layout, and on the KAT test, which fails if they drift. `shake256_inc_*` are
// unprefixed, so another linked C library defining them would clash; the KAT test catches that.
extern "C" {
    #[link_name = "shake256_inc_init"]
    fn pqclean_shake256_init(state: *mut Shake256IncCtx);
    #[link_name = "shake256_inc_absorb"]
    fn pqclean_shake256_absorb(state: *mut Shake256IncCtx, input: *const u8, inlen: usize);
    #[link_name = "shake256_inc_finalize"]
    fn pqclean_shake256_finalize(state: *mut Shake256IncCtx);
    /// keygen.c: samples (f, g), solves for F and writes h = g/f, reading randomness from `rng`.
    /// It retries until the key is valid, so it cannot fail. `big_g` and `h` may be null.
    #[link_name = "PQCLEAN_FALCONPADDED512_CLEAN_keygen"]
    fn pqclean_falcon512_keygen(
        rng: *mut Shake256IncCtx,
        f: *mut i8,
        g: *mut i8,
        big_f: *mut i8,
        big_g: *mut i8,
        h: *mut u16,
        logn: c_uint,
        tmp: *mut u8,
    );
}

/// Derives a PQClean-format (secret key, public key) from `seed`: PQClean's
/// `crypto_sign_keypair` with the OS seed replaced. This is the frozen account-derivation map.
//
// The seed goes in raw, as in the reference keygen. Domain separation happens one layer up, in
// the HKDF label of `Falcon512KeyPair::generate_from_ikm`.
pub fn keygen_from_seed(seed: &[u8; KEYGEN_SEED_LEN]) -> ([u8; SECKEY_LEN], [u8; PUBKEY_LEN]) {
    let mut rng = Shake256IncCtx { ctx: [0; 26] };
    let mut f = [0i8; N];
    let mut g = [0i8; N];
    let mut big_f = [0i8; N];
    let mut h = [0u16; N];
    // u64-backed for the 64-bit alignment keygen demands of its scratch.
    let mut tmp = vec![0u64; KEYGEN_TMP_LEN / 8];
    unsafe {
        pqclean_shake256_init(&mut rng);
        pqclean_shake256_absorb(&mut rng, seed.as_ptr(), seed.len());
        pqclean_shake256_finalize(&mut rng);
        // G is skipped; the signer recomputes it. Tests check keygen's h against g/f.
        pqclean_falcon512_keygen(
            &mut rng,
            f.as_mut_ptr(),
            g.as_mut_ptr(),
            big_f.as_mut_ptr(),
            std::ptr::null_mut(),
            h.as_mut_ptr(),
            9,
            tmp.as_mut_ptr() as *mut u8,
        );
    }

    // Header 0x59, then f and g at 6 bits and F at 8. Keygen keeps |f|, |g| < 2^5 and
    // |F| < 2^7, so encoding cannot fail.
    let mut sk = [0u8; SECKEY_LEN];
    sk[0] = 0x50 + 9;
    let ok = codec::trim_i8_encode(&f, 6, &mut sk[1..385])
        && codec::trim_i8_encode(&g, 6, &mut sk[385..769])
        && codec::trim_i8_encode(&big_f, 8, &mut sk[769..1281]);
    assert!(ok, "falcon keygen emitted out-of-range coefficients");
    let pk = codec::encode_pubkey(&h);

    // Everything except h is secret.
    f.zeroize();
    g.zeroize();
    big_f.zeroize();
    tmp.zeroize();
    rng.ctx.zeroize();
    (sk, pk)
}

/// [`keygen_from_seed`] with a seed from `thread_rng`.
pub fn keygen() -> ([u8; SECKEY_LEN], [u8; PUBKEY_LEN]) {
    let mut seed = [0u8; KEYGEN_SEED_LEN];
    rand::thread_rng().fill_bytes(&mut seed);
    let out = keygen_from_seed(&seed);
    seed.zeroize();
    out
}

/// Signs `msg` with a PQClean-format secret key; `pk` is passed in so it is not re-derived. Each
/// signature is checked with `verify::verify_strict`, so signer drift is an error here rather
/// than a signature the verifier rejects later.
pub fn sign(
    sk: &[u8; SECKEY_LEN],
    pk: &[u8; PUBKEY_LEN],
    msg: &[u8],
) -> Result<[u8; SIG_PADDED_LEN], FastCryptoError> {
    let sk =
        falconpadded512::SecretKey::from_bytes(sk).map_err(|_| FastCryptoError::InvalidInput)?;
    let sig: [u8; SIG_PADDED_LEN] = falconpadded512::detached_sign(msg, &sk)
        .as_bytes()
        .try_into()
        .map_err(|_| {
            FastCryptoError::GeneralError("falcon signature is not the 666-byte padded form".into())
        })?;
    // TODO: We can remove this condition in production.
    if sig[0] != 0x39 || !verify::verify_strict(pk, msg, &sig) {
        return Err(FastCryptoError::GeneralError(
            "falcon signature failed the strict verify gate".into(),
        ));
    }
    Ok(sig)
}

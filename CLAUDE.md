# CLAUDE.md

## Individual preferences

Individual preferences supersede and extend project preferences:
- @CLAUDE.local.md if present.

## Repository

fastcrypto is the cryptography library of the Sui validators, the Sui Move natives and Hashi. The
crates are described in `README.md`. The `fuzz/` crate is a separate workspace that needs a nightly
toolchain.

Sui and Hashi ship on their own schedules and pin a fastcrypto revision. A change to which bytes
decode or which signatures verify is a change to consensus behavior in those systems, even when no
fastcrypto API changes.

## Commands

These match the jobs in `.github/workflows/rust.yml`.

```bash
# Tests of one crate. CI runs the whole workspace with --all-features.
cargo nextest run --all-features -p <crate>
cargo test --doc --all-features -p <crate>

# Lints. The alias in .cargo/config.toml adds --all-targets --all-features and the project lints.
cargo xclippy -D warnings
cargo fmt --all

# Benches must keep building.
cargo build --benches --features experimental,copy_key

# Docs, with warnings as errors.
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --all-features

# License headers, spelling and dependency policy.
scripts/license_check.sh
typos
cargo deny --all-features check advisories bans licenses sources

# Fuzz targets, from fuzz/. --no-cfg-fuzzing is required; see fuzz/README.md.
cargo +nightly fuzz build --no-cfg-fuzzing
cargo +nightly fuzz run --no-cfg-fuzzing <target> -- -max_total_time=60
```

The `zk_login_e2e` tests need network access. CI excludes them with `-E 'not test(zk_login_e2e)'`.

## License header

Every Rust file starts with these two lines. `scripts/license_check.sh` checks for the year 2022,
so new files use 2022 too.

    // Copyright (c) 2022, Mysten Labs, Inc.
    // SPDX-License-Identifier: Apache-2.0

## Rules for cryptographic code

### Untrusted input

- Code that an adversary reaches with chosen bytes must not panic. This covers decoding, `from_bytes`,
  serde, verification and the Sui Move natives that wrap them. Avoid `unwrap`, `expect`, slice
  indexing, `assert!` and unchecked arithmetic on those paths, and return a `FastCryptoError`.
- Follow the error policy in `fastcrypto/src/error.rs`: validate arguments with specific errors, and
  return `GeneralOpaqueError` once the algorithm is running on secret data.

### Encodings and verification behavior

- Each key and each signature has one accepted encoding, unless the module documents why not. A
  second encoding of the same value lets an attacker change a transaction digest or an address.
- Do not change which inputs decode or which signatures verify as a side effect of a refactor or a
  dependency bump. When a change is intended, say so in the PR description and pin the new behavior
  with a test.
- The serde formats (BCS, bincode, JSON) are part of the API. Pin them with a test against a fixed
  vector when adding a type.

### Secrets

- Private keys are zeroized on drop and derive `SilentDebug` and `SilentDisplay` from
  `fastcrypto-derive`, so they never appear in formatted output.
- Private keys do not implement `Clone` or `Copy`. Key pairs are copied only through
  `KeyPair::copy`, which exists behind the `copy_key` feature.
- Operations on secret data are constant time. Do not branch on, or index memory with, a secret.

### Unaudited code

New modules go behind the crate's `experimental` feature. Removing the gate is a team decision and
gets its own PR.

### Tests for a new scheme or primitive

- Known-answer vectors from the specification (RFC, FIPS or the reference implementation), and the
  Wycheproof suite when one exists.
- Proptests that compare with an independent implementation where one is available.
- A fuzz target in `fuzz/fuzz_targets/` for every input an adversary controls, with a row in the
  table in `fuzz/README.md`.
- Benchmarks for the operations Sui uses.
- An entry in the scheme list of `README.md`, and in the feature flag table if the change adds a
  feature.

### Dependencies

A new dependency is a new part of the trusted code base. Prefer a crate that is already in
`Cargo.lock`, say in the PR description why a new one is needed, and run `cargo deny`.

## Documentation

READMEs and doc comments describe the code as it is. A record of what changed belongs in the PR
description and the commit message.

## Prose, including code comments

1. Prose should almost always be sentences that have a noun and a verb.
2. Adjectives should be used only when they are necessary for correct meaning.
3. Do not use analogies or metaphors.

Do not comment the obvious. Comment the reason for a non-obvious choice: a check that guards
against an attack, a deviation from the specification, a bound and where it comes from, or an
assumption about the caller.

## Raising a PR

When opening or updating a PR in this repo, always invoke the `/send-pr` skill.

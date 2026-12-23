#!/usr/bin/env bash
# THIS FILE IS AI-ONLY
# Regenerate `Generated/` with Charon and Aeneas: the Lean translation of public key decoding and
# signature verification of FN-DSA-512, from fastcrypto-pq down into the `fn-dsa-vrfy` and
# `fn-dsa-comm` crates. Cargo resolves those crates from `Cargo.lock`, so the translation is of
# the sources that fastcrypto-pq builds with.
#
# Uses the `charon` and `aeneas` binaries of the Aeneas nightly release `nightly-2026.11.21-2e3d448`
# (https://github.com/AeneasVerif/aeneas/releases), which matches the Aeneas commit in
# `lakefile.lean`. Set CHARON and AENEAS to their paths, or put them on PATH.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../../.." && pwd)
charon=${CHARON:-charon}
aeneas=${AENEAS:-aeneas}
out=$(mktemp -d)
trap 'rm -rf "$out"' EXIT

# The start is `FNDSA512PublicKey::from_bytes` and the `verify` of `fn-dsa-vrfy` that
# `FNDSA512PublicKey::verify` calls. Aeneas does not translate `FNDSA512PublicKey::verify` itself,
# because it takes references to constants. Its output also lacks the `verify` of `fn-dsa-vrfy`,
# without a reported error, so `Generated/` has `verify_inner`, `compute_mu` and what they call.
cd "$root/fastcrypto-pq"
CARGO_TARGET_DIR="$root/target/charon" "$charon" cargo --preset aeneas \
  --include fn_dsa_vrfy --include fn_dsa_comm \
  --start-from "{impl fastcrypto::traits::ToFromBytes for crate::fndsa512::FNDSA512PublicKey}::from_bytes" \
  --start-from "{impl fn_dsa_vrfy::VerifyingKey for fn_dsa_vrfy::VerifyingKey512}::verify" \
  --dest-file "$out/fndsa.llbc" -- --features fndsa512

# The tables of the NTT have 1024 entries each, which needs a higher recursion limit in Lean.
#
# Aeneas does not translate `comp_decode`, which returns from inside a loop. It reports that as an
# error and leaves the function undefined, so its exit status is not checked. The check that
# `Generated/` is unchanged shows any other function that it stops translating.
"$aeneas" -backend lean -split-files -max-recdepth 1000000 -dest "$out/lean" "$out/fndsa.llbc" \
  > "$out/aeneas.log" 2>&1 || true
grep -a "Error" "$out/aeneas.log" || true

gen="$here/Generated"
rm -rf "$gen" && mkdir "$gen"
cp "$out/lean/Types.lean" "$out/lean/Funs.lean" "$gen/"
cp "$out/lean/FunsExternal_Template.lean" "$gen/FunsExternal.lean"
# Fix the imports, and drop the part of the source paths that depends on the machine.
sed -i.bak -E \
  -e 's/import Fndsa\./import fndsa512_verify.Generated./g' \
  -e "s#'/cargo/registry/src/[^/]*/#'#g" \
  "$gen"/*.lean && rm "$gen"/*.bak

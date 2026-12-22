#!/usr/bin/env bash
# THIS FILE IS AI-ONLY
# Regenerate `Generated/` from fastcrypto-threshold's `threshold_schnorr::pascal_matrix` module
# with Charon and Aeneas.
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

cd "$root/fastcrypto-threshold"
CARGO_TARGET_DIR="$root/target/charon" "$charon" cargo --preset aeneas \
  --start-from "crate::threshold_schnorr::pascal_matrix" \
  --dest-file "$out/pm.llbc"

"$aeneas" -backend lean -split-files -filter-trait-methods -dest "$out/lean" "$out/pm.llbc"

gen="$here/Generated"
rm -rf "$gen" && mkdir "$gen"
cp "$out/lean/Types.lean" "$out/lean/Funs.lean" "$gen/"
cp "$out/lean/FunsExternal_Template.lean" "$gen/FunsExternal.lean"
sed -i.bak 's/import Pm\./import pascal_matrix.Generated./g' "$gen"/*.lean && rm "$gen"/*.bak

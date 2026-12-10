<!-- THIS FILE IS AI-ONLY -->
# `fastcrypto_threshold::threshold_schnorr::pascal_matrix`

Proofs about the Pascal matrix multipliers in
`fastcrypto-threshold/src/threshold_schnorr/pascal_matrix.rs`, against a Lean translation of the
Rust code made by [Charon and Aeneas](https://github.com/AeneasVerif/aeneas). The Rust code carries
no annotations.

The theorems are in `Theorems.lean`, the definitions they use in `Spec.lean`, and their
assumptions in `Assumptions.lean`, whose Lean docs are the precise statements. `Proofs/` has the
lemmas and `Generated/` the translation.

## Theorems

In `Theorems.lean`. `Presignatures::new` uses `LazyPascalMatrixMultiplier`, so the theorems are
about it and about the matrix it multiplies with. `LazyPascalVectorMultiplier` is a part of it,
whose lemmas are in `Proofs/Vector.lean`. The Pascal matrix (`pascalMatrix`) has
`(i + k choose i)` in row `i` and column `k`, and `n • a` is `a + ⋯ + a` with `n` terms.

1. **`matrix_multiplier_correct`.** If `columns` is not empty, its columns all have the same length
   `width`, and `0 < height ≤ width` (`ValidInput`), then
   `LazyPascalMatrixMultiplier::new(height, columns)` returns an iterator that yields the products
   of the first `height` rows of the Pascal matrix with each column, from the last column to the
   first (`pascalMatrixOutput`), and then `None` (`Yields`). That is, any number `m` of calls of
   `next` return these values without panicking, and after them `size_hint` returns `(r, Some(r))`
   with `r` the number of values left, if `height * columns.len()` fits in a `usize`.
2. **`matrix_new_panics`.** On any other input, `LazyPascalMatrixMultiplier::new` panics. So `new`
   returns exactly on the valid inputs.
3. **`pascal_matrix_superinvertible`.** Over a field whose characteristic is `0` or at least `W`,
   any `h` columns of the Pascal matrix with `h` rows and `W` columns are linearly independent: the
   square matrix they make has a nonzero determinant (`SuperInvertible`).

The bound in 1 holds in Rust whenever `C` is not zero-sized: the columns hold at least
`height * columns.len()` values of `C` in memory.

Theorem 1 holds for every `C` with a commutative `+=`, so for both the scalars and the group
elements that `Presignatures::new` multiplies, with the same matrix. Both are vector spaces over
the scalar field `F` of secp256k1, where `n • a` is `(n : F) • a`, so the outputs are the products
with the Pascal matrix over `F`. The characteristic of `F` is a prime larger than `2²⁵⁵`, so by
theorem 3 this matrix is super-invertible, which is the property that presigning relies on.
`Presignatures::new` multiplies columns of `width` nonces with `height = width - (t - 1)`. An
adversary chooses at most `t - 1` entries of a column, so at least `height` are honest, and their
columns of the matrix are linearly independent. So whatever the adversary chooses, the `height`
outputs range over all values as the honest entries do, each output being reached by the same
number of honest entries.

## What is assumed

In `Assumptions.lean`:

* **`AddAssignIsAdd`**: `a += b` returns and sets `a` to `a + b` for the addition of a commutative
  monoid on `C`. The multipliers are generic over `C: Copy + AddAssign`, and theorems 1 and 2 hold
  for every such `C`. `fastcrypto-threshold` uses them for scalars and group elements.
* **`VecPopReturnsLast`**, for 1 and 2: `Vec::pop` removes and returns the last element, as Rust
  documents. The Aeneas library does not model it.
* **`usize`** has 32 or 64 bits. The theorems hold for both.

## Files

| File | Contents |
|---|---|
| `Theorems.lean` | The theorems, and their axiom reports. |
| `Spec.lean` | The Pascal matrix (`pascalMatrix`), what the matrix multiplier should yield (`pascalColumn`, `pascalMatrixOutput`) and on which inputs (`ValidInput`), what it means for an iterator to yield a list (`nexts`, `Yields`), and super-invertibility (`SuperInvertible`). |
| `Assumptions.lean` | The assumptions. |
| `Proofs/` | The lemmas: the binomial sums (`Pascal.lean`), the vector multiplier (`Vector.lean`), the matrix multiplier (`Matrix.lean`), and super-invertibility, from the Vandermonde determinant (`SuperInvertible.lean`). |
| `Generated/` | The translation of `pascal_matrix.rs`. |
| `extract.sh` | Regenerates `Generated/`: get `charon` and `aeneas` from the Aeneas release it names and run `CHARON=... AENEAS=... ./extract.sh`. |

The workflow `Pascal Matrix Lean Proof` (with `lean-proof.yml`) runs `extract.sh`, fails if
`Generated/` is out of date, builds the proofs, and fails if an axiom report is absent or lists an
axiom other than Lean's three and the undefined `Vec::pop` (a `sorry` shows up as the axiom
`sorryAx`).

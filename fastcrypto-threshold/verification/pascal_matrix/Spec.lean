-- THIS FILE IS AI-ONLY
import Aeneas
import Mathlib.LinearAlgebra.Matrix.Determinant.Basic

/-!
The definitions that the theorems in `Theorems.lean` use: the Pascal matrix, what the matrix
multiplier should yield and on which inputs, what it means for an iterator to yield a list, and
super-invertibility. A reviewer reads this file with `Theorems.lean` and `Assumptions.lean`.
-/

open Aeneas Aeneas.Std Result

namespace PascalMatrixProofs

/-! ## The Pascal matrix and the output of the multiplier -/

/-- The first `h` rows of the Pascal matrix of width `W`: the binomial coefficient `(i + k choose i)`
in row `i` and column `k`. -/
def pascalMatrix (h W : ℕ) : Matrix (Fin h) (Fin W) ℕ :=
  Matrix.of fun i k => (i.val + k.val).choose i.val

/-- The product of `pascalMatrix h x.length` with the column `x`: entry `i` is
`∑ₖ (i + k choose i) • x[k]`, where `n • a` is `a + ⋯ + a` with `n` terms. When `C` is a vector
space over a field `F`, `n • a` is `(n : F) • a`, so this is the product of the Pascal matrix over
`F` with `x`. -/
def pascalColumn {C : Type _} [AddCommMonoid C] (h : ℕ) (x : List C) : List C :=
  List.ofFn fun i : Fin h => ∑ k : Fin x.length, pascalMatrix h x.length i k • x[k]

/-- The products of the first `h` rows of the Pascal matrix with each column of `columns`, from the
last column to the first. -/
def pascalMatrixOutput {C : Type _} [AddCommMonoid C] (h : ℕ) (columns : List (List C)) :
    List C :=
  (columns.reverse.map (pascalColumn h)).flatten

/-- The inputs on which `LazyPascalMatrixMultiplier::new(height, columns)` should return, as its
documentation states: `columns` is not empty, its columns all have the same length `width`, and
`0 < height ≤ width`. -/
def ValidInput {C : Type _} (height : Usize) (columns : alloc.vec.Vec (alloc.vec.Vec C)) : Prop :=
  0 < columns.length ∧ 0 < height.val ∧
    ∃ width, height.val ≤ width ∧ ∀ c ∈ columns.val, c.length = width

/-! ## Iterators -/

/-- `nexts next m it` calls `next` `m` times, starting from the iterator `it`. It returns the `m`
values that the calls return, in order, and the iterator after the last call. -/
def nexts {S T : Type _} (next : S → Result (Option T × S)) : ℕ → S → Result (List (Option T) × S)
  | 0, it => ok ([], it)
  | m + 1, it => do
    let (x, it) ← next it
    let (xs, it) ← nexts next m it
    ok (x :: xs, it)

/-- The iterator `it`, whose `next` and `size_hint` methods are `next` and `sizeHint`, yields the
values `l` and then `None`. For every `m`, `m` calls of `next` return without panicking: they
return the first `m` entries of `l`, and `None` for the calls past its end. After the calls, if the
length of `l` fits in a `usize`, `size_hint` returns `(r, Some(r))` with `r = l.length - m` the
number of values left. -/
def Yields {S T : Type _} (next : S → Result (Option T × S))
    (sizeHint : S → Result (Usize × Option Usize)) (it : S) (l : List T) : Prop :=
  ∀ m, nexts next m it ⦃ ys it' =>
    ys = List.ofFn (fun i : Fin m => l[i.val]?) ∧
    (l.length ≤ Usize.max → sizeHint it' ⦃ p => p.1.val = l.length - m ∧ p.2 = some p.1 ⦄) ⦄

/-! ## Super-invertibility -/

/-- A matrix `M` over the field `F`, with `h` rows, is super-invertible if any `h` of its columns
are linearly independent: for any `h` distinct columns `s 0, …, s (h-1)`, the square matrix made
of them has a nonzero determinant. -/
def SuperInvertible {F : Type _} [Field F] {h W : ℕ} (M : Matrix (Fin h) (Fin W) F) : Prop :=
  ∀ s : Fin h → Fin W, Function.Injective s → (M.submatrix id s).det ≠ 0

end PascalMatrixProofs

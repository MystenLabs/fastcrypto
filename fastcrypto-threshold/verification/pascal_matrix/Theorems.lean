-- THIS FILE IS AI-ONLY
import pascal_matrix.Assumptions
import pascal_matrix.Spec
import pascal_matrix.Proofs.Matrix
import pascal_matrix.Proofs.SuperInvertible

/-!
The theorems about `fastcrypto_threshold::threshold_schnorr::pascal_matrix`. This file, `Spec.lean`,
which defines what the theorems use, and `Assumptions.lean`, which states the assumptions they
take, are the claim of the proofs, so a reviewer reads all three in full. The files in `Proofs/`
are lemmas, which Lean checks.

The theorems are about `LazyPascalMatrixMultiplier`, which `Presignatures::new` uses, and about
the matrix it multiplies with. `LazyPascalVectorMultiplier` is a part of it, whose lemmas are in
`Proofs/Vector.lean`. The first two theorems are about the Lean translation of the Rust code in
`Generated/`. The multiplier is generic over `C: Copy + AddAssign`, and the translation takes the
implementations of these traits as the arguments `copy` and `add`. The theorems hold for every `C`
whose `+=` is the addition of a commutative monoid (`AddAssignIsAdd`), so for both the scalars and
the group elements that `Presignatures::new` multiplies.
-/

open Aeneas Aeneas.Std Result
open fastcrypto_threshold fastcrypto_threshold.threshold_schnorr.pascal_matrix

namespace PascalMatrixProofs

/-- `LazyPascalMatrixMultiplier` multiplies the Pascal matrix with each column of a matrix. On a
valid input (`ValidInput`), `LazyPascalMatrixMultiplier::new(height, columns)` returns an iterator
that yields the products of the first `height` rows of the Pascal matrix with each column, from the
last column to the first (`pascalMatrixOutput`), and then `None` (`Yields`). -/
theorem matrix_multiplier_correct {C : Type} [AddCommMonoid C] (hpop : VecPopReturnsLast)
    (copy : core.marker.Copy C) (add : core.ops.arith.AddAssign C C) (hadd : AddAssignIsAdd add)
    (height : Usize) (columns : alloc.vec.Vec (alloc.vec.Vec C))
    (hvalid : ValidInput height columns) :
    LazyPascalMatrixMultiplier.new copy add height columns ⦃ it =>
      Yields (LazyPascalMatrixMultiplier.Insts.CoreIterTraitsIteratorIterator.next copy add)
        (LazyPascalMatrixMultiplier.Insts.CoreIterTraitsIteratorIterator.size_hint copy add) it
        (pascalMatrixOutput height.val (columns.val.map (·.val))) ⦄ := by
  obtain ⟨hcols, hh, width, hhw, hwidth⟩ := hvalid
  apply WP.spec_mono (matrix_new_spec hpop copy add height columns width hcols hh hhw hwidth)
  rintro s ⟨-, hs⟩ m
  apply WP.spec_mono (nexts_spec _ MatYields (matrix_next_spec hpop copy add hadd) m s _ hs)
  rintro ⟨ys, s'⟩ ⟨hys, hs'⟩
  refine ⟨hys, fun hmax => WP.spec_mono (matrix_size_hint_spec copy add s' _ hs' ?_) ?_⟩
  · rw [List.length_drop]; omega
  · rintro p ⟨h1, h2⟩
    exact ⟨by rw [h1, List.length_drop], h2⟩

/-- `LazyPascalMatrixMultiplier::new(height, columns)` panics on every input that is not valid
(`ValidInput`), as its documentation states. With `matrix_multiplier_correct`, it returns exactly
on the valid inputs. -/
theorem matrix_new_panics {C : Type} (hpop : VecPopReturnsLast) (copy : core.marker.Copy C)
    (add : core.ops.arith.AddAssign C C) (height : Usize)
    (columns : alloc.vec.Vec (alloc.vec.Vec C)) (h : ¬ ValidInput height columns) :
    ∃ e, LazyPascalMatrixMultiplier.new copy add height columns = fail e :=
  matrix_new_fails hpop copy add height columns h

/-- The Pascal matrix with `h` rows and `W` columns is super-invertible over every field `F` whose
characteristic is `0` or at least `W`: any `h` of its columns are linearly independent over `F`.

`Presignatures::new` multiplies columns of `W` nonces with `h = W - (t - 1)` rows, over the scalar
field `F` of secp256k1, whose characteristic is a prime larger than `2²⁵⁵`. The scalars and the
group elements are vector spaces over `F`, and there the output of `matrix_multiplier_correct` is
the product with this matrix over `F` (see `pascalColumn`). An adversary chooses at most `t - 1`
entries of a column, so at least `h` are honest, and their columns of the matrix are linearly
independent. So for any values the adversary chooses, the `h` outputs range over all of `Fʰ` as the
honest entries do, each output being reached by the same number of honest entries. -/
theorem pascal_matrix_superinvertible {F : Type} [Field F] (h W : ℕ)
    (hW : ringChar F = 0 ∨ W ≤ ringChar F) :
    SuperInvertible ((pascalMatrix h W).map (Nat.cast : ℕ → F)) :=
  pascal_superinvertible h W hW

end PascalMatrixProofs

#print axioms PascalMatrixProofs.matrix_multiplier_correct
#print axioms PascalMatrixProofs.matrix_new_panics
#print axioms PascalMatrixProofs.pascal_matrix_superinvertible

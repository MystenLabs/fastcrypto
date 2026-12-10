-- THIS FILE IS AI-ONLY
import Mathlib.LinearAlgebra.Vandermonde
import Mathlib.RingTheory.Polynomial.Pochhammer
import pascal_matrix.Spec

/-!
The Pascal matrix is super-invertible over a field whose characteristic is `0` or at least its
width. Row `i` of the Pascal matrix is the polynomial `(x + i choose i)` evaluated at the columns
`x = 0, 1, …`, and `i! • (x + i choose i) = (x + 1)(x + 2)⋯(x + i)` is a monic polynomial of degree
`i` in `x`. So any `h` columns of the first `h` rows make a Vandermonde matrix at distinct points,
times an invertible diagonal matrix, and the Vandermonde determinant is not zero.
-/

open Polynomial

namespace PascalMatrixProofs

variable {F : Type _} [Field F]

/-- `(m : F) ≠ 0` for `0 < m < W` when the characteristic of `F` is `0` or at least `W`. -/
lemma natCast_ne_zero_of_lt {W : ℕ} (hW : ringChar F = 0 ∨ W ≤ ringChar F) {m : ℕ}
    (h0 : 0 < m) (hm : m < W) : (m : F) ≠ 0 := by
  rw [Ne, ringChar.spec]
  rcases hW with h | h
  · rw [h, zero_dvd_iff]; omega
  · intro hd; have := Nat.le_of_dvd h0 hd; omega

/-- Distinct naturals below `W` stay distinct in `F` when its characteristic is `0` or at least
`W`. -/
lemma natCast_inj_of_lt {W : ℕ} (hW : ringChar F = 0 ∨ W ≤ ringChar F) {a b : ℕ} (ha : a < W)
    (hb : b < W) (h : (a : F) = b) : a = b := by
  wlog hab : a ≤ b generalizing a b
  · exact (this hb ha h.symm (by omega)).symm
  by_contra hne
  have : ((b - a : ℕ) : F) = 0 := by rw [Nat.cast_sub hab, h, sub_self]
  exact natCast_ne_zero_of_lt hW (by omega) (by omega) this

/-- `i! • (i + k choose i) = (k + 1)(k + 2)⋯(k + i)`, the rising factorial polynomial of degree `i`
evaluated at `k + 1`. -/
lemma factorial_mul_choose_eq_eval (i k : ℕ) :
    (i.factorial : F) * ((i + k).choose i : F) = (ascPochhammer F i).eval ((k : F) + 1) := by
  rw [show (k : F) + 1 = ((k + 1 : ℕ) : F) by push_cast; ring,
    ascPochhammer_nat_eq_natCast_ascFactorial, Nat.ascFactorial_eq_factorial_mul_choose,
    Nat.add_comm k i, Nat.cast_mul]

lemma pascal_superinvertible (h W : ℕ) (hW : ringChar F = 0 ∨ W ≤ ringChar F) :
    SuperInvertible ((pascalMatrix h W).map (Nat.cast : ℕ → F)) := by
  intro s hs
  -- The columns `s j` give the distinct points `s j + 1` of `F`.
  let v : Fin h → F := fun j => ((s j).val : F) + 1
  have hv : Function.Injective v := fun a b hab =>
    hs (Fin.ext (natCast_inj_of_lt hW (s a).isLt (s b).isLt (by simpa [v] using hab)))
  -- The Vandermonde matrix at these points has the determinant of the matrix of the rising
  -- factorial polynomials evaluated at them, which is the chosen columns times `diag(i!)`.
  have hdet := Matrix.det_eval_matrixOfPolynomials_eq_det_vandermonde v
    (fun i => ascPochhammer F i.val) (fun i => ascPochhammer_natDegree F i.val)
    (fun i => monic_ascPochhammer F i.val)
  have hmat : (Matrix.of fun i j => (ascPochhammer F (j : Fin h).val).eval (v i)) =
      (Matrix.diagonal (fun i : Fin h => (i.val.factorial : F)) *
        ((pascalMatrix h W).map (Nat.cast : ℕ → F)).submatrix id s).transpose := by
    ext i j
    simp only [Matrix.of_apply, Matrix.transpose_apply, Matrix.diagonal_mul,
      Matrix.submatrix_apply, id, Matrix.map_apply, pascalMatrix, v]
    exact (factorial_mul_choose_eq_eval j.val (s i).val).symm
  rw [hmat, Matrix.det_transpose, Matrix.det_mul] at hdet
  have hne := Matrix.det_vandermonde_ne_zero_iff.mpr hv
  rw [hdet] at hne
  exact right_ne_zero_of_mul hne

end PascalMatrixProofs

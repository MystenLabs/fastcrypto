-- THIS FILE IS AI-ONLY
import Aeneas

/-!
The arithmetic behind the Pascal multipliers. Each call of `next` replaces the buffer `b` by its
suffix sums `suffixSums b`, whose entry `j` is `b[j] + b[j+1] + ⋯`. After `t + 1` calls, entry `0`
of the buffer is row `t` of the Pascal matrix times the input `x`, `∑ₖ (t + k choose t) • x[k]`
(`suffixSums_iterate_zero`). The proof is by Pascal's rule.
-/

open Finset

namespace PascalMatrixProofs

variable {C : Type _} [AddCommMonoid C]

/-- Entry `j` of `suffixSums x` is `x[j] + x[j+1] + ⋯ + x[n-1]`, where `n` is the length of `x`. -/
def suffixSums (x : List C) : List C :=
  List.ofFn fun j : Fin x.length => ∑ k ∈ Ico j.val x.length, x.getD k 0

@[simp]
lemma suffixSums_length (x : List C) : (suffixSums x).length = x.length := by
  simp [suffixSums]

@[simp]
lemma suffixSums_iterate_length (x : List C) (t : ℕ) : (suffixSums^[t] x).length = x.length := by
  induction t with
  | zero => rfl
  | succ t ih => rw [Function.iterate_succ_apply', suffixSums_length, ih]

lemma suffixSums_getD (x : List C) (j : ℕ) :
    (suffixSums x).getD j 0 = ∑ k ∈ Ico j x.length, x.getD k 0 := by
  by_cases hj : j < x.length
  · simp [suffixSums, List.getD_eq_getElem?_getD, hj]
  · rw [Ico_eq_empty (by omega), sum_empty]
    simp [List.getD_eq_getElem?_getD, show x.length ≤ j by omega]

/-- Entry `j` of the buffer after `t + 1` calls of `next` on `x`, of length `n`:
`∑_{d < n - j} (d + t choose t) • x[j + d]`. -/
def entry (x : List C) (t j : ℕ) : C :=
  ∑ d ∈ range (x.length - j), (d + t).choose t • x.getD (j + d) 0

/-- Pascal's rule, on the entries: `entry (t + 1) j = entry t j + entry (t + 1) (j + 1)`. -/
lemma entry_succ (x : List C) (t j : ℕ) (hj : j < x.length) :
    entry x (t + 1) j = entry x t j + entry x (t + 1) (j + 1) := by
  obtain ⟨m, hm⟩ : ∃ m, x.length - j = m + 1 := ⟨x.length - j - 1, by omega⟩
  have hm' : x.length - (j + 1) = m := by omega
  have hterm : ∀ d ∈ range m,
      (d + 1 + (t + 1)).choose (t + 1) • x.getD (j + (d + 1)) 0 =
        (d + 1 + t).choose t • x.getD (j + (d + 1)) 0 +
          (d + (t + 1)).choose (t + 1) • x.getD (j + 1 + d) 0 := by
    intro d _
    rw [show d + 1 + (t + 1) = (d + 1 + t) + 1 by omega, Nat.choose_succ_succ', add_nsmul,
      show d + 1 + t = d + (t + 1) by omega, show j + 1 + d = j + (d + 1) by omega]
  simp only [entry, hm, hm', sum_range_succ']
  rw [sum_congr rfl hterm, sum_add_distrib]
  simp only [zero_add, add_zero, Nat.choose_self]
  abel

lemma entry_of_le (x : List C) (t j : ℕ) (hj : x.length ≤ j) : entry x t j = 0 := by
  simp [entry, show x.length - j = 0 by omega]

/-- Summing the entries `j, j+1, …` of round `t` gives entry `j` of round `t + 1`. -/
lemma sum_Ico_entry (x : List C) (t j : ℕ) :
    ∑ k ∈ Ico j x.length, entry x t k = entry x (t + 1) j := by
  induction h : x.length - j generalizing j with
  | zero => rw [Ico_eq_empty (by omega), sum_empty, entry_of_le _ _ _ (by omega)]
  | succ m ih =>
    rw [sum_eq_sum_Ico_succ_bot (show j < x.length by omega), ih (j + 1) (by omega),
      entry_succ x t j (by omega)]

lemma suffixSums_iterate_getD (x : List C) (t j : ℕ) :
    (suffixSums^[t + 1] x).getD j 0 = entry x t j := by
  induction t generalizing j with
  | zero =>
    simp only [zero_add, Function.iterate_one, suffixSums_getD, entry, add_zero,
      Nat.choose_zero_right, one_nsmul]
    rw [sum_Ico_eq_sum_range]
  | succ t ih =>
    rw [Function.iterate_succ_apply', suffixSums_getD, suffixSums_iterate_length]
    simp only [ih]
    exact sum_Ico_entry x t j

/-- After `t + 1` calls of `next` on `x`, entry `0` of the buffer is
`∑ₖ (t + k choose t) • x[k]`. -/
lemma suffixSums_iterate_zero (x : List C) (t : ℕ) (h : 0 < x.length) :
    (suffixSums^[t + 1] x)[0]'(by simpa using h) =
      ∑ k : Fin x.length, (t + k).choose t • x[k] := by
  have h1 : 0 < (suffixSums^[t + 1] x).length := by simpa using h
  rw [show (suffixSums^[t + 1] x)[0] = (suffixSums^[t + 1] x).getD 0 0 by
    rw [List.getD_eq_getElem?_getD, List.getElem?_eq_getElem h1, Option.getD_some]]
  rw [suffixSums_iterate_getD, entry, Nat.sub_zero,
    ← Fin.sum_univ_eq_sum_range (fun d => (d + t).choose t • x.getD (0 + d) 0)]
  refine sum_congr rfl fun k _ => ?_
  simp [add_comm t, List.getD_eq_getElem?_getD]

end PascalMatrixProofs

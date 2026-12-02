import knapsack_weight_reduction.Assumptions
import knapsack_weight_reduction.Proofs.Reduce

/-!
The theorems about `fastcrypto_threshold::knapsack_weight_reduction`. This file and
`Assumptions.lean`, which states the assumptions they take, are the claim of the proofs, so a
reviewer reads both in full. The files in `Proofs/` are lemmas, which Lean checks.

The theorems are about the Lean translation of the Rust code in `Generated/`. There, a `U16` is a
Rust `u16`, which Lean converts to its value as a natural number where needed, so sums do not
overflow.
-/

open Aeneas Aeneas.Std Result
open fastcrypto_threshold fastcrypto_threshold.knapsack_weight_reduction

namespace WeightReductionProofs

/-- `verify_reduction` does not panic, and is sound. `verify_reduction(weights, t, f, delta,
reduction)` with `reduction = (weights', t', f')` returns on every input: the `panic!` in
`max_reduced_weight` is unreachable. And if it returns `Ok(())`, then `weights'` has as many
entries as `weights`, `0 < f' < t'`, and for every set `S` of parties, writing `w(S)` and `w'(S)`
for the sums of the original and reduced weights of the parties in `S`:
* (P) `w(S) < t` implies `w'(S) < t'`,
* (L1) `w(S) ≥ t + f + delta` implies `w'(S) ≥ t' + f'`,
* (L2) `w(S) ≤ f` implies `w'(S) ≤ f'`,
* (L3) `w(S) ≥ t + delta` implies `w'(S) ≥ t'`. -/
theorem verify_reduction_sound (hts : ToStringReturns)
    (weights : Slice U16) (t f delta : U16) (weights' : alloc.vec.Vec U16) (t' f' : U16) :
    verify_reduction weights t f delta ⟨weights', t', f'⟩ ⦃ res =>
      res = .Ok () →
        ∃ h : weights'.length = weights.length,
          0 < f'.val ∧ f'.val < t'.val ∧
          ∀ S : Finset (Fin weights.length),
            let w : ℕ := ∑ i ∈ S, weights.val[i]
            let w' : ℕ := ∑ i ∈ S, weights'.val[i]'(by have := i.isLt; scalar_tac)
            (w < t → w' < t') ∧
            (w ≥ t + f + delta → w' ≥ t' + f') ∧
            (w ≤ f → w' ≤ f') ∧
            (w ≥ t + delta → w' ≥ t') ⦄ := by
  apply WP.spec_mono (verify_reduction_spec (toStringSpec_of hts) weights t f delta
    ⟨weights', t', f'⟩)
  intro res h hok
  obtain ⟨hlen, hf, hft, hall⟩ := h hok
  refine ⟨hlen, hf, hft, fun S => ?_⟩
  have := hall (fun i => decide (i ∈ S.map Fin.valEmbedding))
  simp only [ReductionPropertiesHold] at this
  dsimp only at hlen
  intro w w'
  have e1 : w = wsum weights.val (fun i => decide (i ∈ S.map Fin.valEmbedding)) true
      weights.val.length := sum_fin_eq_wsum _ _ S _ fun i => by
    have := i.isLt; simp only [Slice.length] at this; simp [Fin.getElem_fin, getElem!_pos, this]
  have e2 : w' = wsum weights'.val (fun i => decide (i ∈ S.map Fin.valEmbedding)) true
      weights.val.length := sum_fin_eq_wsum _ _ S _ fun i => by
    have := i.isLt; simp only [Slice.length, alloc.vec.Vec.length] at this hlen
    simp [Fin.getElem_fin, getElem!_pos, show i.val < weights'.val.length by omega]
  rw [e1, e2]; exact this

/-- `reduce_weights` does not panic, and is correct.
`reduce_weights(weights, t, f, delta, total_weight_lower_bound)` returns on every input. When it
returns `Ok(reduction)`, `verify_reduction(weights, t, f, delta, reduction)` returns `Ok(())`, and
the total reduced weight `W'` is between `total_weight_lower_bound` and the total weight `W`. And
when the input passes the checks at the start of `reduce_weights`, it returns `Ok`. -/
theorem reduce_weights_correct (hts : ToStringReturns) (hsort : SortByPermutes)
    (weights : Slice U16) (t f delta total_weight_lower_bound : U16) :
    reduce_weights weights t f delta total_weight_lower_bound ⦃ res =>
      let W : ℕ := (weights.val.map (·.val)).sum
      (∀ reduction, res = .Ok reduction →
        let W' : ℕ := (reduction.weights.val.map (·.val)).sum
        verify_reduction weights t f delta reduction = ok (.Ok ()) ∧
          total_weight_lower_bound.val ≤ W' ∧ W' ≤ W) ∧
      (0 < weights.length ∧ weights.length ≤ 1000 ∧ (∀ w ∈ weights.val, w.val ≤ 10000) ∧
          W ≤ 65535 ∧ 0 < f.val ∧ f.val < t.val ∧ t.val + 2 * f.val ≤ W ∧
          t.val + f.val + delta.val ≤ W ∧
          0 < total_weight_lower_bound.val ∧ total_weight_lower_bound.val ≤ W →
        ∃ reduction, res = .Ok reduction) ⦄ := by
  have hsort' : GreedySortSpec := fun reduced weights s h => by
    obtain ⟨s', h1, h2⟩ := hsort
      greedy_reject.closure.Insts.CoreOpsFunctionFnMutPairShared2UsizeShared3UsizeOrdering s
      ((reduced, weights) : greedy_reject.closure)
      ⟨densityCmp reduced weights, greedy_comparator_total reduced weights s.val h⟩
    rw [h1]; simpa using h2
  apply WP.spec_mono (reduce_weights_spec (toStringSpec_of hts) hsort' weights t f delta
    total_weight_lower_bound)
  rintro res ⟨hok, hvalid⟩
  have hW : total weights.val weights.length = (weights.val.map (·.val)).sum := total_eq_sum _
  refine ⟨fun reduction h => ?_, fun ⟨h0, hN, hmax, hrest⟩ => hvalid ?_⟩
  · obtain ⟨hp, hl, hlb, htot⟩ := hok reduction h
    have hW' : total reduction.weights.val weights.length =
        (reduction.weights.val.map (·.val)).sum := by
      rw [← hl]; exact total_eq_sum _
    exact ⟨hp, hW' ▸ hlb, hW' ▸ hW ▸ htot⟩
  · refine ⟨h0, hN, fun j hj => ?_, by simpa only [ValidInputs, hW] using hrest⟩
    simp only [Slice.length] at hj
    simpa [getElem!_pos, hj] using hmax _ (List.getElem_mem hj)

end WeightReductionProofs

#print axioms WeightReductionProofs.verify_reduction_sound
#print axioms WeightReductionProofs.reduce_weights_correct

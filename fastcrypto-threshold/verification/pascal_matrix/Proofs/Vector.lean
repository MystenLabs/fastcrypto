-- THIS FILE IS AI-ONLY
import pascal_matrix.Generated.Funs
import pascal_matrix.Assumptions
import pascal_matrix.Spec
import pascal_matrix.Proofs.Pascal

/-!
What `LazyPascalVectorMultiplier`'s `new`, `remaining` and `next` do, which
`LazyPascalMatrixMultiplier` uses. `VecYields s r` says that the multiplier `s` yields the list `r`
and then `None`: `next` returns the head of `r` and leaves a multiplier that yields its tail
(`vector_next_spec`). The multiplier that `new(height, x)` returns yields `pascalColumn height x`
(`vector_new_spec`), and `new` panics on the inputs that its documentation names
(`vector_new_fails`).
-/

open Aeneas Aeneas.Std Result ControlFlow
open fastcrypto_threshold fastcrypto_threshold.threshold_schnorr.pascal_matrix

namespace PascalMatrixProofs

/-! ## Range iterators -/

@[step]
lemma rev_spec (r : core.ops.range.Range Usize) :
    core.iter.traits.iterator.Iterator.rev.trait_default
      (core.iter.traits.iterator.IteratorRange core.iter.range.StepUsize)
      (core.ops.range.Range.Insts.DoubleEndedIterator core.iter.range.StepUsize) r
    ⦃ it => it = ⟨r⟩ ⦄ := by
  simp [core.iter.traits.iterator.Iterator.rev.trait_default,
    core.iter.traits.iterator.Iterator.rev.default]

/-- `next` on `(start..end).rev()` yields `end - 1` and decrements `end`, while `start < end`. -/
@[step]
lemma rev_next_spec (it : core.iter.adapters.rev.Rev (core.ops.range.Range Usize)) :
    core.iter.adapters.rev.Rev.Insts.CoreIterTraitsIteratorIterator.next
      (core.ops.range.Range.Insts.DoubleEndedIterator core.iter.range.StepUsize) it
    ⦃ o it' =>
      (if it.iter.start.val < it.iter.end.val then
        ∃ e : Usize, e.val + 1 = it.iter.end.val ∧ o = some e ∧ it'.iter.end = e
      else o = none ∧ it'.iter.end = it.iter.end) ∧
      it'.iter.start = it.iter.start ⦄ := by
  rcases it with ⟨⟨s, e⟩⟩
  simp only [core.iter.adapters.rev.Rev.Insts.CoreIterTraitsIteratorIterator.next,
    core.ops.range.Range.Insts.CoreIterTraitsDoubleEndedIterator.next_back,
    core.iter.range.StepUsize, core.iter.range.UScalarStep,
    core.iter.range.UScalarStep.backward_checked]
  by_cases h : s.val < e.val
  · have h1 : 1 ≤ e.val := by scalar_tac
    simp [core.cmp.impls.PartialOrdUsize.lt, h, h1, UScalar.ofNatCore_val_eq]
  · simp [core.cmp.impls.PartialOrdUsize.lt, h]

variable {C : Type} [AddCommMonoid C]

/-! ## The loop in `next` -/

/-- The loop `for j in (1..n).rev() { b[j - 1] += b[j] }` replaces `b` by its suffix sums: the
entries from `end - 1` on are done, those before it are as they were. -/
lemma next_loop_spec (add : core.ops.arith.AddAssign C C) (hadd : AddAssignIsAdd add)
    (b : List C) (iter : core.iter.adapters.rev.Rev (core.ops.range.Range Usize))
    (v : alloc.vec.Vec C) (hs : iter.iter.start.val = 1) (he : 1 ≤ iter.iter.end.val)
    (hen : iter.iter.end.val ≤ b.length) (hlen : v.length = b.length)
    (hv : ∀ k < b.length, v.val.getD k 0 =
      if k + 1 < iter.iter.end.val then b.getD k 0 else (suffixSums b).getD k 0) :
    LazyPascalVectorMultiplier.Insts.CoreIterTraitsIteratorIterator.next_loop add iter v
    ⦃ r => r.val = suffixSums b ⦄ := by
  unfold LazyPascalVectorMultiplier.Insts.CoreIterTraitsIteratorIterator.next_loop
  apply loop.spec_decr_nat
    (measure := fun (p : core.iter.adapters.rev.Rev (core.ops.range.Range Usize) ×
      alloc.vec.Vec C) => p.1.iter.end.val)
    (inv := fun (p : core.iter.adapters.rev.Rev (core.ops.range.Range Usize) ×
      alloc.vec.Vec C) =>
      p.1.iter.start.val = 1 ∧ 1 ≤ p.1.iter.end.val ∧ p.1.iter.end.val ≤ b.length ∧
      p.2.length = b.length ∧
      ∀ k < b.length, p.2.val.getD k 0 =
        if k + 1 < p.1.iter.end.val then b.getD k 0 else (suffixSums b).getD k 0)
  · rintro ⟨it, v⟩ ⟨hs, he, hen, hlen, hv⟩
    unfold LazyPascalVectorMultiplier.Insts.CoreIterTraitsIteratorIterator.next_loop.body
    simp only at hs he hen hlen hv ⊢
    let* ⟨ o, it1, ho, hs1 ⟩ ← rev_next_spec
    split_ifs at ho with hlt
    · obtain ⟨j, hj, rfl, hend1⟩ := ho
      simp only [step_simps]
      let* ⟨ term, term_post ⟩ ← alloc.vec.Vec.index_usize_spec
      let* ⟨ i, i_post ⟩ ← Usize.sub_spec
      let* ⟨ t, back, t_post, back_post ⟩ ← alloc.vec.Vec.index_mut_usize_spec
      rw [hadd t term]
      simp only [bind_ok, WP.spec_ok]
      have hj1 : 1 ≤ j.val := by omega
      have hjn : j.val < b.length := by omega
      have hi : i.val = j.val - 1 := by scalar_tac
      have hvi := hv i.val (by omega)
      have hvj := hv j.val hjn
      simp only [show i.val + 1 < it.iter.end.val by omega, show ¬ j.val + 1 < it.iter.end.val by omega,
        ite_true, ite_false] at hvi hvj
      have hlen' : v.val.length = b.length := by simpa [alloc.vec.Vec.length] using hlen
      have hterm : term = (suffixSums b).getD j.val 0 := by
        rw [term_post, ← hvj, List.getD_eq_getElem?_getD, List.getElem?_eq_getElem (by omega),
          Option.getD_some]
      have ht : t = b.getD i.val 0 := by
        rw [t_post, ← hvi, List.getD_eq_getElem?_getD, List.getElem?_eq_getElem (by omega),
          Option.getD_some]
      refine ⟨by rw [hs1]; exact hs, by rw [hend1]; omega, by rw [hend1]; omega,
        by simp [back_post, hlen], ?_, by rw [hend1]; omega⟩
      intro k hk
      rw [back_post, alloc.vec.Vec.set_val_eq, hend1]
      by_cases hki : k = i.val
      · subst hki
        simp only [List.getD_eq_getElem?_getD, List.getElem?_set_self (show i.val < v.val.length by omega),
          Option.getD_some, show ¬ i.val + 1 < j.val by omega, ite_false]
        rw [ht, hterm, ← List.getD_eq_getElem?_getD, suffixSums_getD, suffixSums_getD,
          show j.val = i.val + 1 by omega,
          Finset.sum_eq_sum_Ico_succ_bot (show i.val < b.length by omega)]
      · rw [List.getD_eq_getElem?_getD, List.getElem?_set_ne (Ne.symm hki),
          ← List.getD_eq_getElem?_getD, hv k hk]
        have : k + 1 < it.iter.end.val ↔ k + 1 < j.val := by omega
        simp only [this]
    · obtain ⟨rfl, hend1⟩ := ho
      simp only [WP.spec_ok]
      have hend : it.iter.end.val = 1 := by omega
      apply List.ext_getElem (by simp [← hlen])
      intro k hk hk'
      have := hv k (by simpa [hlen] using hk)
      simp only [hend, show ¬ k + 1 < 1 by omega, ite_false,
        List.getD_eq_getElem?_getD, List.getElem?_eq_getElem hk,
        List.getElem?_eq_getElem hk', Option.getD_some] at this
      exact this
  · exact ⟨hs, he, hen, hlen, hv⟩

/-! ## The state of a vector multiplier -/

/-- `s` is the multiplier that `new` makes from `x`, after `s.counter` calls of `next`. -/
def VecState (x : List C) (s : LazyPascalVectorMultiplier C) : Prop :=
  0 < s.height.val ∧ s.height.val ≤ x.length ∧ s.counter.val ≤ s.height.val ∧
    s.buffer.val = suffixSums^[s.counter.val] x

/-- `s` yields the values `r` and then `None`. -/
def VecYields (s : LazyPascalVectorMultiplier C) (r : List C) : Prop :=
  ∃ x, VecState x s ∧ r = (pascalColumn s.height.val x).drop s.counter.val

lemma suffixSums_getD_last (b : List C) (k : ℕ) (hk : k + 1 = b.length) :
    (suffixSums b).getD k 0 = b.getD k 0 := by
  rw [suffixSums_getD, ← hk, Finset.sum_eq_sum_Ico_succ_bot (by omega), Finset.Ico_self,
    Finset.sum_empty, add_zero]

lemma getElem?_pascalColumn (h : ℕ) (x : List C) (i : ℕ) (hi : i < h) :
    (pascalColumn h x)[i]? = some (∑ k : Fin x.length, (i + k.val).choose i • x[k]) := by
  simp [pascalColumn, pascalMatrix, hi]

@[simp]
lemma pascalColumn_length (h : ℕ) (x : List C) : (pascalColumn h x).length = h := by
  simp [pascalColumn]

/-! ## `new`, `remaining` and `next` -/

lemma vector_new_spec (copy : core.marker.Copy C) (add : core.ops.arith.AddAssign C C)
    (height : Usize) (v : alloc.vec.Vec C) (h0 : 0 < height.val) (hle : height.val ≤ v.length) :
    LazyPascalVectorMultiplier.new copy add height v ⦃ s =>
      s.height = height ∧ VecYields s (pascalColumn height.val v.val) ⦄ := by
  unfold LazyPascalVectorMultiplier.new
  simp only [massert, alloc.vec.Vec.len]
  have h1 : height ≤ v.len := by scalar_tac
  have h2 : height > 0#usize := by scalar_tac
  simp only [h1, h2, ite_true, bind_ok, WP.spec_ok]
  exact ⟨by simp, v.val, ⟨h0, by simpa using hle, by simp, by simp⟩, by simp⟩

omit [AddCommMonoid C] in
lemma vector_new_fails (copy : core.marker.Copy C) (add : core.ops.arith.AddAssign C C)
    (height : Usize) (v : alloc.vec.Vec C) (h : ¬ (0 < height.val ∧ height.val ≤ v.length)) :
    ∃ e, LazyPascalVectorMultiplier.new copy add height v = fail e := by
  unfold LazyPascalVectorMultiplier.new
  simp only [massert, alloc.vec.Vec.len]
  by_cases h1 : height ≤ v.len
  · have h2 : ¬ height > 0#usize := by scalar_tac
    simp [h1, h2]
  · simp [h1]

omit [AddCommMonoid C] in
lemma vector_remaining_spec (copy : core.marker.Copy C) (add : core.ops.arith.AddAssign C C)
    (s : LazyPascalVectorMultiplier C) (hc : s.counter.val ≤ s.height.val) :
    LazyPascalVectorMultiplier.remaining copy add s ⦃ r =>
      r.val = s.height.val - s.counter.val ⦄ := by
  unfold LazyPascalVectorMultiplier.remaining
  step*

lemma vector_next_spec (copy : core.marker.Copy C) (add : core.ops.arith.AddAssign C C)
    (hadd : AddAssignIsAdd add) (s : LazyPascalVectorMultiplier C) (r : List C)
    (hs : VecYields s r) :
    LazyPascalVectorMultiplier.Insts.CoreIterTraitsIteratorIterator.next copy add s ⦃ o s' =>
      o = r.head? ∧ VecYields s' r.tail ∧ s'.height = s.height ⦄ := by
  obtain ⟨x, ⟨h0, hle, hc, hbuf⟩, rfl⟩ := hs
  unfold LazyPascalVectorMultiplier.Insts.CoreIterTraitsIteratorIterator.next
  split_ifs with hdone
  · have hceq : s.counter.val = s.height.val := by scalar_tac
    simp only [WP.spec_ok, hceq]
    refine ⟨by simp, ⟨x, ⟨h0, hle, hc, hbuf⟩, by simp [hceq]⟩, rfl⟩
  · have hclt : s.counter.val < s.height.val := by scalar_tac
    have hblen : s.buffer.val.length = x.length := by rw [hbuf]; simp
    have hn : 1 ≤ x.length := by omega
    simp only [alloc.vec.Vec.len]
    let* ⟨ iter, iter_post ⟩ ← rev_spec
    have hloop := next_loop_spec add hadd s.buffer.val iter s.buffer
      (by simp [iter_post]) (by simp [iter_post]; omega) (by simp [iter_post]) rfl
      (fun k hk => by
        simp only [iter_post, Usize.ofNatCore_val_eq]
        split_ifs with hk1
        · rfl
        · exact (suffixSums_getD_last _ _ (by omega)).symm)
    let* ⟨ v, v_post ⟩ ← hloop
    let* ⟨ i1, i1_post ⟩ ← Usize.add_spec
    have hv : v.val = suffixSums^[s.counter.val + 1] x := by
      rw [v_post, hbuf, Function.iterate_succ_apply']
    have hvlen : 0 < v.length := by simp [alloc.vec.Vec.length, hv]; omega
    let* ⟨ t, t_post ⟩ ← alloc.vec.Vec.index_usize_spec
    refine ⟨?_, x, ⟨h0, hle, by simp only [i1_post]; omega, by simp only [i1_post, hv]⟩, ?_⟩
    · rw [List.head?_drop, getElem?_pascalColumn _ _ _ hclt, t_post]
      simp only [hv]
      rw [suffixSums_iterate_zero x _ (by omega)]
    · simp [List.tail_drop, i1_post]

end PascalMatrixProofs

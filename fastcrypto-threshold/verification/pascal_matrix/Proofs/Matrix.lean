-- THIS FILE IS AI-ONLY
import pascal_matrix.Proofs.Vector

/-!
What `LazyPascalMatrixMultiplier`'s `new`, `next` and `size_hint` do. `MatYields s r` says that the
multiplier `s` yields the list `r` and then `None`: `next` returns the head of `r` and leaves a
multiplier that yields its tail (`matrix_next_spec`), and `size_hint` returns the length of `r`
(`matrix_size_hint_spec`). The multiplier that `new(height, columns)` returns yields
`pascalMatrixOutput height columns` (`matrix_new_spec`), and `new` panics on the inputs that its
documentation names (`matrix_new_fails`). `nexts_spec` turns these into what `m` calls of `next`
return.
-/

open Aeneas Aeneas.Std Result ControlFlow
open fastcrypto_threshold fastcrypto_threshold.threshold_schnorr.pascal_matrix

namespace PascalMatrixProofs

/-! ## Calling `next` a number of times -/

/-- If `next` returns the head of what an iterator yields and leaves an iterator that yields its
tail, then `m` calls of `next` return its first `m` entries, and `None` past its end. -/
lemma nexts_spec {S T : Type} (next : S → Result (Option T × S)) (Yields : S → List T → Prop)
    (hnext : ∀ s r, Yields s r → next s ⦃ o s' => o = r.head? ∧ Yields s' r.tail ⦄)
    (m : ℕ) (s : S) (r : List T) (hs : Yields s r) :
    nexts next m s ⦃ ys s' => ys = List.ofFn (fun i : Fin m => r[i.val]?) ∧
      Yields s' (r.drop m) ⦄ := by
  induction m generalizing s r with
  | zero => simp [nexts, hs]
  | succ m ih =>
    unfold nexts
    let* ⟨ o, s', ho, hs' ⟩ ← hnext s r hs
    let* ⟨ ys, s'', hys, hs'' ⟩ ← ih s' r.tail hs'
    subst ho hys
    refine ⟨?_, by simpa [List.drop_drop, Nat.add_comm] using hs''⟩
    rw [List.ofFn_succ]
    cases r <;> simp

variable {C : Type} [AddCommMonoid C]

/-! ## The state of a matrix multiplier -/

@[simp]
lemma pascalMatrixOutput_nil (h : ℕ) : pascalMatrixOutput h ([] : List (List C)) = [] := by
  simp [pascalMatrixOutput]

lemma pascalMatrixOutput_concat (h : ℕ) (xs : List (List C)) (x : List C) :
    pascalMatrixOutput h (xs ++ [x]) = pascalColumn h x ++ pascalMatrixOutput h xs := by
  simp [pascalMatrixOutput]

lemma pascalMatrixOutput_length (h : ℕ) (xs : List (List C)) :
    (pascalMatrixOutput h xs).length = xs.length * h := by
  induction xs using List.reverseRecOn with
  | nil => simp
  | append_singleton xs x ih =>
    rw [pascalMatrixOutput_concat, List.length_append, ih, pascalColumn_length]
    simp [Nat.add_mul, Nat.add_comm]

/-- `s` yields the values `r` and then `None`: its current column yields `r₀`, and the columns
still in `buffers` yield their Pascal products after it, from the last to the first. -/
def MatYields (s : LazyPascalMatrixMultiplier C) (r : List C) : Prop :=
  ∃ r₀, VecYields s.current_vector r₀ ∧ s.current_vector.height = s.height ∧
    (∀ c ∈ s.buffers.val, s.height.val ≤ c.length) ∧
    r = r₀ ++ pascalMatrixOutput s.height.val (s.buffers.val.map (·.val))

/-! ## `new` -/

omit [AddCommMonoid C] in
lemma slice_iter_next_eq {T : Type} (it : core.slice.iter.Iter T) :
    core.slice.iter.IteratorSliceIter.next it =
      if h : it.i < it.slice.val.length then ok (some it.slice.val[it.i], { it with i := it.i + 1 })
      else ok (none, it) := by
  unfold core.slice.iter.IteratorSliceIter.next
  by_cases h : it.i < it.slice.val.length
  · have h' : it.i < it.slice.len := by scalar_tac
    rw [dite_eq_left h', dite_eq_left h]; rfl
  · have h' : ¬ it.i < it.slice.len := by scalar_tac
    rw [dite_eq_right h', dite_eq_right h]

omit [AddCommMonoid C] in
lemma new_loop_body_eq (last : alloc.vec.Vec C) (iter : core.slice.iter.Iter (alloc.vec.Vec C)) :
    LazyPascalMatrixMultiplier.new_loop.body last iter =
      if h : iter.i < iter.slice.val.length then
        if iter.slice.val[iter.i].length = last.length then ok (cont { iter with i := iter.i + 1 })
        else fail .assertionFailure
      else ok (done ()) := by
  unfold LazyPascalMatrixMultiplier.new_loop.body
  rw [slice_iter_next_eq]
  by_cases h : iter.i < iter.slice.val.length
  · rw [dite_eq_left h, dite_eq_left h, bind_ok]
    simp only [massert, alloc.vec.Vec.len, UScalar.eq_equiv, Usize.ofNatCore_val_eq]
    by_cases he : (iter.slice.val[iter.i]).val.length = last.val.length
    · rw [ite_eq_left he]; simp [he]
    · rw [ite_eq_right he]; simp [he]
  · rw [dite_eq_right h, dite_eq_right h, bind_ok]
    simp

omit [AddCommMonoid C] in
/-- The loop `for column in buffers.iter() { assert!(column.len() == last.len()) }` returns if the
columns it has not visited have the length of `last`, and panics otherwise. -/
lemma new_loop_eq (last : alloc.vec.Vec C) (iter : core.slice.iter.Iter (alloc.vec.Vec C)) :
    LazyPascalMatrixMultiplier.new_loop iter last =
      if ∀ c ∈ iter.slice.val.drop iter.i, c.length = last.length then ok ()
      else fail .assertionFailure := by
  induction h : iter.slice.val.length - iter.i generalizing iter with
  | zero =>
    unfold LazyPascalMatrixMultiplier.new_loop
    rw [loop, new_loop_body_eq, dite_eq_right (by omega), bind_ok,
      List.drop_eq_nil_of_le (by omega)]
    simp
  | succ n ih =>
    unfold LazyPascalMatrixMultiplier.new_loop
    have hlt : iter.i < iter.slice.val.length := by omega
    rw [loop, new_loop_body_eq, dite_eq_left hlt]
    by_cases he : iter.slice.val[iter.i].length = last.length
    · rw [ite_eq_left he, bind_ok]
      have := ih { iter with i := iter.i + 1 } (by simp only; omega)
      unfold LazyPascalMatrixMultiplier.new_loop at this
      simp only [this]
      rw [List.drop_eq_getElem_cons hlt]
      simp only [List.forall_mem_cons, he, true_and]
    · rw [ite_eq_right he, bind_fail, ite_eq_right]
      intro hall
      exact he (hall _ (by rw [List.drop_eq_getElem_cons hlt]; exact List.mem_cons_self))

lemma matrix_new_spec (hpop : VecPopReturnsLast) (copy : core.marker.Copy C)
    (add : core.ops.arith.AddAssign C C) (height : Usize) (columns : alloc.vec.Vec (alloc.vec.Vec C))
    (width : ℕ) (hcols : 0 < columns.length) (hh : 0 < height.val) (hhw : height.val ≤ width)
    (hwidth : ∀ c ∈ columns.val, c.length = width) :
    LazyPascalMatrixMultiplier.new copy add height columns ⦃ s =>
      s.height = height ∧
        MatYields s (pascalMatrixOutput height.val (columns.val.map (·.val))) ⦄ := by
  unfold LazyPascalMatrixMultiplier.new
  obtain ⟨rest, hp, hrest⟩ := hpop columns
  have hne : columns.val ≠ [] := by
    intro h; simp only [alloc.vec.Vec.length, h, List.length_nil] at hcols; omega
  obtain ⟨last, hlast⟩ : ∃ last, columns.val.getLast? = some last :=
    ⟨columns.val.getLast hne, List.getLast?_eq_some_getLast hne⟩
  have hsplit : columns.val = rest.val ++ [last] := by
    rw [hrest]; exact (List.dropLast_append_getLast? last hlast).symm
  have hmem : ∀ c ∈ rest.val, c ∈ columns.val := fun c hc => by rw [hsplit]; simp [hc]
  have hlastw : last.length = width := hwidth last (by rw [hsplit]; simp)
  simp only [hp, hlast, bind_ok, uncurry_apply_pair, core.option.Option.unwrap, Result.ofOption,
    core.slice.Slice.iter, alloc.vec.Vec.deref]
  rw [new_loop_eq, ite_eq_left, bind_ok]
  swap
  · intro c hc
    have hc' : c ∈ rest.val := by simpa [Slice.from_val] using hc
    rw [hwidth c (hmem c hc'), hlastw]
  apply WP.spec_bind (vector_new_spec copy add height last hh (by omega))
  rintro lpvm ⟨hheight, hyields⟩
  simp only [WP.spec_ok, true_and]
  refine ⟨pascalColumn height.val last.val, hyields, hheight, fun c hc => ?_, ?_⟩
  · rw [hwidth c (hmem c hc)]; exact hhw
  · rw [hsplit, List.map_append, List.map_singleton, pascalMatrixOutput_concat]

omit [AddCommMonoid C] in
lemma matrix_new_fails (hpop : VecPopReturnsLast) (copy : core.marker.Copy C)
    (add : core.ops.arith.AddAssign C C) (height : Usize) (columns : alloc.vec.Vec (alloc.vec.Vec C))
    (h : ¬ (0 < columns.length ∧ 0 < height.val ∧
      ∃ width, height.val ≤ width ∧ ∀ c ∈ columns.val, c.length = width)) :
    ∃ e, LazyPascalMatrixMultiplier.new copy add height columns = fail e := by
  unfold LazyPascalMatrixMultiplier.new
  obtain ⟨rest, hp, hrest⟩ := hpop columns
  by_cases hne : columns.val = []
  · simp [hp, hne, core.option.Option.unwrap, Result.ofOption]
  obtain ⟨last, hlast⟩ : ∃ last, columns.val.getLast? = some last :=
    ⟨columns.val.getLast hne, List.getLast?_eq_some_getLast hne⟩
  have hsplit : columns.val = rest.val ++ [last] := by
    rw [hrest]; exact (List.dropLast_append_getLast? last hlast).symm
  simp only [hp, hlast, bind_ok, uncurry_apply_pair, core.option.Option.unwrap, Result.ofOption,
    core.slice.Slice.iter, alloc.vec.Vec.deref]
  rw [new_loop_eq]
  by_cases hall : ∀ c ∈ rest.val, c.length = last.length
  · rw [ite_eq_left (by simpa [Slice.from_val] using hall), bind_ok]
    have hv : ¬ (0 < height.val ∧ height.val ≤ last.length) := by
      rintro ⟨h0, hw⟩
      refine h ⟨?_, h0, last.length, hw, fun c hc => ?_⟩
      · simp only [alloc.vec.Vec.length, hsplit, List.length_append]; simp
      · rw [hsplit] at hc
        rcases List.mem_append.mp hc with hc | hc
        · exact hall c hc
        · simp only [List.mem_singleton] at hc; rw [hc]
    obtain ⟨e, he⟩ := vector_new_fails copy add height last hv
    exact ⟨e, by rw [he, bind_fail]⟩
  · rw [ite_eq_right (by simpa [Slice.from_val] using hall), bind_fail]
    exact ⟨_, rfl⟩

/-! ## `next` and `size_hint` -/

lemma matrix_next_spec (hpop : VecPopReturnsLast) (copy : core.marker.Copy C)
    (add : core.ops.arith.AddAssign C C) (hadd : AddAssignIsAdd add)
    (s : LazyPascalMatrixMultiplier C) (r : List C) (hs : MatYields s r) :
    LazyPascalMatrixMultiplier.Insts.CoreIterTraitsIteratorIterator.next copy add s ⦃ o s' =>
      o = r.head? ∧ MatYields s' r.tail ⦄ := by
  obtain ⟨r₀, hv, hh, hb, rfl⟩ := hs
  obtain ⟨x, ⟨h0, hle, hc, hbuf⟩, hr₀⟩ := id hv
  unfold LazyPascalMatrixMultiplier.Insts.CoreIterTraitsIteratorIterator.next
  let* ⟨ i, i_post ⟩ ← vector_remaining_spec
  split_ifs with hi
  · -- The current column is done: take the next one, if any.
    have hceq : s.current_vector.counter.val = s.current_vector.height.val := by scalar_tac
    have hr0 : r₀ = [] := by rw [hr₀, hceq]; simp
    subst hr0
    obtain ⟨rest, hp, hrest⟩ := hpop s.buffers
    simp only [hp, bind_ok, uncurry_apply_pair]
    cases hlast : s.buffers.val.getLast? with
    | none =>
      -- No column is left: the multiplier keeps yielding `None`.
      have hbe : s.buffers.val = [] := List.getLast?_eq_none_iff.mp hlast
      simp only [bind_ok, uncurry_apply_pair]
      let* ⟨ o, v', ho, hv', hh' ⟩ ← vector_next_spec copy add hadd s.current_vector [] hv
      simp only [hbe, List.map_nil, pascalMatrixOutput_nil, List.append_nil, List.head?_nil,
        List.tail_nil]
      exact ⟨ho, [], by simpa using hv', by rw [hh', hh], by simp [hrest, hbe],
        by simp [hrest, hbe]⟩
    | some last =>
      -- The next column, `last`, becomes the current one.
      have hsplit : s.buffers.val = rest.val ++ [last] := by
        rw [hrest]; exact (List.dropLast_append_getLast? last hlast).symm
      have hlastw : s.height.val ≤ last.length := hb last (by rw [hsplit]; simp)
      have hpos : 0 < s.height.val := by rw [← hh]; exact h0
      let* ⟨ lpvm, hlh, hly ⟩ ← vector_new_spec copy add s.height last hpos hlastw
      let* ⟨ o, v', ho, hv', hh' ⟩ ← vector_next_spec copy add hadd lpvm _ hly
      have hne : pascalColumn s.height.val last.val ≠ [] := by
        intro h; have := congrArg List.length h; simp at this; omega
      rw [hsplit, List.map_append, List.map_singleton, pascalMatrixOutput_concat, List.nil_append]
      exact ⟨by rw [ho, List.head?_append_of_ne_nil _ hne], _, hv', by rw [hh', hlh],
        fun c hc => hb c (by rw [hsplit]; simp [hc]), by rw [List.tail_append_of_ne_nil hne]⟩
  · -- The current column is not done.
    have hclt : s.current_vector.counter.val < s.current_vector.height.val := by scalar_tac
    simp only [bind_ok, uncurry_apply_pair]
    let* ⟨ o, v', ho, hv', hh' ⟩ ← vector_next_spec copy add hadd s.current_vector r₀ hv
    have hne : r₀ ≠ [] := by
      rw [hr₀]; intro h; have := congrArg List.length h; simp at this; omega
    refine ⟨by rw [ho, List.head?_append_of_ne_nil _ hne], r₀.tail, hv', by rw [hh', hh], hb, ?_⟩
    rw [List.tail_append_of_ne_nil hne]

lemma matrix_size_hint_spec (copy : core.marker.Copy C) (add : core.ops.arith.AddAssign C C)
    (s : LazyPascalMatrixMultiplier C) (r : List C) (hs : MatYields s r) (hmax : r.length ≤ Usize.max) :
    LazyPascalMatrixMultiplier.Insts.CoreIterTraitsIteratorIterator.size_hint copy add s ⦃ p =>
      p.1.val = r.length ∧ p.2 = some p.1 ⦄ := by
  obtain ⟨r₀, ⟨x, ⟨h0, hle, hc, hbuf⟩, hr₀⟩, hh, hb, rfl⟩ := hs
  have hlen : (r₀ ++ pascalMatrixOutput s.height.val (s.buffers.val.map (·.val))).length =
      (s.current_vector.height.val - s.current_vector.counter.val) +
        s.buffers.length * s.height.val := by
    rw [List.length_append, hr₀, pascalMatrixOutput_length]; simp [alloc.vec.Vec.length]
  rw [hlen] at hmax ⊢
  unfold LazyPascalMatrixMultiplier.Insts.CoreIterTraitsIteratorIterator.size_hint
    LazyPascalMatrixMultiplier.remaining
  let* ⟨ i, i_post ⟩ ← vector_remaining_spec
  let* ⟨ i2, i2_post ⟩ ← Usize.mul_spec
  let* ⟨ i3, i3_post ⟩ ← Usize.add_spec
  simp [i3_post, i2_post, i_post]

end PascalMatrixProofs

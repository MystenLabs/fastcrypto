-- THIS FILE IS AI-ONLY
import fndsa512_verify.Proofs.Shake

/-!
`compute_mu` does not panic, and `hash_to_point` does not panic. `hash_to_point` takes values from
SHAKE256 until enough of them are below 61445, so its theorem does not state that it returns.
-/

open Aeneas Aeneas.Std Result ControlFlow
open fastcrypto_pq fastcrypto_pq.fn_dsa_comm fastcrypto_pq.fn_dsa_comm.shake

namespace FNDSA512VerifyProofs

/-- The rule for a loop that may run forever: if the body keeps the invariant and does not panic,
the loop does not panic, and a result that it returns meets the postcondition. -/
theorem loop_dspec {α β : Type} (body : α → Result (ControlFlow α β)) (inv : α → Prop)
    (post : β → Prop)
    (hbody : ∀ x, inv x → body x ⦃ r =>
      match r with
      | cont x' => inv x'
      | done y => post y ⦄div) :
    ∀ x, inv x → loop body x ⦃ r => post r ⦄div := by
  refine loop.fixpoint_induct body
    (motive := fun f => ∀ x, inv x → WP.dspec (f x) (fun r => post r)) ?_ ?_
  · apply Lean.Order.admissible_pi; intro x
    apply Lean.Order.admissible_pi; intro _
    exact WP.dspec_func_admissible x _
  intro loop' ih x hx
  apply WP.dspec_bind (hbody x hx)
  intro r hr
  cases r with
  | cont x' => exact ih x' hr
  | done y => exact (WP.dspec_ok y).mpr hr

attribute [local step] shake_new_spec shake_inject_spec shake_flip_spec shake_extract_spec

/-- `compute_mu` returns when the hashed key has 64 bytes, the context has at most 255 bytes, and
the hash identifier is not the single byte `0xFE`. -/
theorem compute_mu_spec (hk : Slice U8) (ctx : DomainContext) (id : HashIdentifier)
    (hv : Slice U8) (hhk : hk.length = 64) (hctx : ctx.length ≤ 255)
    (hid : id.length = 1 → id.val[0]!.val ≠ 254) :
    compute_mu hk ctx id hv ⦃ _ => True ⦄ := by
  unfold compute_mu
  have h1 : hk.len = 64#usize := by scalar_tac
  have h2 : ctx.len ≤ 255#usize := by scalar_tac
  simp only [h1, h2, massert_True]
  split
  · rename_i hlen
    have hlen' : id.length = 1 := by scalar_tac
    step as ⟨i3, i3_post⟩
    have h3 : ¬ (i3 = 254#u8) := by
      have := hid hlen'
      rw [getElem!_pos id.val 0 (by scalar_tac)] at this
      rw [i3_post]; scalar_tac
    simp only [h3, not_false_eq_true, massert_True]
    step*
  · step*

/-! ## `hash_to_point` -/

theorem h2p_reduce_spec (w : U16) : hash_to_point_loop0_loop0 w ⦃ r => r.val ≤ 12288 ⦄ := by
  unfold hash_to_point_loop0_loop0
  apply loop.spec_decr_nat (measure := fun (x : U16) => x.val) (inv := fun (_ : U16) => True)
  · intro x _
    unfold hash_to_point_loop0_loop0.body
    split
    · step as ⟨w1, w1_post⟩
      scalar_tac
    · rw [WP.spec_ok]; scalar_tac
  · trivial

/-- The state of the loop of `hash_to_point`: the coefficients below `i` are below `q`. -/
def H2PInv (L : ℕ) (x : Slice U16 × SHAKE 256#usize × Usize) : Prop :=
  x.1.length = L ∧ Squeezing x.2.1 ∧ x.2.2.val ≤ L ∧ ∀ j < x.2.2.val, x.1.val[j]!.val ≤ 12288

theorem h2p_body_spec (L : ℕ) (c : Slice U16) (sh : SHAKE 256#usize) (i : Usize)
    (hinv : H2PInv L (c, sh, i)) :
    hash_to_point_loop0.body c sh i ⦃ r =>
      match r with
      | cont x' => H2PInv L x'
      | done y => y.length = L ∧ ∀ j < L, y.val[j]!.val ≤ 12288 ⦄ := by
  obtain ⟨hl, hsq, hi, hb⟩ := hinv
  simp only at hl hsq hi hb
  unfold hash_to_point_loop0.body
  simp only
  split
  · rename_i hlt
    have hlt' : i.val < L := by scalar_tac
    step as ⟨s, back⟩
    let* ⟨sh1, s1, hsh1, hs1⟩ ← shake_extract_spec
    step as ⟨i2, i2_post⟩
    step as ⟨i3, i3_post⟩
    step as ⟨i4, i4_post⟩
    step as ⟨i5, i5_post⟩
    step as ⟨i6, i6_post⟩
    step as ⟨w, w_post⟩
    split
    · let* ⟨w1, hw1⟩ ← h2p_reduce_spec
      step as ⟨s2, s2_post⟩
      step as ⟨i7, i7_post⟩
      refine ⟨?_, hsh1, by scalar_tac, ?_⟩
      · simp [s2_post, hl]
      · intro j hj
        simp only [s2_post, Slice.set_val_eq]
        by_cases hji : j = i.val
        · subst hji; rw [getElem!_set_eq _ _ _ (by scalar_tac)]; exact hw1
        · rw [getElem!_set_ne _ _ _ _ (Ne.symm hji)]; exact hb j (by scalar_tac)
    · rw [WP.spec_ok]; exact ⟨hl, hsh1, hi, hb⟩
  · rename_i hnlt
    rw [WP.spec_ok]
    have : i.val = L := by scalar_tac
    exact ⟨hl, fun j hj => hb j (by omega)⟩

/-- `hash_to_point` does not panic. If it returns, the slice has kept its length and its
coefficients are below `q`. -/
theorem hash_to_point_spec (nonce mu : Slice U8) (c : Slice U16) (hn : nonce.length = 40)
    (hmu : mu.length = 64) :
    hash_to_point nonce mu c ⦃ r =>
      r.length = c.length ∧ ∀ j < c.length, r.val[j]!.val ≤ 12288 ⦄div := by
  unfold hash_to_point
  have h1 : nonce.len = 40#usize := by scalar_tac
  have h2 : mu.len = 64#usize := by scalar_tac
  simp only [h1, h2, massert_True]
  step as ⟨sh, hsh⟩
  step as ⟨sh1, hsh1⟩
  step as ⟨sh2, hsh2⟩
  step as ⟨sh3, hsh3⟩
  unfold hash_to_point_loop0
  have hinv : H2PInv c.length (c, sh3, 0#usize) :=
    ⟨rfl, hsh3, Nat.zero_le _, fun j hj => absurd hj (Nat.not_lt_zero j)⟩
  refine loop_dspec _ (H2PInv c.length) _ ?_ _ hinv
  rintro ⟨c1, sh1, i1⟩ hx
  simp only
  refine WP.dspec_mono (WP.spec_dspec _ _ _ (h2p_body_spec c.length c1 sh1 i1 hx)) ?_
  intro r hr
  cases r <;> exact hr

end FNDSA512VerifyProofs

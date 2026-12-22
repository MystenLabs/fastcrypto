-- THIS FILE IS AI-ONLY
import pascal_matrix.Generated.Funs

/-!
The assumptions that the theorems in `Theorems.lean` take. A reviewer reads this file,
`Spec.lean` and `Theorems.lean` in full; the files in `Proofs/` are lemmas, which Lean checks.
-/

open Aeneas Aeneas.Std Result
open fastcrypto_threshold

namespace PascalMatrixProofs

/-- `a += b` returns and sets `a` to `a + b`, where `+` is the addition of a commutative monoid on
`C`. The multipliers are generic over `C: Copy + AddAssign`, and `fastcrypto-threshold` uses them
for scalars and group elements, whose `+=` is the group addition. -/
def AddAssignIsAdd {C : Type} [AddCommMonoid C] (inst : core.ops.arith.AddAssign C C) : Prop :=
  ∀ a b : C, inst.add_assign a b = ok (a + b)

/-- For every `v` of type `Vec<T>`, `v.pop()` returns: it removes the last element of `v` and
returns it, or returns `None` if `v` is empty. This is what the Rust documentation of `Vec::pop`
states (https://doc.rust-lang.org/std/vec/struct.Vec.html#method.pop). The Aeneas library does not
model `pop`, so the translation leaves it undefined. -/
def VecPopReturnsLast : Prop :=
  ∀ {T : Type} (v : alloc.vec.Vec T),
    ∃ v', alloc.vec.Vec.pop alloc.alloc.Global v = ok (v.val.getLast?, v') ∧
      v'.val = v.val.dropLast

end PascalMatrixProofs

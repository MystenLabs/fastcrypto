import fndsa512_verify.Generated.Funs

/-!
The assumptions that the theorems in `Theorems.lean` take. They are about functions that the
translation leaves undefined: functions of the Rust standard library that the Aeneas library does
not model, and `comp_decode`, which Aeneas does not translate. A reviewer reads this file and `Theorems.lean` in full; the files in `Proofs/` are
lemmas, which Lean checks.
-/

open Aeneas Aeneas.Std Result
open fastcrypto_pq

namespace FNDSA512VerifyProofs

/-- For every `x` of type `u32`, `x.wrapping_neg()` returns `-x` modulo `2^32`, as Rust documents
(https://doc.rust-lang.org/std/primitive.u32.html#method.wrapping_neg). -/
def WrappingNegSpec : Prop :=
  ∀ x : U32, ∃ r, core.num.U32.wrapping_neg x = ok r ∧ r.bv = -x.bv

/-- The `?` operator on an `Option`, as Rust documents
(https://doc.rust-lang.org/std/option/enum.Option.html#impl-Try-for-Option%3CT%3E): `branch`
gives `Continue(x)` on `Some(x)` and `Break(None)` on `None`, and `from_residual` gives `None`. -/
def OptionTrySpec : Prop :=
  (∀ (T : Type) (x : T), core.option.Option.Insts.CoreOpsTry_traitTry.branch (some x) =
    ok (core.ops.control_flow.ControlFlow.Continue x)) ∧
  (∀ (T : Type), core.option.Option.Insts.CoreOpsTry_traitTry.branch (none : Option T) =
    ok (core.ops.control_flow.ControlFlow.Break none)) ∧
  ∀ (T : Type) (r : Option Never),
    core.option.Option.Insts.CoreOpsTry_traitFromResidualOptionNever.from_residual T r = ok none

/-- `comp_decode(d, v)` returns for every byte string `d` and every slice `v`, and leaves the length
of `v` unchanged. If it returns `true`, every coefficient that it wrote is at most 840 in absolute
value. `comp_decode` rejects a value above `B_INF = 840`
(https://docs.rs/fn-dsa-comm/0.4.0/src/fn_dsa_comm/codec.rs.html). -/
def CompDecodeSpec : Prop :=
  ∀ (d : Slice U8) (v : Slice I16), ∃ b v', fn_dsa_comm.codec.comp_decode d v = ok (b, v') ∧
    v'.length = v.length ∧
    (b = true → ∀ j < v.length, -840 ≤ v'.val[j]!.val ∧ v'.val[j]!.val ≤ 840)

end FNDSA512VerifyProofs

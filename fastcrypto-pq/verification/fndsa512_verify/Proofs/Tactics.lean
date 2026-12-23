-- THIS FILE IS AI-ONLY
import Aeneas

/-!
A tactic for long straight-line functions, where the hypotheses that `step` adds make each later
`step` slower.
-/

open Lean Elab Tactic Meta

namespace FNDSA512VerifyProofs

/-- Whether `e` is the type of a signed machine integer or `usize`. -/
def isIndexType (e : Expr) : MetaM Bool := do
  let e ← whnfR e
  if e.isAppOf ``Aeneas.Std.IScalar then return true
  if e.isAppOf ``Aeneas.Std.UScalar then
    return (e.getAppArgs.getD 0 default).isConstOf ``Aeneas.Std.UScalarTy.Usize
  return false

/-- Whether the free variables of `e` all have such a type, and there is one. The facts about
shift amounts and indices, such as `i = 64 - 36`, have this form. -/
def onlyIndices (e : Expr) : MetaM Bool := do
  let fvars := (collectFVars {} e).fvarIds
  if fvars.isEmpty then return false
  fvars.allM fun f => do isIndexType (← f.getType)

/-- `clear_props_keep m n` clears the hypotheses that are propositions, except the first `m` and
the last `n` of them, those about shift amounts and indices only, and those that the goal or
another hypothesis depends on. -/
elab "clear_props_keep " m:num n:num : tactic => do
  let g ← getMainGoal
  g.withContext do
    let lctx ← getLCtx
    let mut props : Array FVarId := #[]
    for d in lctx do
      if d.isImplementationDetail then continue
      if ← isProp d.type then props := props.push d.fvarId
    let lo := m.getNat
    let hi := props.size - n.getNat
    if lo < hi then
      let cands ← (props.extract lo hi).filterM fun f => do
        return !(← onlyIndices (← f.getType))
      let g' ← g.tryClearMany cands
      replaceMainGoal [g']

end FNDSA512VerifyProofs

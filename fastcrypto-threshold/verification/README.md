<!-- THIS FILE IS AI-ONLY -->
# Verification

Lean proofs about the `fastcrypto-threshold` crate, one folder per module, against a Lean
translation of the Rust code made by [Charon and Aeneas](https://github.com/AeneasVerif/aeneas).
Each folder's `README.md` lists its theorems and what they assume.

| Folder | Module |
|---|---|
| `knapsack_weight_reduction/` | `fastcrypto_threshold::knapsack_weight_reduction` |
| `pascal_matrix/` | `fastcrypto_threshold::threshold_schnorr::pascal_matrix` |

To check the proofs, install Lean with `elan` and run, here:

```bash
lake exe cache get
lake build
```

<!-- THIS FILE IS AI-ONLY -->
# Verification

Lean proofs about the `fastcrypto-pq` crate, one folder per subject, against a Lean translation of
the Rust code made by [Charon and Aeneas](https://github.com/AeneasVerif/aeneas). Each folder's
`README.md` lists its theorems and what they assume.

| Folder | Subject |
|---|---|
| `fndsa512_verify/` | Public key decoding and signature verification of `fastcrypto_pq::fndsa512` |

To check the proofs, install Lean with `elan` and run, here:

```bash
lake exe cache get
lake build
```

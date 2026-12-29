# Checksum grind: handover state

Date: 2026-11-14. Solver shipped and byte-perfect on CRT/DOS/OVERLAY.
Sampling floor proven. Formula blocked on S-box atoms. This file exists
so nobody re-grinds dead ends.

Status 2026-12-29: historical. A closed form was found later
(`ChecksumScorer` in `tpdecomp/src/tpu_checksum.rs`), and the solver is in Rust
(`tpdecomp/src/tpu_solve.rs`). The lists below only record what the early
probes showed. The `build/tmp` files are gone, and the `probes/py` scripts
are in the git history before `a81f41d00`.

## Shipped (works now)

`tpdecomp/tpu_solver.py` + config `[output] solve_checksums` (default
no; `--config` to enable). Pure uniform sampling, parallel-4 batched
evals, persistent memo (`build/ck_memo.json`), inert-var drop
(`kept_vars`, rec_off rule), tiered n<=4 (lucky + full 1..8,
deterministic), progress lines, corrupt tolerance. CRT ~3-5 min,
DOS 430s Oracle-verified, OVERLAY ~2s.

## Proven rules (all black-box, synthetic TPC probes)

- Param names never reach the TPU; checksum sees internal state only.
- Single-proc params invisible; multi-proc all-but-last hashed,
  attributed to the NEXT header (exact shift equalities).
- Stale names hash by LENGTH only (content-free to N=11).
- Last-skip is param-names-only; record fields visible; grouping
  invisible; impl/debug invisible.
- Fenceposts transfer to real units (CRT var-7 pairs exactly 0;
  DOS last-tuned visible +256 minimal slope).
- Scales: singles 0x400-unit, pairs +-0x4000, triples +-0x4000,
  quads fenceposted (max<=n-4), quint -2048 (N6).
- Singles: case nibble-local +2 mod 16 (26/26); value x2 to bit
  12 then 2v-1 saturation; 2-char R/S/G_X[lo] with lo-gating.
- Bit 10 = length-parity XOR; bits 10-13 shifted sum-bits (micro).
- Global distance uniform (chi2 68.3/63df, n=64K); uniform across
  regions and down to dist<64. 1/64K/eval is fundamental.

## Dead (do not redo; evidence in docs/analysis-log.md)

- Every closed form tried (~45 families): poly to degree 25,
  GF2 to quadratic, ROL/MUL/ADD/XOR/SPLICE/nibble/BCD/division
  compositions to 3-op, bilinear/trilinear, separability,
  modular, XLAT chains, FNV-1, model-guided sampling (lift
  1.5x at p=0.21), MITM, CEM, adaptive box, bigger batches
  (cap hard ~100; .BAT bypass works but gains nothing:
  TPC-CPU-bound), 6 workers (inconclusive), dosemu (no KVM).
- S-box atoms proven patternless: B16 zlib = random median,
  RM degree 5-6 both bases, Lagrange full-25.
- Tables explode (343-cell triples, 63^k prefixes) and cost
  as much as sampling; micro structure does not transfer
  quantitatively to real units (CRT pairs wild).
- Prior art: none found (FPC never read TPUs; no TPUMATCH
  source; no published algorithm).

## Open, ranked

1. Register-level synthesis in C (mask/SPLICE/ADC vocab,
   nibble-locality priors) - low prior after 45 deaths.
2. Full 2-char table (3969 evals) + L3 completion - only if
   universal tables ship as the model (user call).
3. N13+ run values, Q/q lo-1 split rule, 0x2000 saturation
   mechanism - mapping, diminishing.
4. White-box on TPC (user-owned decision, never proposed
   unasked): S-box evidence says lookup tables live in the
   binary; reading them gives the exact formula directly.

## Data

`build/tmp/stat_*.json` (N-series, sbox 53-char, x2/x3 rows,
truth 8x8, disthist 64K, lift, region, sbox blobs) plus
`probes/py/ck_tables.json` (committed stepping stone) and
`probes/py/ck_*.py` (regenerable batteries with verdicts).

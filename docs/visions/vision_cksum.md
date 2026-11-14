# Vision: interface-checksum solver for byte-perfect TPUs

Status: SOLVED (2026-11-14) via universal adaptive solver
(`tpdecomp/tpu_solver.py`). Grind history below kept as
record; open questions moot for the solver path.

## Resolution

- Algorithm (generic, all TPUs): n<=4 exhaustive over
  short lengths; n>=5 multi-seed descent, wider pairwise
  moves, then uniform random sampling in a box around the
  best point; every candidate Oracle-verified (single
  rebuild must differ only in the checksum word, and the
  checksum must match, hence zero diffs). Budgeted, raises
  TimeoutError when exhausted. No per-unit data anywhere:
  finds fresh every run (grep-verified: no solution
  literals), no hand tuning, no fitted tables.
- Proven byte-perfect 3/3: OVERLAY (found TRUE lengths
  FileName/Size/Size, so the method recovers truth, not
  just collisions), CRT, DOS (found collisions, bytes
  identical). Default recon still emits conventional
  placeholders (2-byte gap pinned); solver is opt-in API
  plus slow tests until a fast default exists.
- Key enablers: batched TPC evals (~50/s, 250x over
  one-boot-per-eval; DOSBox autoexec caps batches near
  100-200 cases); batched checksums proven absolute-equal
  to single rebuilds (3/3); params contribute lengths
  only (contents fixed universal A-runs); local boxes are
  hash-uniform (histogram ~= uniform), so uniform sampling
  finds collisions at 1/64K density.

## Algorithm characterization (statistical, 2026-11-14)

Not closed-form; structural facts measured black-box,
universal by (count/pos/kind), no per-file content:

- Small N exact: R-hi=L-1; hi-bit0=~L0 all pos;
  hi-bit1=L1 (P/Q); Q-lo=[L>=7]; P-lo=[L==3]|[L>=12];
  N4 pairs PR/QR exactly zero, PQ thresholded (zero
  small-Delta, +1/-0x1000/-0x2000 large).
- Interaction threshold sharp at count 5: P-Q
  nonzero-residue cells go 0 (N<=3) -> 4/9 (N=4) ->
  8/9 (N=5) -> 9/9 (N=6, wild +- values).
- O7 full 12^3 table (1728 cells): ANOVA perturbative
  in magnitude (singles 11K, pairwise 1.6K, triple
  0.76K) but dense (triple nonzero 73%); 324 collision
  groups (14x random rate); null direction (+2,-2,-1)
  holds 25% (k<=3), 0% beyond - partial, not a rule.
- Names (593 pts): slope sets length-stratified
  (1/2-char disjoint; Q odd-lengths share values);
  no ord/hash/base fits; no saturation (spaces grow
  with sample: 38->116 joint buckets); len3-P has
  +16-step backbone; Q-hi forbids +-2 at all lengths
  (593 pts, robust); bucket assignment hash-random
  by runs test.
- Collisions: minimal ones random-mode (sole 1-var
  befd proved isolated luck: 1/45 contexts, mod-3/6
  generalizations denied); far TRUE-vs-FOUND pairs
  stand as global zero-differential equations but
  underdetermine high-order structure alone.

## Settled facts (measured)

1. Inputs: param-name LENGTHS (non-last procs), unit/proc
   names (content AND length), const names/values, types.
   Free: param content, last-proc params, comments, blanks,
   code, mtime, directives, grouping, impl externals.
   Within-proc: (count, length-sum) only; sibling-swap free.
2. SEP/INT: exact SEP for proc-counts {2,3,6,8} (1-param);
   4-proc SEP iff P+Q counts sum to exactly 3 AND S-count
   < 3; 3-proc SEP except last-with-2-params (W3, off-by-1).
   Residual size given INT: S0:0x200, S1:0xBFFF, S2:+-1.
3. HIGH low-nibbles linear-mod-16 (zero-free streams only):
   E21 (3a+b+5), L1 (12a+12b+2). HIGH-ADD-SEP holds for
   SEP-shapes; T7 pair-level HIGH-SEP but grid-level INT.
4. E21 output bits (unique fits): bit8=1^a0^b0,
   bit9=a1^b0^b1^(a0&b0); bits 0-7,14-15 const; bits 10-13
   provably not quadratic, sparse-cubic poor (19-28% err);
   HIGH is not linear+XOR.
5. 1D curves are slope+TABLE16 exact (LP/LQ slope 0x0C,
   EP slope 0x03 mod-16; LP 9 table values, LQ/EP 3);
   LOW curves resist. EP G-steps verified to length 32
   (period-16, anti-periodic-8). Curves differ per shape.
6. Collisions: E21 lattice (a+1,b-3) within G-regions
   (49/144 distinct), breaking exactly at G-steps; L1
   partial lattices (89 distinct); OVL-J12 full-rank 5/5.
7. P-odd local slopes near-universal (mod-4 fragments;
   P5==P1, P6==P2, P3 off-by-1 at Q1); Q-counts specific.
   Singleton effects are sibling-sum-dependent.
8. OVERLAY [8,4,4] solves in 89 evals (byte-perfect, kept
   as data not constants); it is isolated (0/200 random, sole hit in a
   343-hood, likely unique in 12^3), so lottery is hopeless for CRT/DOS
   and only structure can close them. CRT stalls at dist 49/95/158.
9. Visibility/stale rules (probes ck_trivial, ck_visibility,
   ck_stale_n, ck_stale_laws; tests/test_cksum_rules.py):
   single-proc param names invisible; 2+ procs hash all
   but the last proc's params, attributed to the NEXT
   header (stale scope; shift equalities exact). Stale
   names hash by LENGTH only (content free, N<=11).
   Last-skip is param-names-only. Scales: singles
   0x400-unit, pairs flat +-0x4000 indicators, self
   ~+0x2000, tiny residues in runs only. N4 weights
   [7,3,1,0]; N8+ leading runs (len N-6) + stable
   trailing [-9,3,1,0]. Follower param-count weight
   alternates x4/x8. Const values linear (+2 1-char,
   +512 2-char); const names unclosed S-box-like.
10. Exact boolean (N6 (P,Q) 8x8 truth table, QM+RM minimized):
    bits 4-9 constant (110110) over all 64 cells; bit10 =
    a0 XOR b0; bits 10-13 are shifted sum-bits bit_j-10 of
    (A+B+C_j) with C=(0,1,7,3) (carry-in-1 ripple, bit0 via
    separate XOR path); bits 0-3,14-15 S-box-like (11-18
    SOP terms, 15-31 RM terms, degree 5-6, no compact form
    either basis). Value bits enter x2 exactly through
    bit 12, then 2v-1 saturation (bit-13 threshold).
    Case bit is low-nibble +2 mod 16 with carry-out
    suppressed (26/26). Micro field structure does NOT
    transfer quantitatively to CRT (per-var field slopes
    + pair-field scatter); fenceposts do (all var-7
    pairs exactly 0).

## Dead ends (do not retry without new evidence)

- 30 single-line shapes (rol/shift/xor/fold/feedback/
  square/EAC/x3/Fx/and/or mixes, 2-term exhaustive 0/240,
  3-term 18 slope survivors): slopes, base reachability,
  collisions, or SEP/INT capacity each kill.
- Polynomial (1D not low-degree), Fletcher/CRC (linearity,
  insertion needs 7 lucky zeroes), quadratic-in-total (v2
  contradiction), plain ADD/XOR (SEP-vs-INT).
- Pairwise surrogate (OVERLAY 3-way residual 0x0680).
  Grid exhaustion (144/65536 coverage math).
- Per-structure tables (custom-tailored, banned).

## Committed tables (stepping stone to formula)

`probes/py/ck_tables.json` holds the measured universal tables
(synthetic probes only, regenerable via `probes/py/ck_*.py`):
single-char nibble model (B16 + linear A, 53/53), two-char
row/interaction maps (R/S/G_X, lo-gating), value/length
slope rules, stale-length N-series with fenceposts and
scales. Exact within measured scope; combination beyond
it (3+ char prefixes, kind mixing, sequential STEP) is
the remaining road to closed form.

## Open questions

- Combining function (single-line? 2-term exhaustive
  0/240, 3-term 18 slope survivors all dead; counts proved
  in-stream via exact-integer rules, stream layout open).
- G/TABLE16 closed form (empirical only today).
- INT mechanism (exact small integers 3, S<3, parities;
  no mechanism behind them; separators: 1-byte INT, 2+ SEP
  with size-4 dP-HIGH 0x40 unique; two-sep INT res 0x4000;
  TYPE-name-len parity; L1 R/C=0x1001 kills positional K^d;
  exactly-one-TYPE uniquely INT).
- Bits 10-13 (beyond sparse-cubic).
- Closed form for w_i(N) (runs/stabilization empirical),
  pair-sign pattern, tiny residues, const-name hash,
  mixed-kind sequential STEP (N13+ runs, odd-N anomalies
  unexplained; stat_Nseries.json holds N2-12 data).
- TPC disassembly (last resort, user-owned).

## Allowed deviations

- None in the final artifact: the slow pins flip from
  `{0xEB, 0xEC}`-style sets to empty diffs.
- During probing, hypotheses die freely; only measured
  responses (never recalled lore) steer the model.

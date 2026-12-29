# Rust port history and comparison results

The migration plan below is historical. Standalone Rust is the only
active implementation. See [CONTRIBUTING.md](../CONTRIBUTING.md) for
current policy and [TODO.md](../TODO.md) for active work.

## Goal

Port the entire tpdecomp application to Rust and kill
the Python. End state: a Rust binary ships the tool, no
`.py` files remain. Every intermediate state keeps all
three game bundles byte-identical to today as proven by
the ledger and test suite. Baseline: DIGIWARR
`reconstruct_bundle` 56.5s wall (8 workers), full CLI
~265s, core suite green, all ledgers 0 diffs.

## Success Criteria

- Each landed module keeps all three game bundles
  byte-identical and all ledgers at 0 diffs, with the
  core suite green.
- Killed Python stays killed: the `.py` files die in
  one final commit, only with explicit human approval,
  after every commit below it is perf-tested alone and
  the whole stack is perf-tested together.
- The CLI keeps working the same way throughout;
  only the language underneath changes.

## Approach

Mixed Rust/Python package via PyO3 + maturin. The Rust
sources live at `tpdecomp/src/` (`[lib] path` in
`Cargo.toml`), cargo artifacts in `build/target/` (via
`.cargo/config.toml`), bench scripts in `tpdecomp/bench/` -
root stays clean. Rust 1.85+ MSRV; Python floor stays 3.9,
matching `requires-python`. A `TPDECOMP_RUST` env toggle
(default on, `=0` forces pure Python) selects per slice
through one compat shim, so every step bisects. The
default profile is release (`maturin develop --release`).

FFI boundary rule (from the M1 measurement): no per-call or
per-position FFI anywhere. While both languages coexist,
boundaries enclose millisecond-scale subsystems and are
crossed O(1) times per unit of work: one bridge call
converts the inputs, runs the whole subsystem in Rust, and
converts the outputs back. Per-function probes measured
net-negative (FFI floor plus per-span view build beats
sub-microsecond bodies, -8% to -14% at the wall) and are
forbidden; ported functions serve only as nested calls
inside a module.

Each module lands in three steps: first the Rust twin with
differential tests against the Python original, then the
`.py` file grows a router (Rust by default, the kept
original as fallback under `TPDECOMP_RUST=0`), then a
committed benchmark in `tpdecomp/bench/` proves the twin
against the original on real inputs and fails on a 2x+
regression. Callers and tests stay untouched: they import
the kept module and exercise the shipped path. Modules go
leaves-first (fewest dependents first). Row twins are
tested by lockstep replay: the harness injects the live
Python scan state into the Rust engine before each row and
compares the verdict plus the full state after. Fixtures
regenerate live from the corpus (no pickles); rows the
corpus never fires get hand fixtures.

Rejected alternatives: full big-bang rewrite (no incremental
verification, months without payoff); Cython (unannotated
gains ~0-15% on call-heavy code, annotated costs nearly as
much as Rust for less); PyPy (measured 4x slower); C
(simplest build via setuptools Extension and same speed
ceiling, but manual strings/tables/lifetimes in string-heavy
code plus mandatory ASan/UBSan CI - the ledger cannot catch
UB; stays an option for narrow allocation-free kernels);
C++ (pybind11 is fine but memory bugs are a real port risk
in string-heavy code); C# NativeAOT (fits background
experience but has no clean incremental story against
CPython).

History: M0 scaffolding and M1 (34 tested-but-unrouted
twins plus a 10% Python slice-copy perf fix) landed first;
per-call routing was measured and fully reverted.

## Steps

- S1 - unit span engine: `unit_reconstruct._span_shapes`
  (156-row table, scan loop, post-scan tail) with one bridge
  call per span.
  - S1a - library: the reachable `disasm.py` bottom-up as
    nested twins with corpus differentials. LANDED.
  - S1b-0 - models: `Found`/`SpanCtx` mirrors plus
    converters, the lockstep replay harness over 62 live
    corpus spans, and 3 pilot rows. LANDED.
  - S1b-1 - module helpers: the 60-function closure plus
    reconstruct/data-layout deps, with differentials.
    LANDED (S1b-1a..1d).
  - S1b-2 - nested helpers: the 60 nested functions with
    differentials. LANDED (S1b-2a..2d).
  - S1b-3..12 - rows in table order (~15 per batch) with
    lockstep plus hand fixtures for rows the corpus never
    fires (only 38 of 156 fire on corpus spans).
    LANDED (S1b-3a..3k, 156/156 dispatched).
  - S1b-F - loop, tail, bridge, atomic flip, ledger, wall.
    LANDED (flip on, ledger green, both games
    byte-identical, core gate green both modes).
- S2 - per-span sweep slice: the 9 instruction sweeps of
  `convert_span` with one bridge call per span (same
  two-phase shape as S1). Redirected 2026-11-20: profile
  shows `_body_items` at 0.17s/35.8s OTCHLAN and
  0.37s/BOMBKI (cold, deferred), while the sweeps cost
  3.2s OTCHLAN / 3.0s BOMBKI with a 9-pure-function
  shape over already-ported S1a matchers. LANDED
  (flip on, ledger green, both games byte-identical,
  core gate green both modes).
- S3 - per-unit caller-shapes slice:
  `_unit_caller_shapes` (one bridge call per unit;
  the `pops` callback inlines as maps). Audited
  2026-11-20: ~180-line closure for ~0.7s, best
  value ratio of the tail; the splitter (~675
  lines, mutation plus progress callback) and
  `_var_items` (~1300 lines, single call) follow.
  LANDED (flip on, ledger green, both games
  byte-identical, core gate green both modes).
- S4 - statement-splitter slice:
  `_split_statements` (one bridge call per line list;
  the twin records an op tape - db splices, plabel
  inserts, text edits, defs appends, cut ranges -
  and Python applies it with the existing
  constructors, so line identity survives and no
  `_Line` write conversion exists). Audited
  2026-11-20: 15-fn closure (~640 lines incl. the
  fixpoint, `_try_pascal_label`, `_line_cost`,
  `_trailing_note`); float ops mirrored in order;
  metric constants plus `_COMMENTS` cross as inputs
  (monkeypatch-proof); `_BlockedByFarGoto` and the
  RuntimeError re-raise in Python from markers;
  progress notes collect and replay.
  S4a-leaves LANDED (cost/text leaves green).
  S4b LANDED (fixpoint core, op-tape bridge, flip on,
  ledger green, both games byte-identical, core gate
  green both modes).
- S5 - var-census slice: `_var_items` plus the
  `_var_items_unit_anchored` twin entry (one bridge
  call per entry). Audited 2026-11-20: ~700-line
  closure of pure insn scanners (regex/string, all
  S1a matcher deps present) plus the pure
  deterministic `_var_layout` combiner; hoisted to
  Python (cached/shared): `_verified_code`
  (Capstone inside), `parse_mz`/`_data_segment_size`,
  the analyse/parse/shape helpers preamble, and the
  three module flags. Bridge takes code, kind_code,
  data_size, helper names, flags; returns the item
  list or None. LANDED (flip on, ledger green, both
  games byte-identical, core gate green both modes).
- S6 - Capstone optimization (human set, 2026-11-20).
  Thin glue LANDED: disassembly runs in Rust via
  capstone-rs `disasm_iter` (thread-local x86/16
  handles, detail off except the rare fallback),
  returning live Insns; differentially pinned plus
  a comparing full-DIGIWARR run, all three games
  byte-identical, links clean. Measured: decode
  body 6.8ms to 1.0ms per ~1k insns, about 1s per
  DIGIWARR reconstruct. Numeric ids MIGRATED:
  matchers in Python and the Rust twins check capstone
  ids instead of mnemonic strings (AST/regex rewrites
  plus audited manuals); prefix twins (lock/rep/bnd
  spellings) keep exactness through a probed per-id
  guard table (`_has_pfx`/`has_pfx`, pinned by a
  live-capstone test), row-data and printer paths stay
  strings. REMAINING: op_str/operand migration and
  measured handle/allocation/parallelism tuning.
- S7 - full rewrite (human set, 2026-11-22): port
  every remaining module to Rust, leaves first, each
  with its router, fallback, and benchmark as above.
  Measured span_shapes split behind the decision: ctx
  conversion 5.8s, engine rebuild 2.1s, real compute
  2.0s per DIGIWARR run. The per-span conversion tax
  dies with the bridge once the drivers are Rust. The
  `.py` files die in one final commit, only with
  explicit human approval.
  Build the standalone executable with
  `cargo build --release --no-default-features --bin tpdecomp`.
  Detection, TPL extraction, EXE and TPU reconstruction, checksum search,
  compiler invocation and project verification run without Python.
  Evaluate this build separately from the extension: some extension
  entry points still call Python services.
  The native library also exposes MZ and MAP parsing, main-segment
  decoding and compiler-frame splitting, toolchain hash reading, OMF
  writing, and the S1-S6 matching and span-conversion engines.
  TPU headers, block directories, relocation records, entry points,
  dependencies, symbol buckets and scope links, procedure and variable
  records, procedure signatures, array descriptors, and constant and
  variable block directories are available without Python. Variable member
  sizing also runs natively once symbols and types are resolved.
  Native code-symbol decoding returns procedures, untyped integer
  constants, and System public offsets from those tables.
  The Python-free TPU reader assembles the model for TP 5.5 and 7.0,
  including named interface types, variables, typed constants, and
  source metadata.
  Source-file dates and debug line tables also decode without Python.
  The bundle renderer now calls Rust for linked range selection, filler
  merging, and observed entry naming.
  Stock init and code registries, stock TPU image lookup, and block and
  window scans now route through Rust.
  TPU forging runs end to end in the Python-free library, including
  stock TPU discovery and the reconstruction metadata.
  The native linked-unit renderer now plans frames and literal runs,
  converts each body, relays recorded source lines, and assembles the
  Pascal unit given the prepared program-wide symbols and declarations.
  The bundle driver retains partial conversions for inspection when
  linking requires an object. The TPU driver can fall back to the
  original code blocks and fixups when the forged view is unsafe.
  Standalone `--no-solve` now runs both TPU body renderers and emits
  OMF companions. Its source matched Python for the ten TP 5.5/7.0
  UNIT fixtures, five TP 7.0 TURBO.TPL units, and the MONSTRA, PRZEDM,
  and SWIAT corpus TPUs. Twenty-two OMF companions matched byte-for-byte.
  The native checksum solver and compiler verification rebuilt CRT,
  DOS, OVERLAY, MONSTRA, PRZEDM, and SWIAT byte-for-byte via the
  standalone binary. Standalone `--only-main` matches the ten checked-in
  TP 5.5 and TP 7.0 EXE fixtures. The native main renderer now splits
  statement-budget groups and can emit relocation-free pre-entry
  assembler procedures whose callers keep them linked. A TPC 7.0
  probe reproduced the original image, entry point, and relocations.
  Native bundle planning now predicts startup `uses` order and emits
  PAS+OBJ fallbacks from prepared segment bounds, symbols, and fixups.
  TPC 7.0 linked the native fallback with its init repointed to the
  original offset.
  The native bundle code also gathers linked unit data references,
  partitions shared variables, and qualifies names by ownership.
  A prepared unit now tries Pascal emission and uses the OMF fallback
  if its code declines conversion.
  Compiler discovery, compiler execution, link and init-repoint
  relinking, and byte and MAP verification now work on a prepared
  bundle without Python. The native verification loop now accepts a
  reconstruction callback and retries links, alias reversions, and
  demotions. With prepared DIGIWARR sources, it recovered SYSTEM.TPU
  and linked byte-for-byte with the exact 11/26 coverage marker.
  The standalone CLI rebuilds the plan on each verification retry.
  An equal-size mismatch disables runtime helper lifting for the
  affected paragraph. Explicitly forcing an object is a separate policy.
  The default standalone CLI matches the ten EXE main-source fixtures
  and all files in the five TP 7.0 fixture bundles. Four fixtures
  linked byte-for-byte under TPC 7.01; HELLO had zero ledger diffs
  without a byte-perfect record, matching the reference. A synthetic
  linked OBJ unit also rebuilt byte-for-byte from its EXE in Rust.
  The CLI now runs the native verification retry loop. The main
  renderer accepts prepared shared variable declarations and can
  spell resolved far relocations in pre-entry procedures.
  Pre-entry candidate conversion and whole-shell splicing run in the
  standalone path by default; `TPDECOMP_MAIN_PROCS_AS_UNITS=0` disables
  them. On identical scan and grouping inputs, the candidate and
  replacement line traces matched for OTCHLAN, DIGIWARR, and BOMBKI.
  The DIGIWARR trial linked with
  recovered System and reached `7/26` stock coverage. The pre-splice OTCHLAN
  bundle links byte-for-byte with recovered System and its existing
  initialized-data carrier. The OTCHLAN splice also links
  byte-for-byte after recovering the record-table bound of its nested
  Byte `for` and regenerating the loop's compiler workspace.
  Native program-wide caller planning now feeds source-unit emission.
  Compiler probes linked a Pascal unit, an OBJ fallback after a
  failed source link, a stock Crt program, and a shared scalar owned
  by a unit. Stock windows retain evidence of changed library code.

Out of scope for this program: behavior changes of any
kind, public API changes.

## Standalone production parity

Use two independent checks before cutover:

1. **Corpus behavior.** Run `python3 tests/native_corpus/live_cli.py` from
   the repository root with TPC and an emulator available. The driver
   compares `TPDECOMP_RUST=0` with the release binary above. It saves the
   outputs and diagnostics for each input, mode and implementation
   under `build/tmp/cli-parity-*/`. Select a subset with repeated `--mode`
   options. It reports exact matches and a directional result. The latter
   accepts output that is equal to or stronger than Python and decides the
   exit status; an unrecognized difference counts as worse. Use
   `--reuse DIR` to assess saved outputs again. The directional check cannot
   see an instruction dropped from a routine where Rust adds Pascal, so it
   does not replace the byte checks.
   Keep whole-EXE identity, measured ledger rows, TPU verdicts and byte
   equality of the published files separate. Matching a source file does
   not imply an exact TPU rebuild.
2. **Code parity.** Compare the reachable standalone implementations with
   their Python contracts, including rejection paths, typed declarations,
   call sites, name recovery, emitted bodies, retry decisions and returned
   metadata. A compiler can reproduce the bytes from an OBJ even after
   losing the Pascal body. Keep the original assertions and check the
   artifacts actually compiled. Exclude binding-only operations and
   Rust-only extensions from the obligations.

The test census below grades test mappings. It does not measure either
production criterion. The 2026-12-02 analysis log records a historical
source review; its local worksheets are unavailable in this checkout.

### Corpus comparison at 04a42cd

The standalone release matched 44 of 59 pure Python comparisons. Each
project comparison includes the published filenames and file contents.

| Mode | Exact | Other evidence |
| --- | ---: | --- |
| Detection | 18/18 | All input classifications agreed. |
| Main source | 2/5 | BOMBKI and MONSTRAM matched. |
| Unlinked project | 0/5 | 27 identical files, 24 changed, 2 Rust-only. |
| Linked project | 0/5 | 33 identical, 22 changed, 2 Python-only, 5 Rust-only. |
| Plain TPU | 13/13 | All 62 files matched. |
| Solved TPU | 11/13 | 9 exact Python rebuilds and 11 exact Rust rebuilds. |

All five EXE pairs chose the same compiler and rebuilt the original EXE
byte-for-byte. In the directional check, 59 of 59 comparisons were not
worse than Python. Four measured ledger dictionaries matched. The Rust solver
rebuilt PRZEDM and SWIAT exactly. Python could not find MONSTRA.TPU on
those attempts. These results rule out exact CLI parity
on this corpus. Strict code parity remains open: the code contracts below
still need checks.

### Synthetic programs

`corpus/synthetic` holds 143 EXEs and 16 TPUs built from known sources,
beside the Rust-only programs in `probes/`. Run
`python3 tests/native_corpus/synthetic.py` to compare both implementations
on them without linking. `live_cli.py` skips this directory unless its
files are named. `synthetic.json` lists the known directional findings;
some are equivalent forms that the classifier has no rule for. After an
intended change, inspect the reported lines and rerun with `--update`.

Rust reconstructs every input in project and main-only mode. TPC rebuilds
the 143 EXEs outside `probes/` byte for byte from the Rust projects, without `TPDPFX.OBJ`.
Run `synthetic.py --link` with a compiler and an emulator to check this.
`synthetic_link.json` lists what is left: instructions of the program that
the source still has in assembly. The numbers may only go down.

Rust decodes the procedures of a program like those of a unit. The older
route divides the code before the entry into groups. Rust keeps the groups
unless the procedures have at least 10% less assembly, and tries the other
route if the link is not exact.

### Remaining production checks

- Compare the live Pascal in the DIGIWARR project at the
  statement and declaration level. Check the target of every changed
  branch, actual parameter types and the backing storage of each absolute
  view. Distinguish added recovery from a missing statement or a reference
  that survives only inside an audit comment.
- Check when a whole unit should supply typed evidence if one procedure
  has an empty body. Verify the effect of foreign filler on scalar and loop
  evidence before the ownership pass. Check System cells outside RandSeed
  against the measured range and the declarations supplied by the linker.
- Mixed `$G` pre-entry procedures keep a raw wrapper. The Python header
  compiles to a different epilogue there. Change the fallback only for a
  source form that reproduces the bytes in `probes/py/mixedg_probe.py`.
- Account for compiler and artifact differences separately. For example,
  require the patched Crt wrapper to compile without the supplied TPU.
  When the Python solver cannot stage a dependency, compare the ordinary
  source and validate the Rust rebuild against the input TPU.

## Standalone test census

The counts below are from the last regrade. Rust tests added since then are
not in the census.

The [census](rust-test-census.tsv) lists both suites, including individual
parameterized cases and opt-ins. It omits `tests/test_cli_direction.py`
and `tests/test_synthetic.py`, which test the comparison itself. Grades describe the mapped test contract.
The [alignment proposal](rust-test-alignment-proposal.md) records the gaps
found in the original set of partial mappings.

| Grade | Python core | Python extra | Python total | Rust total |
| --- | ---: | ---: | ---: | ---: |
| 1. Fully compatible | 1055 | 370 | 1425 | 1420 |
| 2. Partially compatible | 16 | 2 | 18 | 18 |
| 3. Not compatible | 3 | 1 | 4 | 285 |
| Total | 1074 | 373 | 1447 | 1723 |

1. **Fully compatible:** equivalent inputs, behavior under test, and
   assertions. Native types, precomputed constants for fixed cases, and
   equivalent compiler fixtures can preserve a contract. Where the
   reference computes a fresh result, the external test driver can supply
   that result to the standalone test without making Cargo depend on Python.
2. **Partially compatible:** meaningful overlap with a coverage gap. This
   includes retaining the native half of a differential in a replay, omitting
   assertions, or forcing the splice route where the reference uses defaults.
   A passing frozen replay checks its saved cases. A live differential
   also checks whether those cases still agree with current Python.
3. **Not compatible:** the mapped test substitutes an unrelated or vacuous
   check for the central contract, or has no reference counterpart. The
   grade includes unmapped supplementary tests and explicit standalone
   no-ops for accelerator enablement, context conversion, and Found
   round-tripping. The Python suite still checks those three boundaries.

An equivalent test can fail because the implementation differs. Record that
failure separately from the grade and keep the reference assertion intact.
Matching final output alone does not establish parity when the reference
also checks scheduling, accounting, returned metadata, or intermediate
writeback. Test those properties on the native production path.

To run the live word-assignment battery and corpus comparison, build the
Python extension, then run `pytest -v --native-alignment tests/test_accel.py`.
The live matcher and nested checks use the same standalone implementations
as the Cargo tests:

```sh
python tests/live_matcher_edges.py
python tests/live_shape_parity.py
python tests/live_sweep_oracle.py
python tests/live_s1b_parity.py
python tests/native_corpus/live_parity.py --stage s2 --stage s3
```

The stage runner also accepts `s4`, `s5`, and `s6`. The live TPU helper
runner uses
`pytest -v -m "" --native-alignment tests/test_s1b_helpers.py::test_native_context_helper_alignment`.

Plain Cargo runs use the recorded inputs and results. The external gates feed
fresh oracle results to Rust test code and leave Python dispatch and foreign
argument checks in pytest. When counting opt-in results, Cargo reports the
three standalone no-ops as passes. `live_nested_and_rows` also returns early
unless `TPDECOMP_LIVE_S1B_CASES` names input from `tests/live_s1b_parity.py`.

Of the 796 original partial pairs, 787 now have fully compatible tests.
The other nine retain partial grades for Python-specific dispatch and
malformed tuple conversion. Production ports and direct assertions closed
the independent census gaps in the numeric-condition qualifier, parallel
checksum batching, returned unit-string overlap flags, and splitter line
writeback.

The corpus capture checks exercise live standalone reconstruction; the
default TP 7.0 main-only bundle build passes the frame-sweep threshold.
The config test installs both candidate tools and checks selection before
and after applying the preference. The Systex test remains opt-in on
Rust for the compiler and emulator dependency.

Refresh the identifiers with `pytest --collect-only -q -m ""` and
`cargo test --no-default-features --tests -- --list`. List Python's default
selection and Rust's `--ignored --list` separately to verify the tier
columns. Review shared helpers and entry points as well as assertions before
changing a grade.

## Validation Plan

- Track test contract gaps in the census alongside the standalone migration.
- Per batch: the batch's differential or lockstep tests
  green, plus `pytest -q` (core gate) green.
- Per slice: `pytest -q` green with `TPDECOMP_RUST=1` and
  `=0`; reconstruct wall faster, bundle sha preserved; full
  CLI links of all three game EXEs with ledgers at 0 diffs;
  `pytest -m ""` (all tiers) green once.
- Highest-risk validation: row-priority equivalence (every
  row meets real mid-scan states through injection; the
  flip keeps bundles byte-identical).

## Risks / Open Questions

- Exactness risks per slice: float `str()` rendering,
  dataclass equality, dict-order scans (mirrored with
  insertion-ordered maps), unhashable/garbage inputs, and
  crash-input reachability triage.
- Wall measurements are noisy (observed +-15%); sub-3%
  effects need many repeats, and all claims need
  back-to-back runs; bench scripts record median-of-3.
- Build friction for contributors without Rust: mitigated
  by the pure-Python fallback and by keeping maturin out of
  the default install path.

## Sources

- https://pyo3.rs/main/getting-started
- https://www.maturin.rs/project_layout.html

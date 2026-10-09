# Pascal Decompiler - TODO

This file lists only remaining work. Historical findings and completed changes
are recorded in `implemented-features.md`. EXE/TPU evidence is authoritative.

## Remaining work

1. Short-string recognition beyond pre-entry tables.
   Keep ambiguous bytes hexadecimal rather than guessing at
   code or other data.
   - Resolve overlapping entry regions into non-overlapping
     source layouts for frameless units with shared code.
     (Blocked: actionable with OTCHLAN-class demand; BOMBKI
     1C0Fh closed - stock Crt links as the real thing.)

2. BOMBKI whole-image byte-perfection.
   - Convert the remaining P2 statements to native Pascal
     (driven by item 4).
   - Match the original procedure partition so literal pools land
     once each: 19 framed pre-entry procedures plus one inline
     body (frame census proves the body has no procedures of its
     own). Our _C0/_C1/PREFIX_13 split hoists body literals three
     times over - that duplication, not capacity, is the ~8.3KB
     pool pressure. Every db byte is live original content (a
     hand reconstruction accounts for all of it), so nothing is
     dropped and no budget decision exists; inlining the body
     (M6: merged metric under 32759) collapses the pools back to
     one copy and the segment converges to 62928. Ledger verdict
     is main size trending down to it.
   - Main CONTENT (ledger: 16792 plus 592 size; converted regions
     are gate-exact and asm verbatim - the gap is insertions plus
     cascade; entry-first-fallthrough holds both sides by TPC rule,
     so only the body topology differs): missing `Randomize;`
     (System:0xC79 seeds RandSeed, sole caller is the entry) and
     bare `ReadKey;` (Crt:0x31a BIOS-key routine, sole call site
     is main start) - both landed (probe RANDRKEY, recognizers,
     gate tally for the moved fixup); main-start call set must
     equal the original's {span1, span11, span18} (begin-call
     mechanism is necessary - TPC drops unreferenced procs,
     probes DEAD/KEEP); _C0/_C1 inline needs the merged metric
     under 32759 (forced merge genuinely Error124s; driver is
     unit-call marks plus the db-fallback cascade, so calibrate
     db true cost first).
   - Drop the TPD1C71 stub and its uses entries once the last
     TPDR1C71 asm ref converts; link order needs no change
     (probe LINKORDER: reverse uses, System always last).
   - Target: whole-image byte-perfection (demonstrated
     achievable by the maintainer with stock TPC 7.0; the
     pipeline must learn the build recipe - unit inits link,
     relocations land exact, System keeps its own segment).

3. OTCHLAN round trip as far as stock TPC 7.0 allows.
   - Provide a TURBO.TPL whose System puts StackCheck at 0530
     (toolchain blocker; detect_build reads None until then).
   - Reconstruct the 65280 image bytes beyond the code segment.
   - Rebase OTCHLAN 1B4Ch entries once unblocked (its
     video-detect region carries a game patch, so entry
     rebasing is unproven there).

4. Statement patterns to native Pascal with probe-verified
   codegen, one pattern family at a time. Each pattern needs
   a TPC probe proving byte-match plus anchored tests, and the
   Error124 metric needs Pascal-statement costs or the
   splitter mis-cuts converted procedures. Runtime-helper
   entry shapes live in `tpdecomp/helpers.py`.
   - Body `Write`/`WriteLn` (259 sites): blocked on the item 2
     segment decision.
   - Body `or` chains (F11A x8, F57F x2): blocked, no TPC
     formulation produces the `jne`-terminal shape; F11A
     additionally needs line folding if one is ever found.
   - Longint/shift/mul/div expression statements (pre-entry
     and unit residue; survey first).
   - Loops escaping their outers (main block).
   - File `Assign`/`Reset`/`Rewrite`/`Close` statements in
     pre-entry spans (80 reads plus 2 closes known; needs
     Assign conversion with plain-span extension).
   - Unit numeric `if` conditions (known: 129D 49E1 region;
     survey to size the family).

5. Calls and units.
   - OTCHLAN entry rebasing (blocked on item 3).
   - Multi-argument call shapes when a 2+-push site appears
     (none observed; BGI-style coverage).

## Future goals

1. Multi-pass refinement loop (pngcrush-style): keep the
   reconstructed IR across passes, emit code, round-trip it
   through stock TPC, score accuracy against the input EXE
   (image-byte match plus relocation-site match, per region
   so partial progress stays visible), and feed the scored
   result into the next pass, which applies progressively
   looser heuristics - including nondeterministic ones such
   as Monte-Carlo candidate generation. Keep a pass only if
   the score improves; stop after m passes with no gain.
   Prerequisites: a richer IR first (procedures, statements,
   and consts as data - today it is a _Line list carrying
   text plus metric facts); deterministic output (seeded
   search, logged seeds, the best artifact emitted
   byte-identically - test_output_is_deterministic stays
   green); and a compile budget per scored pass (each costs
   a DOSBox build, so the loop is an overnight tool, not
   part of the test suite). Note the gradient plateaus
   early: TPC-linker-controlled layout (segment order,
   System routine subset) does not move until the whole
   program converges, so per-procedure scoring carries the
   signal until then.

2. Full TP 5.5 support: the synthetic var section, the OMF
   bundle with linkable far calls, and statement conversion
   are TP 7.0 asm-dialect only; 5.5 reconstructs code as
   inline byte lists with the disassembly in comments.
   Each 7.0-only capability needs a 5.5 counterpart (or a
   documented reason one cannot exist) plus TPC 5.5 probes
   for every codegen shape the converter relies on.

3. Other TP versions: 6.0 (TPU9), TPP/TPW, and any further
   formats (README lists them as not done). Each needs
   version detection, a dialect profile, and its own probe
   set before reconstruction support.

4. Unified statement engine: one scan/commit/emit core for
   main-block, unit, and pre-entry statements with layout
   (Error-124 splitting, span recursion, chunk pinning) as a
   parameter. The compiler lowers every module identically and
   links segments, so today's three implementations are one
   shape catalog with three layout backends; shared leaves
   (`repeat_cond_text`, `loop_ok`, `boolean_call`) already
   point that way. Pure refactor, gate-verified, no output
   change by construction.

5. Multi-line statement folding for the main block: the unit
   `_fold_call` precedent extended to `asm`-block emission, so
   over-long single statements (the 223-column F11A `or`
   chain) can convert once a matching lowering exists.

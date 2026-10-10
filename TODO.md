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
   - Main segment (original 62928 bytes): converted regions
     are gate-exact and asm verbatim; entry-first-fallthrough
     holds both sides by TPC rule, so only the body topology
     differs. A single merged part cannot link (forced merges
     genuinely Error124); the calibrated Error-124 split plus
     far-goto feedback lands the fewest trial-linked parts
     (currently two), each hoisting its own literal-pool
     copies. Every db byte is live original content, so
     nothing is dropped and no budget decision exists. Ledger
     verdict is main size trending down to 62928.
   - Drop the TPD1C71 System-equivalent segment: the
     linker provides System implicitly in every build, so
     every raw `call TPDR1C71 + xxxx` site must convert to
     the Pascal statement lowering to that helper (demand
     ledger in test_phantom_system_demand_ledger: 1618
     sites after the chunk-WriteLn landing, Write bulk plus
     equality/checks/reads; never grows). The drop itself is implemented
     (`_demote_unreferenced_system` keeps PAS+OBJ as
     underscore doc-only reference, never linked, and
     strips uses entries at zero demand) - only conversions
     remain. No
     BASM/Pascal spelling names implicit System internals
     (fresh SYSDROP probes), so there is no repointing
     shortcut and no TPL surgery. Phases: body Writes next
     (drop+hoist proven on chunks, plus splitter statement
     costs and far-goto interplay), then equality/Random/Read
     residue.
     Link order needs no change (probe LINKORDER: reverse
     uses, System always last).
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
   a TPC probe proving byte-match plus anchored tests; every
   converted group trial-links through the bundle gate, which
   has the last word over the Error-124 estimate.
   Runtime-helper entry shapes live in `tpdecomp/helpers.py`.
   - Body `Write`/`WriteLn` (278 sites): 273 converted
     (drop+hoist); the 5 computed-long* sites stay as
     bytes. A converted statement meters B + 1.5 +
     extra with extra = 0.54 + 7.51*n_str + 9.0*n_long
     + 5.0*n_char (probes WLCOST..WLCOST4 in build/tmp/);
     each helper call moves its fixup from the original
     System segment to TPC's (+931 sites, phantom
     demand 1618 -> 687).
   - Longint/shift/mul/div: no coherent family (body sites
     are blocked-write argument promotions; unit residue is
     singletons). Queued behind demand.
   - Loops escaping their outers (main block; unit near-form
     exits landed): residues are labeled entry (needs
     unit-gotoif machinery), byte chains (no byte kind),
     computed compares, and one bool-helper alias (doctrine).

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
   shape catalog with three layout backends; the catalog
   (disasm.py) and the var models are already shared, and
   main handles unit shapes through the same code paths.
   Staged program, each stage gate-verified (pure-refactor
   stages output-identical, no flag days): (1) shared
   validators extracted from consider()/conds/goto branches;
   (2) table-driven unit driver, behavior-identical; (3)
   forward goto-if in both backends (speculative labels);
   (4) unconditional goto plus if/else skeletons; (5)
   main-level then-goto peephole; (6) multi-test repeats in
   main; (7) Length-byte plus remaining triage; (8)-(9)
   Write/Read/call-family convergence (pools stay
   backend-specific, probe-first per shape); (10) single
   driver function with backend hooks; (11) pre-entry
   convergence last. Splitter plus far-goto feedback (main),
   span/procedure layout plus literal runs (units), and chunk
   pinning (pre-entry) stay backend-specific permanently.
   Analysis through located spans/pieces/entries is out of
   scope (feeds the engines, stays as is).

# Pascal Decompiler - TODO

This file lists only remaining work. Historical findings and completed changes
are recorded in `implemented-features.md`. EXE/TPU evidence is authoritative.

## Remaining work

1. Unified statement engine: one scan/commit/emit core for
   main-block, unit, and pre-entry statements with layout
   (Error-124 splitting, span recursion, chunk pinning) as a
   parameter (the compiler lowers every module identically).
   Each stage gate-verified; pure-refactor stages stay
   output-identical, no flag days. Splitter plus far-goto
   feedback (main), span/procedure layout plus literal runs
   (units), and chunk pinning (pre-entry) stay
   backend-specific permanently. Analysis through located
   spans/pieces/entries is out of scope.
   Remaining stages: (9) call-family convergence: main
   far-calls to unit entries (92 sites) spell Pascal -
   probe FARCALL shows both spellings emit identical
   far transfers; needs scan/commit/emit plus splitter
   metric, gate-verified; (10) single driver function
   with backend hooks; (11) pre-entry convergence last.

2. BOMBKI whole-image byte-perfection.
   - Convert the remaining P2 statements to native Pascal
     (driven by item 5).
   - Main segment (original 62928 bytes): keep the fewest
     trial-linked parts (currently two) via the calibrated
     Error-124 split plus far-goto feedback - a single
     merged part cannot link (forced merges genuinely
     Error124). Every db byte is live original content:
     nothing is dropped. Main size trends down to 62928.
   - Drop the TPD1C71 System-equivalent segment: the
     linker provides System implicitly in every build, so
     convert every raw `call TPDR1C71 + xxxx` site to the
     Pascal statement lowering to that helper (demand
     ledger in test_phantom_system_demand_ledger: 687
     sites - mixed-chunk and dissolved-block write
     residues plus equality/checks/reads/long-mul/str-insert;
     never grows; at zero demand
     `_demote_unreferenced_system` strips uses entries).
     No BASM/Pascal spelling names implicit System
     internals, so there is no repointing shortcut and no
     TPL surgery. Phases: write residues, then
     equality/Random/Read. Link order: reverse uses,
     System always last.
   - Target: whole-image byte-perfection (demonstrated
     achievable by the maintainer with a stock TPC 7.x
     toolchain; the
     pipeline must learn the build recipe - unit inits link,
     relocations land exact, System keeps its own segment).

3. Short-string recognition beyond pre-entry tables.
   Keep ambiguous bytes hexadecimal rather than guessing at
   code or other data.
   - Resolve overlapping entry regions into non-overlapping
     source layouts for frameless units with shared code
     (blocked: needs OTCHLAN-class demand).

4. OTCHLAN round trip as far as stock TPC 7.x allows.
   - Reconstruct the 65280 image bytes beyond the code segment.
   - Rebase OTCHLAN 1B4Ch entries (its video-detect region
     carries a game patch, so entry rebasing is unproven
     there). Its System segment matches the in-repo
     TURBO.TPLs byte-for-byte mod fixups - StackCheck at
     0530 is stock, not a toolchain blocker (see
     analysis-log 2026-10-11).

5. Statement patterns to native Pascal with probe-verified
   codegen, one pattern family at a time. Each pattern needs
   a TPC probe proving byte-match plus anchored tests; every
   converted group trial-links through the bundle gate, which
   has the last word over the Error-124 estimate.
   Runtime-helper entry shapes live in `tpdecomp/helpers.py`.
   - Body `Write`/`WriteLn` residue: convert mixed-chunk
     and dissolved-block sites plus the 5 computed-long*
     stayers.
   - Longint/shift/mul/div: no coherent family (body sites
     are blocked-write argument promotions; unit residue is
     singletons). Queued behind demand.
   - Loops escaping their outers (main block; unit near-form
     exits landed): residues are labeled entry (needs
     unit-gotoif machinery), byte chains (no byte kind),
     computed compares, and one bool-helper alias (doctrine).
   - Dispatch chains via goto/if-else (str_eq `<>` tails,
     numeric and case dispatch nests - 54 tails in main):
     no else/case machinery exists in any output; needs
     else-capable lowering proven by probe, then per-site
     triage.

6. Calls and units.
   - OTCHLAN entry rebasing (blocked on item 4's
     remaining image/entry work above).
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

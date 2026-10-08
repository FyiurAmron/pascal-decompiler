# Pascal Decompiler - TODO

This file lists only remaining work. Historical findings and completed changes
are recorded in `implemented-features.md`. EXE/TPU evidence is authoritative.

## Remaining work

1. Extend Pascal short-string recognition beyond pre-entry tables
   (pre-entry records already carry the three-kind confidence split:
   code-referenced, plain, possible). Keep ambiguous bytes
   hexadecimal rather than guessing at code or other data. Boundary
   detection aligns with instruction boundaries since 2026-10-05
   (located spans own their bytes; the cmp-immediate false
   positives are gone). Landed 2026-10-05: the main segment is
   provably complete (no record hides in a span, no relocation
   falls in a record) and `unit_strings` catalogues the unit
   segments with the same detector, evidence and confidence
   (evidence and measurements in analysis-log.md). Remaining: the
   frameless-unit residual (BOMBKI 1C0Fh, OTCHLAN 1B4Ch) needs
   remaining literal/data-boundary analysis. Reachability and
   entry-rooted routine regions landed 2026-10-06 for both residuals:
   BOMBKI 1C0Fh reaches 774 code bytes; OTCHLAN 1B4Ch reaches 698.
   Sixteen of 28 and 14 of 27 candidates, respectively, overlap code.
   The others remain unknown, not proven data. Some entry regions share
   code, so they are not yet a non-overlapping source layout.
   A conservative unit emitter landed 2026-10-06 for BOMBKI 1BC4h:
   its 15 title records regenerate as native WriteLn literals;
   other unit records still need their code entries and a verified
   source emitter.

2. Improve the BOMBKI round trip as far as stock TPC 7.0 allows.
   Achieved: the intended byte stream is exact; the pre-entry
   is emitted as RET-aligned chunk procedures with no frame
   glue, so all 1843 resolved pre-entry relocation sites land
   at the original offsets (the 3 trimmed RET bytes are the
   only missing bytes); near jumps TPC would shorten stay
   exact bytes as db data; the synthetic global var section
   (2026-10-03) places every global at its original
   data-segment offset, so procedure-level constants can
   interleave with globals. Unreferenced gaps use the most
   common inferred scalar type of matching size (BOMBKI's
   two-byte gaps become Integer), or a conventional scalar when
   none is inferred; unknown sizes and odd-offset multi-byte gaps
   stay byte arrays to avoid TPC alignment. The filler type is only
   a storage heuristic. These
   fields do not add references or change the data layout. The
   multi-file project
   bundle (2026-10-03, filler merge and original-paragraph link
   order 2026-10-05) preserves the 57120 linked-segment image
   bytes across five unit modules: opaque units are byte-exact,
   while source-emitted 1BC4h differs only at verified WriteLn
   helper/System relocation words (the padding tail merges into
   the preceding object keeping its TPDR name), with every
   resolved far call a real relocation (3275
   rebuilt = 3275 resolved; re-measured 2026-10-05, the
   3222/3282 in the log counted the pre-entry's decoded
   regions only); and the Integer inference
   (2026-10-03) types 72 of the 95 word globals signed
   (signed-jump compares, cwd promotion), which the P2
   codegen shapes require (jge, single-byte cwd).
   Not reachable: whole-image byte-perfection (the
   original keeps the System unit code in a separate segment
   1C71h, which TPC inlines into the main code segment).
   Remaining for in-segment byte-perfection: convert the P2
   statements (the ten x := s moves into the global at
   ds:0564h and the remaining constant-carrying writeln calls)
   to native Pascal with procedure-level constants, then
   re-measure the data base and the fillers (the base and
   fillers are unaffected by the Integer inference: Integer
   is 2 bytes and word-aligned exactly like Word). Ten pre-entry
   pieces convert as of 2026-10-06 (144 WriteLn, 112 ifs, 15 mixed
   Writes, one string assignment); each converts only with its whole
   literal run regenerated in order. The
   SystemSymbols dictionary names interface offsets for
   recognizing those statement shapes (runtime helpers stay
   numeric). 27 P1 sites (`mov dx,ax`/`add ax,dx` as
   8BD0/03C2) reproduce with no probed construct on our
   toolchain, so they can only byte-match as db data until a
   db_note rule covers re-encoded forms. Other remaining
   differences: the body relocation sites sit a uniform -5
   bytes off the original's (the dropped 33-byte startup glue
   versus the chunk calls and TPC startup; the pre-entry sites
   sit at the original offsets under the RET-aligned chunks),
   the 6 far calls whose
   opcodes the linear disassembly cannot resolve (5 in the body,
   1 in the pre-entry; all six sit inside located spans where the
   sweep drifts, not in string records - re-measured 2026-10-05), the dropped extended
   unit-startup far calls (their targets live in the separate
   segments), and the compiler's own System/DATA/STACK
   segments the rebuilt image carries past the original's
   1D4F image end. Behavior gap 2026-10-06, proven at runtime:
   the dropped startup calls are the unit inits (System
   1C71h:0000h, Crt 1C0Fh:000Dh - the latter opens G06A2h/G07A2h),
   and no emitted unit has an `initialization` section, so the
   rebuilt EXE never opens the files and dies with Runtime error
   105 on its first WriteLn (original waits at ReadKey instead).
   `uses` implies inits run; ours link dead code. Restoring them
   costs bytes against the exact-paragraph gate, and the game
   System init may fight TPC's DGROUP management - maintainer
   decision recorded in analysis-log.md. Resolved 2026-10-06 for
   file I/O without touching inits: converted statements name
   06A2h/07A2h implicitly, so TPC binds its own always-open
   Input/Output (offsets discovered per link from the rebuilt
   System init); the rebuilt title renders and the game loop runs
   instead of dying with 105. Dead inits now cost only the custom
   console driver.

3. Improve the OTCHLAN round trip as far as stock TPC 7.0 allows.
   Same achieved state and blockers; per-part displacement +3/-2/-7
   (negative where TPC's benign re-encodings save more than the glue
   adds). OTCHLAN links an unknown TP build (StackCheck at 0530,
   not 02CD; 34 helper offsets foreign to every bundled TPL;
   detect_build reads None), so no toolchain in this repo
   matches it - matching needs a TURBO.TPL whose System puts
   StackCheck at 0530. Additionally the 65280 image bytes
   beyond the code segment are not reconstructed.

4. Convert statement patterns to native Pascal with
   probe-verified codegen, one pattern family at a time,
   starting with item 2's P2 statements: comparisons,
   word/longint/string assignments, writeln arities,
   Read/ReadLn, string operations, Random, loops, case,
   boolean logic. Each pattern needs a TPC probe proving
   byte-match plus anchored tests, and the Error124
   metric needs Pascal-statement costs or the splitter
   mis-cuts converted procedures. Each conversion also
   re-measures the data base and the fillers (layout
   interactions), and a converted signature's
   frame/StackCheck bytes must be byte-compared against
   the original. Runtime-helper entry shapes live in
   `tpdecomp/helpers.py` (13 helpers fingerprinted; the original 7
   2026-10-05, promoted to Insert/Assign/Reset/Rewrite/Append/
   Write/WriteLn/if-= by probe, plus the 3 Write arms verified
   against stock 7.01 output, plus Random and the Read pair).
   First family catalogued
   2026-10-05: word constant assignment (`mov word ptr [imm],imm`
   as `Gxxxx := N;`, probe wordasg_probe plus `word_const_assign`
   with anchored tests; BOMBKI 98 pre-entry + 89 body sites).
   Body sites emit since 2026-10-05 (89 `G :=` statements via
   the `stmt` line flag; a 2-byte pad holds ds:0052h while file
   I/O stays hidden); pre-entry sites in plain pieces emit since
   2026-10-06 (43 more). The metric terms landed 2026-10-05
   (`_STMT_EXTRA` 8.0, `_BLOCK_EXTRA` 6.5 per asm block; probes
   and measurements in analysis-log.md), and the same probes show
   the pre-entry kind switch cannot precede the writeln family: a
   plain procedure's frame comes first, and the record run in
   front of it can only be TPC's own hoisted literals
   (`[P1's literals][P1][P2's literals][P2]`, probe-confirmed),
   which is what the constant-carrying writeln statements emit.
   First slice landed 2026-10-06: piece 0Bh's single record is
   regenerated by six native WriteLn statements; the frame and
   epilogue are regenerated byte-exactly, and visible file I/O
   removes the data-base pad. TPC's WriteStr helper target differs
   from BOMBKI's (0670h vs 0701h), and the six calls relocate to
   TPC's System segment; the bundle gate pins those exact
   call-site substitutions. Next: the broader unit emitter, then the remaining families (longint assignments, Read/ReadLn, string operations, loops, case, boolean). Landed 2026-10-06: pre-entry word stores convert in plain pieces (43 sites alongside the existing 89 body sites; bundle gate passes). Landed 2026-10-06: body `W := Random(N)[+1]` (20 sites; fingerprinted helper, probe-verified const/var-limit and +1 shapes; scaled and `+ 2` forms excluded; gate counts the moved fixups). Landed 2026-10-06: `ReadLn(Text, s)` (30 body + 15 pre-entry plain sites; masked fingerprints for the link-dependent core words, probe-verified shape with explicit Input file; plain `Read`, short strings, and the char arm stay open). Landed 2026-10-07: numeric `Read/ReadLn(f, x)` (3 body + 2 in 129D, all terminator-form word reads from implicit Input; `read_int_call` with word/byte/LongInt stores plus `close_call` recognizers; the integer arm's System-data pointer moves per link so its fingerprint masks those bytes like the Read pair - probe RDINT in build/tmp/rdint_probe.py; TPC 7.01 lowers integer reads through its own per-link arm in the same 23-byte shape, substituted by fingerprint name in the gate; runtime proof via INTTEST; the 80 pre-entry reads plus 2 Closes stay BASM - that span needs Assign conversion and plain-span extension first, and byte/LongInt dests stay unmodeled). Landed 2026-10-07: word/LongInt assignment operators (`W := 0`, `W := A +/- C/B`, `L := 0`, `L := L +/- C/V`; probes ARTOP/ARTOP2/ARTOP3/ARTOP4; 67 body + 27 0F5D + 216 129D new statements; mixed word/integer var-var pairs widen to 32-bit under TPC so only same-kind pairs convert - the 44A6 mixed shapes stay bytes; LongInt dests needed `_var_name_map` longint entries; unnameable unit operands stay BASM instead of failing the span; runtime proof via ARTRUN). Landed 2026-10-08: then-only numeric `if` conditions (90 const + 9 var-var body sites; probes COND1/COND2; je-over-jmp far lowering; jump/model signedness agreement with same-kind var-var pairs; splitter charges body break lines `_BLOCK_EXTRA` and never cuts an if body, which also retired the main-segment size envelope in two gate pins). Landed 2026-10-08: repeat loops (29 numeric exits + KeyPressed; probes REP1/GOUT2; forward-exit-plus-back-jump far form, backward-jump near form; exit taken-meaning kept; body_end program-exit gotos legal inside per GOUT2; main loop stays BASM on splittability). Landed 2026-10-08: body string compares (158 `if S = 'lit'`; all G0564, 60 record literals; je-over far lowers into the body per COND3 while `WYJSCIE`-to-End dispatch needs goto; or-chains and relational exits untouched). Landed 2026-10-08: body string assignment (`G0564 := 'ZDOLNOSCI'` at 0xECA7; probe WLBODY; single-fixup gate). Landed 2026-10-08: far-form boolean repeat-until in 1BC4 (`repeat tune until KeyPressed`; probe REPEATFAR; first unit repeat support; whole-segment gate unchanged). Landed 2026-10-08: shape-first call matching (the rule; `crt_call` selects arity from setup bytes with names resolving second; `boolean_call` signature predicate for loop exits; 21 bare inter-unit calls newly convert in 0F5D; main block keeps stock-only for splitter stability). Landed 2026-10-08: library signature extractor (`tpdecomp/extract_signatures_from_tpus.py` parses supplied TPU/TPL units; deterministic records kill the `_CRT_*`, `STOCK_SIGNATURES` catalogues; stubs use positional names). Landed 2026-10-08: signature disk cache (build/signatures.json with provider-hash manifest, SHA-matched reuse, --force-extract-signatures). Landed 2026-10-08: numeric repeat-until in units (11 in 0F5D + 1 in 129D as `repeat body until G01D6 <>/= N`; shared `repeat_cond_text` + `loop_ok` closure; 5 exits stay bytes on outside labels/epilogue jumps). Body WriteLn/Write blocked on the 64KB segment (TPC pools per-procedure literal copies: ~8.3KB demanded vs 2032B headroom, Error 48; measurements in analysis-log.md). Body `or` chains blocked (TPC emits je-terminal on both toolchains, game has jne; probe ORCHAIN). Numeric `case` cannot byte-match cmp-chains; ReadKey is unobserved everywhere. Landed 2026-10-08: `WYJSCIE`-to-End goto dispatch (23 of 29 jne-over-jmp sites as `if S = 'lit' then goto LF5C2;`; probe GOTOP; body-end tail carries asm-local `@LF5C2` plus Pascal `LF5C2:` so every goto edge stays in the last part; only an Error-124-fitting suffix converts with the 6 pre-boundary sites reverted to instructions; same single-fixup move per site as then-block compares, gate-verified).

5. Resolve calls: System and runtime far calls to native
   identifiers via SystemSymbols where named, via the
   helper-shape catalog where anonymous; near
   inter-procedure calls to Pascal calls once signatures
   are emitted (recovered: BOMBKI passes no arguments at
   any of its 21 near calls, OTCHLAN's argument lists are
   recovered but its round trip stays blocked); far calls
   into observed unit entry offsets now use P{offset} publics;
   BOMBKI's 1BC4h P022B is source-emitted and replaces its OMF
   object. Other user-unit code bodies remain OMF-backed, with
   observed far-call entries exposed by P{offset} publics;
   standard-library code remains skipped, except stock Crt links
   as the real thing (landed 2026-10-07: `uses Crt` in main and
   decoded units, per-link offsets pinned by stock name, the
   extracted pair kept underscore-renamed as documentation only).
   For stock-matched units
   those publics now carry real procedure names from the TPU entry
   tables where a code block matches whole: BOMBKI 1C0Fh block 2
   (placed at 003Bh) promotes its 8 observed entries (ClrScr,
   TextColor, TextBackground, Delay, Sound, NoSound, KeyPressed,
   ReadKey; the init entry 000Dh keeps no proc name) and Dos
   block 1 promotes GetTime (0036h, proven by a uses-Dos bundle
   that links the renamed public). Calls with matching
   mov/push shapes into ClrScr, NoSound, Delay, Sound,
   TextColor, and TextBackground emit as native Pascal
   (`Delay(5000);`, 2 body sites plus 22 in the source-emitted
   1BC4h; stock signatures spelled out in the stub interface
   since bare entries make TPC reject arguments with Error 85;
   callee pops verified retf 2 / bare retf). KeyPressed
   boolean contexts convert (body `until KeyPressed` exit plus
   the 1BC4 far-form `repeat..until`); ReadKey is unobserved in
   every segment, so its result contexts have no sites.
   OTCHLAN 1B4Ch keeps P-numbers:
   its video-detect region carries a game patch, so no block
   matches whole and entry rebasing stays unproven there (open).

   Order: 4 next (the procedure blocks are done, so each
   family is byte-verified per procedure region), then near-call
   signatures once emitted (BOMBKI needs none - all 21
   near calls pass nothing). Then continue unit source decoding with
   BOMBKI 1C0Fh, the smallest remaining unit, followed by 0F5Dh and
   129Dh. OTCHLAN stays blocked on its toolchain and var model.

   Unit-source plan (OMF remains the fallback until a whole-segment
   byte gate passes):
   a. The 1C0Fh ordered segment layout is landed (14 regions tiling
      the segment with entries, fixups, and candidates per region;
      four candidates straddle a code/unknown boundary). Its init
      block is identified as stock Crt (literal init match; only
      AssignCrt's driver word differs) with Reset 06A2h / Rewrite 07A2h
      through fingerprinted helpers.
      Next, generalize the emitter over that layout: Pascal skeleton
      plus Reset/Rewrite calls with numeric prefill/driver bodies.
      Preserve shared code and keep other unvisited bytes
      numeric/unknown.
   b. Generalize the emitter to multiple spans/chunks and interleaved
      data, preserving procedure frames, literal order, relocations,
      and the original linked paragraph. 0F5Dh/129Dh fit the pilot
       (run, proc) repetition structurally, and a 2026-10-06 survey
       finds landed shapes dominating their reached code by count
       (WriteLn/eq/word/Random/ReadLn/str-assign/mixed); still needed
       are per-procedure all-shapes-covered analysis, multi-procedure
       emission with per-procedure literal runs, and near-call
       signatures. The compositional `write_stmt` recognizer and
       `unit_run_coverage` proof landed the same day (46/46 spans
       order-exact, zero foreign records, zero computed longs in
       spans), so the remaining work is emission machinery, not
       shape discovery. Account for TPC's appended
      far RET byte even after an explicit RETF N, and for shared code
      between entry offsets. Keep uncertain bytes numeric.
      Landed 2026-10-07: 0F5Dh emits all 12 spans as far procedures
      in segment order (141 general writes incl. 15 bare Write and
      mixed long/char arities, 93 string-if conditions with recursive
      bodies, 15 ReadLns, 4 Randoms, word stores/copies; integer
      if/else chains stay BASM). Landed 2026-10-08: numeric
      repeat-until converts in units too (11 in 0F5D plus 1 in
      129D; shared exit shape/taken-meaning/signedness with the
      main block; 5 exits stay bytes on outside-joined labels
      and epilogue jumps). The 8 `je`-over-`jmp`
      sites need no goto support: a pure-then reading with the jump
      as body content is byte-exact. Guests name the title unit's
      record qualified (1BC4h keeps hosting so main is unchanged).
      Whole-segment gate passes with only file/helper substitutions.
      129Dh next: near calls are `push cs` + near-call manual-far
      pairs (same-unit far calls need a codegen probe), its 3
      far-unobserved spans need a retention argument, and six offsets
      need filler re-typing (01B4/01B6/01C0/01BA/01BC/0214).
      Landed 2026-10-07: all probes green (FC/PV pair shape,
      ORN threading, FLD folding, 127-column limit, dual-direction
      rule), the pairs cover all 68 intra-unit calls (private
      callees all backward-called, so plain Pascal references retain
      them with `far` on their implementation definitions), OR
      chains (3) and filler carves (01B4/01BA/01BC/01C0/0214; 01B6
      needed nothing) land, and the whole-segment gate passes.
      1C0Fh is the remaining unit.
   c. Compile each candidate bundle and compare every segment byte,
      relocation site/target, public entry, and paragraph. Replace an
      OMF object only when its complete segment passes; otherwise retain
      the exact OMF representation.
   d. Apply the same evidence and gate to 0F5Dh (12 spans, 214 string
      records) and 129Dh (33 spans, 432 records). Their larger size is
      why they follow the 1C0Fh analysis target.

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

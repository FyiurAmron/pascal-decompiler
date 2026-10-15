# Pascal Decompiler - TODO

This file lists only remaining work. Historical findings and completed changes
are recorded in `implemented-features.md`. EXE/TPU evidence is authoritative.

## Remaining work

1. BOMBKI whole-image byte-perfection.
   - Convert the remaining P2 statements to native Pascal
     (driven by item 4).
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
     ledger in test_phantom_system_demand_ledger: 256
     sites - long* value zoo (imul-cx, 3-operand combos,
     cbw bytes, wrong-encoding imm16s), 31 str_eq with
     cross-part label edges (far-goto interplay), plus
     checks/reads/long-mul/str-insert;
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

2. Short-string recognition beyond pre-entry tables.
   Keep ambiguous bytes hexadecimal rather than guessing at
   code or other data.
   - Resolve overlapping entry regions into non-overlapping
     source layouts for frameless units with shared code
     (blocked: needs OTCHLAN-class demand).

3. OTCHLAN round trip as far as stock TPC 7.x allows.
   - Cycle members emit as separate units (D57 impl-uses
     13ED, 13ED interface-uses D57; 17C6 separate with
     honest uses, displaced before D57 - proven unavoidable,
     see analysis-log 2026-10-12). Every unit segment is
     byte-exact; 1B44 demotes to stock Dos (GetTime at
     +0x36, MAP-pinned); 1B4C renamed to Crt1 linking
     verbatim patched bytes (recorded patch
     tools/tp701.patches/crt.tpu.patch.1, see log;
     the TPC-minted Crt1.TPU ships in the project dir
     and a project-dir rebuild links the identical EXE).
     Per-procedure stock windows name all 20
     Crt bodies in 1B4C. Remaining:
     exact paragraphs (entry rebasing - includes literal
     far-call offsets into init-section units, whose +stub
     shift predates this work), the 65280 image
     bytes beyond the code segment, and linking recreated
     patched TPUs (consume tools/tpXYZ.patches).
   - Rebase OTCHLAN 1B4Ch entries (its video-detect region
     carries a game patch, so entry rebasing is unproven
     there). Its System segment does NOT match either
     bundled toolchain (TPC 7.0 and 7.01 both place
     StrEqual at 058Ah and StackCheck at 02CDh; OTCHLAN
     has 0B5Bh/0530h - probe build/tmp/helper70_probe.py),
     so regenerated helper calls carry a 2-byte offset
     diff each: accepted as irreducible (the baseline
     already carries 90), never as layout.

4. Statement patterns to native Pascal with probe-verified
   codegen, one pattern family at a time. Each pattern needs
   a TPC probe proving byte-match plus anchored tests; every
   converted group trial-links through the bundle gate, which
   has the last word over the Error-124 estimate.
   Runtime-helper entry shapes live in `tpdecomp/helpers.py`.
   - Body `Write`/`WriteLn` residue: sub/mul/shl values
     and explicit widths convert (4 computed statements;
     the `cbw` byte site regenerates under neither toolchain
     and stays raw). Chunk multi-group writes convert too
     (96 statements, owned drops only), incl. add/sub-imm,
     shl x2 and inc-pair values. Left: imul-cx, 3-operand
     combos and wrong-encoding imm16s (a 7.0-codegen pocket
     with cbw - version-blocked under the 7.01 gate).
   - Longint/shift/mul/div: no coherent family (body sites
     are blocked-write argument promotions; unit residue is
     singletons). Queued behind demand.
   - Loops escaping their outers (main block; unit near-form
     exits landed): residues are labeled entry (needs
     unit-gotoif machinery), byte chains (no byte kind),
     computed compares, and one bool-helper alias (doctrine).
   - Dispatch chains via goto/if-else: single-shape
     str_eq edges convert in chunks (48 - straight-line
     bodies structured non-inverted, jump bodies keep
     goto-form); numeric compares convert the same way
     (191 chunk sites, ~98 emit); far-body `and` chains
     convert in units (taken-to-NEXT rungs with E9 transfers,
     probes AFAR/AFAR125 - 129D folds 5 guard-goto pairs,
     0F5D quest-3 folds 3); unpaired bare transfers render
     as source gotos (probe IE3 - 0F5D's last gap); lone
     `if C then goto` guards with an E9 transfer and a
     straight-line fall-through block past short range reread
     as the far-then blocks they regenerate (probes TF15 /
     STRFAR / INTFAR - 0F5D room guards fold, unblocking
     their repeat loops; or-chains crossing the join void
     the flip, forward escapes to real instructions pass,
     and a body ending in a tail over a straight single
     commits if/else - 0F5D is goto-free); numeric `or`
     takes distance-driven far rungs/terminals (probes
     OR24/ORMIX2 - 129D chains 1750/1938 fold), repeat exits
     take transfer terminals (probes RAND/RANDFAR - 129D
     until-and/or sites fold), near elses convert direct
     (129D site 1399);
     129D stands at (2348, 0) with zero asm sites and zero
     gotos: the mixed or(and) at 1610 was one Longint
     `<= -10` check split in hi/lo halves (probe LN10 in
     build/tmp/longle10_probe.py reproduces the threading
     exactly), and dead label definitions dropping before
     and-fusion unblock the source's plain two-disjunct `and`
     (plus 4 sibling fusions in 129D and 2 in 0F5D, which
     moves to (561, 0)).

5. Calls and units.
   - OTCHLAN entry rebasing (blocked on item 3's
     remaining image/entry work above).
   - Multi-argument call shapes: covered by the
     parameterized-procedures item under 6 (2+-push sites
     are observed - the ret-N spans' callers).

6. Pseudo-unit pre-entry bridge (experimental, off by
   default behind TPDECOMP_PREENTRY_UNIT; verdict
   PARTIAL, see analysis-log 2026-10-12 and its
   2026-10-13 follow-up). The splice boundary check
   now tolerates a main path that folded leading run
   records into its own statements: rejecting only a
   piece that starts before its run lets 16EF and 5C36
   through, so BOMBKI splices 4 of 19 spans (16EF 1C2A
   43A5 5C36; trial-link gate links clean, diffs 34342 ->
   33980, shift-tolerant match 0.7297 -> 0.7317). The
   earlier "5A1C-66E6 overlap" on 5C36 was a debug-script
   coordinate artifact; the shipped splice already used
   pre-entry offsets. OTCHLAN splices 2 of 39 spans (095B
   plus the earlier 3EED); the OTCHLAN trial-link gate
   (build/tmp/gate_otchlan.py) links clean, diffs 2374 ->
   1900, match 0.9778 -> 0.9822. Remaining, in demand order:
   - Frame-relative locals and parameters ([bp-N] and
     [bp+...]): 11 OTCHLAN unit-scan-declined spans
     (standard frames, plain ret, so convertible in
     principle) whose bodies touch locals through [bp-N].
     095B (2-byte frame, one byte local) converts with NO
     local declarations: its bp touches sit in
     BASM-poolable positions, so an explicit-frame splice
     ($S-, prologue middle and epilogue explicit, raw frame
     and final pop dropped, TPC regenerates only the bare
     frame and `pop bp; ret` - probes P1/P2/P3 in
     build/tmp/epilogue_probe.py) keeps every byte while
     the converted statements name the run literals.
     Needs per span, in demand order: short-string/global
     vars the shapes name (0x216/0x1B0 modeled from
     StrEqual-compare evidence; 0x5A02 reclassified Text
     from Write-arm evidence); Write/Read rows for the
     file-helper spans (7D85-class, whose bp-fed long args
     need NAMED locals - the frame-relative variable
     model with type inference, bp-relative shape
     patterns, and a var declaration in the spliced
     header); a caller-side multi-argument near-call row
     (push args; call, callee cleans -> proc(args);) for
     the param spans (none converting yet; the splice
     declines [bp+N] outright). Major cross-backend
     feature; BOMBKI (all zero-parameter spans) gains
     nothing from it. Permanently declined: 6B23 and 9029
     (their StrEqual compares name bytes overlapped by
     live byte vars - 0xD38/0xDC); the other 10 declined
     spans (8 bp plus 396E/3D40) wait on naming shapes
     for their run literals and, for the Write/Read
     file-helper spans, the named-locals model.
   - Parameterized procedures (ret N): the 21 OTCHLAN
     not-plain-near-frame spans plus any unit spans with
     parameters. TPC's Pascal convention is callee-cleaned
     (push args; call, callee pops N). Needs, in order:
     (1) DONE: TPC-compiled fixture corpus pinning
     parameter/frame/call bytes (PARAM_SRC in tests/probes.py:
     value/var/string/function-result/near/far/nested/locals
     forms, 28 prologues; test_param_corpus_pins_... plus
     test_param_recovery_matches_declared_signatures).
     (2) DONE: parameter recovery from N plus frame accesses
     (recover_params in tpdecomp/reconstruct.py with explicit
     ambiguity rules - exact slot tiling, string copy idiom,
     helper-typed var/file, LongInt/Real pair/triple stores,
     cdq/signed Integer, Char/Boolean literal evidence,
     static-link and hidden-result slots; declines gaps,
     opaque far slots and push mismatches). All 21 OTCHLAN
     spans recover (12 single-string, 4 string+var/word,
     130D 6-param, 40B0 int/int/var-string, 9537
     string/bool/bool, plus Integer/Boolean/Byte singles).
     (3) DONE: a call-with-arguments recognizer family
     (call_with_args in tpdecomp/disasm.py: simple word/far
     shapes then a bare near call, total checked against
     ret N; bare computed pushes decline). Covers 48 of the
     54 calls to the 21 spans; the 6 misses are 130D's
     leading bare push and 40B0's mul-computed ints.
     (4) wiring through both decoders via shared recognizers,
     never raw `ret N`: DONE in scan (PreEntrySpan.params
     carries recovered slots through the shared
     recover_pre_entry_params; the 21 meet the same tiling,
     linkability and shape path as plain spans - 15 decline
     in shapes, 5 on run tiling, 1 with no native shape;
     shared param spellings param_slot_name/param_decl_text
     plus the _call_push_total counter pinned in
     test_static) plus two param-aware unit rows
     (attempt_param_cond for cmp-[bp+N]/jcc headers over
     every common idiom via the shared skip table, with
     negative-imm spellings, through the shared
     weak-condition path, attempt_param_call
     for Pxxxx(args) via the shared call_with_args family
     with literal/global/literal-string arguments; both
     decline to BASM on anything unnameable and stay
     dormant on param-less spans) plus the definition-half
     plumbing (recovered spans cut their own pieces behind
     the flag - 19 to 40 pieces on OTCHLAN; C2 trim;
     splice records `(params)` headers keyed by span start
     and the TPD wrappers carry them; cross-chunk folds Kh from
     the original run base; all synthetic-tested). DONE first
     end-to-end conversion: OTCHLAN WriteLn/io_check RTL
     fingerprints (masked windows for relocated data words;
     probe-verified setup bytes; zero spurious hits) convert
     150 main Writes plus scan spans 2440 (Integer) and 396E;
     2440 splices with `procedure TPD_CODE_PREFIX_0B(A0:
     Integer);` and links byte-exact mod accepted helper
     rel-diffs; 396E correctly declines (dangling P30E2 -
     call resolution is future work). Gates: flag-off
     12806/0.8803, flag-on 8862/0.9172 - newly converted
     statements' literals repool at our part heads instead
     of the original runs (verbatim moves, net +32B), which
     converges as bridge pieces become procedures. NEXT:
     per-span row coverage for the remaining bodies (Crt/
     file helper idioms need new probe-verified rows (far
     calls already pool harmlessly, so this is entries
     plus shapes, not linkage); the MAXLEN probe fixed a
     live Insert-misrendered-as-assign (non-FF maxlen now
     declines everywhere; sized capacities need model
     work); A803/6B23/9029 stay declined on overlapped
     vars; a `Word(V) := N` row (probe HALFSTORE) covers
     longint-half const stores; 30E2 needs an Insert row
     plus 0D57:1B83 unit-side params (physical-unit param
     recovery is its own stage - see per-span table in
     the log), 4CBD needs its write abort triaged),
     main-decoder
     call-with-arguments rendering (required before any
     converting span gains a main-body caller - none do
     today), then the converted-lines report. DONE since:
     stock str_copy/str_append workers fingerprinted
     (assign/append pair, byte-identical stock 7.01 vs
     OTCHLAN; chained-pops convention documented; recovery
     byte-identical, gates unchanged; no chain rows follow
     - stock Pascal cannot spell maxlen-less lowering, so
     the chains stay BASM, already byte-exact). NEXT:
     10A3/108F/109F entry wrappers (reg-based: LongInt
     to Real conversion plus float operator cores -
     no Real statement rows exist, so fingerprints alone
     would change nothing observable; deferred until a
     converting span needs them), 0AA8 DONE (str_copy_fn),
     DONE unit-side recovery survey plus shared far path:
     frame_of reads retf N (near pins untouched), and
     recover_params covers far frames (0D57 mostly
     recovers including 1B83 single-string and 66A7 word;
     13ED including 3CFB byte; 17C6 mostly singles/pairs;
     pinned without dosbox). Declines left explicit:
     chain-leftover argument halves (a `push cs` or bare
     call completing a str_copy/append remnant - needs
     chain-depth dataflow, not push counting), 4-byte
     unaccessed holes (could be far pointers), and a few
     genuine push disagreements. Unused lone 2-byte slots
     default to Word (slots move bytes, kinds only rename;
     pushes still validate). DONE first side-quest shape
     (0D57:1F34 far/word-imm/byte-imm/far sites):
     call_with_args covers manual-far (`push cs` plus near
     call, intra-unit) and true-far (`lcall`, main code)
     terminators through the same argument rows (a byte
     immediate rides a word slot; `push cs` immediately
     before the call is synthesis, never an argument);
     1F34 recovers as value string, Word, Byte, `var`
     string (the +10 case chain at 1..4 leaves the
     all-immediates Boolean gate for Byte); the lone
     8-byte 55CA chain-residue site declines unanimously.
     Emission still needs the caller-locals model (both
     far args are `[bp-]` locals), so sites stay BASM.
     DONE second side-quest shape (`mov al, 6 ; push ax ;
     lcall Crt:TextColor`): frameless RTL leaf (no BP
     frame, `ss:[bx+4]` arg, `retf 2`) invisible to
     recovery; fixed sig backing for renamed patched
     units (stock base name for seg_sigs plus unit
     headers - Crt1 declares `TextColor(A: Byte)` /
     `Delay(A: Word)`) and a pre-entry trivial row
     (`_trivial_pre_sites` plus emit branch, shared
     qualifier, shared `trivial_arg_text`; 64 sites).
     Main-body sites convert now; the 44 TextColor sites
     wait on 4CBD (a `ret 32` span with a 0x930-byte sized
     frame - params plus sized-frame plus locals-model
     stage work, already tracked).
     DONE gradual-unit machinery (zero output change):
     shell splitter (frame/check/sub/epilogue cuts),
     caller-shape scan (far-aware totals plus validated
     parses, main-segment near calls segregated out),
     hole sizing (unanimous far = Pointer), frame temps
     (FRM: 256 open, maxlen+1 capped-even, var 0),
     param headers plus Frame byte-arrays, soft-abort
     pooling, entries plus forward-private interface.
     No unit decodes yet (tiling/records/rows first -
     see log); BOMBKI ratios and all gates pinned.
     DONE unit-side short records (reference-backed):
     `push cs` triples anchor sub-threshold chains/singles
     in phase two (printable only, chains win overlaps);
     BOMBKI sets identical, OTCHLAN gains only anchored
     shorts (17C6 +3 incl. `+`/`-`/`tst`, whose gaps tile
     now). Length-0 records anchor the same way (probe E2 in
     build/tmp/emptystr_probe.py: a `''` literal operand pools
     `db 0`; `S := ''` instead zeroes the length byte with no
     literal): 0D57/13ED gain one each, tiling their final gaps
     (both `mov di` loaded through a `push cs` Write arm).
     Pre-entry untouched by construction. NEXT for
     17C6: literal rows per run (02C6's computed table
     indexing is a new row family).
     DONE chain dataflow (backward exact-peel, skip-known-
     pops): all 142 artifact sites exact, 0D57 recovers
     43/43 (incl. str_of_char fingerprint, pops 2).
     Remaining honest declines: 16CF (exact 102 but two
     holes sans shapes), 01FC (exact 64, nested outer-
     frame reads). Pre-entry/main counters frozen.
     DONE through-pointer rows (row family 1: absolute
     `les` loads (probes M1/M2/M4, N1-N3, Q1),
     Insert-assign with far destination, whole-pointee
     source, `es:` byte stores; pointer/record synthesis
     from access evidence with unanimous capacities;
     string-capacity carve from bounded-copy maxlen with
     interior-ref decline; 0D57:015F converts (sized
     assigns render). DONE row family 2a (scalar frame
     locals with Word/Integer/byte kinds plus local
     compare/repeat rows, probe F1; compiler-copied
     value-string temps drop with a temp map, probes V1/V2;
     lea-arm assigns with temp/local resolution plus
     sized-local capacities; temp-aware str_eq and Write
     arms; caller-sized unused-param holes tile by
     unanimous args; slots flow into linked-unit rows).
     Pre-entry gains 0x3255/0x4919 through the same rows.
     DONE first decoded OTCHLAN segment: caller-sized
     unused-param holes tile by unanimous args (generalized
     hole rule), slots flow into linked-unit rows, and
     trivial/bare calls decline on unclaimed pushes behind
     them (0D57:3E2F arity guard); 0CFB decodes whole
     (650 lines, pointer records, sized strings, temp
     params); unchecked {$I-} opens count as file liveness
     (probe J1 - Crt-opened app Texts declare); long
     procedure headers fold past Error 11. Crt1 ledger
     pairing moves 0x1B73 to 0x1B76 with decoded 0CFB's own
     size. NEXT: indexed/computed rows
     (row family 2b: mul/shl-indexed and `les [di+D]`
     forms), `lea`-fed compare sides (row family 3),
     string-expression temps (Copy-fn/Append threading),
     then array-indexing rows plus Insert (02C6), nesting.
     DONE span census: reconstruct_bundle fills
     converted/total spans plus the first gate per unit
     (read-only drives; emissions discarded), and the CLI
     ledger table carries the spans column - 0D57 reads
     23/49 shapes instead of opaque PAS+OBJ.
     Tables need exact sizes (bases and element factors are
     exact; counts are not - parked for a loop-bound design
     pass); 1B4C stays verbatim OBJ by design (patched
     Crt); 0D57/13ED park behind the host-cycle rule
     pending split-uses decode. DONE string-expression
     chains (atomic def/append/assignback with scratch
     temps, probes Q2/Q3; 0573 converts with
     `A0 := A0 + ';'`).
     DONE variable model v1 (strings + pads; scalars and
     capped stay pad): 0004 converts in memory, 17C6 still
     OMFs on 02C6 as designed.
     DONE item-2 analysis (pre-entry gaps ARE anchored
     shorts) with deferral cause: wiring would regress
     plain spans until `_plain_spans` gains str_eq-family
     hoisting; units already have it.
     124E (16-byte formatting core, murky convention -
     needs deeper analysis), 1A17 and other unit-side
     targets (entries program, not fingerprints). DONE:
     text_write_close OTCHLAN variant (masked InOutRes
     word; 29 new Write() statements convert with clean
     hoisting; both gates improve slightly). DONE: P-call
     resolution at the splice (pushes plus TPD piece call
     measured from original run bases; 396E applies with
     both P30E2 sites resolved; dangling-only candidates
     still decline with full restore).
     DONE: str_copy_fn (Copy(s, index, count) function
     core, byte-identical stock 7.01 vs OTCHLAN;
     result-ptr-first with retf 8, FS2 rule for the
     reclaimed result; recovery byte-identical, gates
     unchanged). Caught en route: a 17-byte fingerprint
     never matches the 16-byte window - the recognition
     test is what caught it, so every catalog entry lands
     with one.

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

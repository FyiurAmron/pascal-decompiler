# Pascal Decompiler - TODO

This file lists only remaining work. Historical findings and completed changes
are recorded in `docs/implemented-features.md`. EXE/TPU evidence is authoritative.

## Remaining work

- Emission polish round 2:
  - `Exit` spellings: the goto-to-end family, the free-standing
    asm pairs (`cmp`/`str_eq ; jcc +3 ; jmp EXIT`) and the
    far-join string bodies are DONE (2026-10-18; probes
    YG1/XP1 and ZA/ZB in probes/py/exit*_probe.py; see
    _rewrite_exits, _qualify_chunk_exit_pairs and the string
    je-over branches). Remaining: the 872Eh or-of-ands chain's
    guards (the compound if owns them - converting the chain to
    `if not (...) then Exit;` would invert the guard jcc
    polologies), and any sites on the OTCHLAN side the suites
    surface.
  - Shortenable near jumps as `jmp near ptr L` (probes
    nearjmp5/6/7: forces E9 where a plain label jump shortens;
    `jne near ptr` is Error 155). The string compare near `and`
    heads are solved WITHOUT it: the `je +3; E9 join` pair is
    TPC's own compact chain lowering (probes V15/V16 in
    probes/py/vn_chain_probe.py: emitted exactly when the
    inverted jcc misses rel8, fused and nested spellings
    byte-identical), so the render emits the natural chain and
    the compiler regenerates the transfer (BOMBKI 291Ch first
    asm block, then the plain pieces' 3E8Eh/4F53h/548Ah/68BCh
    heads: 9 -> 3 pre db-note sites). The numeric dispatch
    rungs are DONE (2026-10-18): the 872Eh region renders as one
    or-of-ands compound if (`byte_arith_test` and `or_ands_chain`
    in disasm, `_qualify_or_ands_sites` in reconstruct; probes
    OR1-OR9 in probes/py/vn_orofands_probe.py; vision:
    docs/visions/vision_872e_dispatch.md), and BOMBKI 873Fh..8BA3h
    links byte-identically (diff tool first run 0873Fh -> 08BA4h,
    21307 -> 21299; ledger 22315 -> 22307; scan finds no other
    site in BOMBKI's pre-entry code and none in OTCHLAN's). The
    mixed far/near `and` heads are DONE too (2026-10-18): the
    join past short range from the first guard only (BOMBKI
    29C1h/2A5Eh/7826h, 13 OTCHLAN sites) renders as one natural
    and-chain (probes MX1/MX2 in
    probes/py/vn_mxchain_probe.py), byte-neutral (BOMBKI 21299 /
    22307, OTCHLAN gotos 140 -> 131). The level-up body's
    subtraction assignments are DONE too (2026-10-18):
    `word_sub_byte_assign` renders `G01D4 := G01D4 - 735 -
    B025C` and `G01D4 := G01D4 - 2 * B025C - 735` naturally
    (probes SB1-SB8 in probes/py/vn_subprobe.py), dropping the
    piece's reverse-ModRM db notes to zero, and the
    OBLADOWANY tail's scaled difference (a body-path branch,
    probes WT1-WT3 in probes/py/vn_wordmul_probe.py) takes the
    last pair: BOMBKI's reverse-ModRM db notes now stand at
    zero. Left: the fused
    `je-over` single heads (BOMBKI 73CAh-class) stay parked:
    their tried extension nested against the string-cond body
    spans and moved diff bytes (analysis-log), so they keep one
    db note.
    Other remaining `near ptr` sites: the 745Ch db-note site,
    14+3 OTCHLAN, 10 BOMBKI body goto-converted ones (Pascal
    statements cannot carry `near ptr`; shared targets need the
    plain name and refs, the 501Ah jccs; asm-only pieces with
    cross-span users or defs need the whole group dissolved,
    OTCHLAN 053F/Exx 3 class).

1. BOMBKI whole-image byte-perfection.
   - Convert the remaining P2 statements to native Pascal (driven by item 4).
   - Main segment (original 62928 bytes): reloc-masked byte-identical
     (trial-link gate 2026-10-19, ratio 1.000000, 0 diffs; both sides
     62928 bytes, 3282 relocation words masked). This is not file
     identity: a raw compare of the rebuilt EXE still differs in 42042
     of 141264 bytes, dominated by the TPD129D/TPD1BC4 paragraph swap
     (36637 + 1181 bytes) plus the MZ relocation table (4046) and the
     segment words that point into the swapped blocks (the whole-image
     target below stays open). The layout is 19 framed pre-entry span
     procedures plus one inline body statement part (the old "two parts"
     shape and the `forced body merges Error 124` verdict are superseded:
     the body merges at its measured cap, see reconstruct._BODY_TARGET).
     The former 8C00h-0xBD00h pool reorder, AEFCh 'POWROT', D81Ch immediate
     and the F5C3h frame tail all land in that arrangement; the pool
     sequence is byte-exact (one body part, TPC hoists body literals once).
     The 4F53h piece-entry calls (dropped-frame entry) now name the piece
     as a declared procedure call (see _convert_cross_chunk's `starts`).
   - Drop the TPD1C71 System-equivalent segment: the linker provides System
     implicitly in every build, so convert every raw `call TPDR1C71 + xxxx` site
     to the Pascal statement lowering to that helper (demand ledger in
     test_phantom_system_demand_ledger). DONE 2026-10-19: the last three
     str_eq sites take the STREQIF raw-tail form (keep the compare as the
     `if` head, emit the flags consumer's tail as the then-body; proven by
     probes/py/streq_if_probe.py on 7.0/7.01), so the ledger is empty and
     test_phantom_system_refs_ratchet reads 0. The PAS+OBJ pair still stays
     linked: the units' OBJs import its publics as OMF externals, which
     `_demote_unreferenced_system`'s `pinned` set honours (no emitted
     source names it). No BASM/Pascal spelling names implicit System
     internals, so there is no repointing shortcut and no TPL surgery.
   - Target: whole-image byte-perfection (demonstrated achievable by the
     maintainer with a stock TPC 7.x toolchain; the pipeline must learn the
     build recipe - unit inits link, relocations land exact, System keeps its
     own segment).

2. Short-string recognition beyond pre-entry tables. Keep ambiguous bytes
   hexadecimal rather than guessing at code or other data.
   - Resolve overlapping entry regions into non-overlapping source layouts for
     frameless units with shared code (blocked: needs OTCHLAN-class demand).

3. OTCHLAN round trip as far as stock TPC 7.x allows.
   - Cycle members emit as separate units (D57 impl-uses 13ED, 13ED
     interface-uses D57; 17C6 separate with honest uses, displaced before D57 -
     proven unavoidable, see analysis-log 2026-10-12). Every unit segment is
     byte-exact; 1B44 demotes to stock Dos (GetTime at +0x36, MAP-pinned); 1B4C
     renamed to Crt1 linking verbatim patched bytes (recorded patch
     tools/tp701.patches/crt.tpu.patch.1, see log; the TPC-minted Crt1.TPU ships
     in the project dir and a project-dir rebuild links the identical EXE).
     Per-procedure stock windows name all 20 Crt bodies in 1B4C. Remaining:
     exact paragraphs (entry rebasing - includes literal far-call offsets into
     init-section units, whose +stub shift predates this work), the 65280 image
     bytes beyond the code segment, and linking recreated patched TPUs (consume
     tools/tpXYZ.patches).
   - Rebase OTCHLAN 1B4Ch entries (its video-detect region carries a game patch,
     so entry rebasing is unproven there). Its System segment does NOT match
     either bundled toolchain (TPC 7.0 and 7.01 both place StrEqual at 058Ah and
     StackCheck at 02CDh; OTCHLAN has 0B5Bh/0530h - probe
     probes/py/helper70_probe.py), so regenerated helper calls carry a 2-byte
     offset diff each pending the game's toolchain build; the baseline
     carries 90.

4. Statement patterns to native Pascal with probe-verified codegen, one pattern
   family at a time. Each pattern needs a TPC probe proving byte-match plus
   anchored tests; every converted group trial-links through the bundle gate,
   which has the last word over the Error-124 estimate. Runtime-helper entry
   shapes live in `tpdecomp/helpers.py`.
   - Residual instances, counted against the current renders (each
     with a named blocker). BOMBKI's main asm carries 3 shl, 12 sbb,
     5 adc, 2 idiv, 1 mul; OTCHLAN's main (175 shl, 144 mul, 8 adc,
     4 sbb) is item 3's unfinished conversion, and the units' asm
     (D57 81 shl/23 mul, 13ED 11/44, 17C6 29/78) is parked/partial
     spans (items 2/6) - neither is an item-4 family:
     - Plain-piece numeric/LongInt ifs: 109 qualified sites in
       BOMBKI's main (96 short rows, 13 long/far LN10 rows) stay
       asm. The chunk arm converts the same rows; wiring the plain
       arm converted 357 asm lines but regressed the ledger
       22315 -> 26139 (even with the long rows excluded: statements
       inside a plain piece re-order its literal pool - the
       8C00h-0xBD00h layout item), so it was reverted. The long far
       forms thread transfers through the header, which only the
       structured chunk path carries. Needs the plain-piece
       record/hoist machinery first.
     - Byte-variable arithmetic assignments: SOLVED 2026-10-18.
       The reverse-ModRM forms (8B F0/8B D0/03 C2) are TPC's own
       expression encodings, not a foreign compiler's: probes
       AR1/AR6/AR7 (probes/py/vn_modrm_probe.py) compile
       `B := B + W op C` and `B := B + W * 3 op C` (ShortInt
       destination, Integer addend) to exactly those bytes, so
       byte_expr_word now converts the two assign sites
       (BOMBKI 2A76h/2B0Dh). Five reverse-ModRM uses remain inside
       compare/other expression contexts (872Eh dispatch arith,
       L8780h, two more): their own families, not this shape.
     - Longint/shift/mul/div standalone: no coherent family (body
       sites are blocked-write argument promotions; unit residue is
       singletons). Queued behind demand.
     - Loops escaping their outers (main block; unit near-form exits
       landed): labeled entry (needs unit-gotoif machinery), byte
       chains (no byte kind), computed compares, one bool-helper
       alias (doctrine).

5. Calls and units.
   - OTCHLAN entry rebasing (blocked on item 3's remaining image/entry work
     above).
   - Multi-argument call shapes: unit-side params and the caller-locals model
     under 6 (2+-push sites are observed - the ret-N spans' callers).

6. Pseudo-unit pre-entry bridge (experimental, off by default behind
   TPDECOMP_PREENTRY_UNIT; verdict PARTIAL, see analysis-log 2026-10-12 and its
   2026-10-13 follow-up). The splice boundary check now tolerates a main path
   that folded leading run records into its own statements: rejecting only a
   piece that starts before its run lets 16EF and 5C36 through, so BOMBKI
   splices 4 of 19 spans (16EF 1C2A 43A5 5C36; trial-link gate links clean,
   diffs 34342 -> 33980, shift-tolerant match 0.7297 -> 0.7317). The earlier
   "5A1C-66E6 overlap" on 5C36 was a debug-script coordinate artifact; the
   shipped splice already used pre-entry offsets. OTCHLAN splices 2 of 39 spans
   (095B plus the earlier 3EED); the OTCHLAN trial-link gate
   links clean, diffs 2374 -> 1900, match 0.9778 ->
   0.9822. Remaining, in demand order (census 0D57 41/49,
   13ED 10/15, 17C6 7/11):
   - Frame-relative locals and parameters ([bp-N] and [bp+...]): per-span row
     coverage for the remaining bodies: row family 2b remainder (shl-indexed and
     `les [di+D]` forms, word-counter index chains, indexed str_eq sides), row
     family 3 (`lea`-fed compare sides; computed-index sides need the table
     below), record-element tables (stride-clustering sweep landed; game
     0x46C1 yields to the proven 0x457B table, and the 0x31CA table extent
     overlaps main's G31DC Integer in shared DS (both evidenced by decl
     plus native uses - layout open), 329D/3475/3776/0058 computed
     table-pointers included) with folded-base indexed stores, a 30E2 Insert row (016E needs it
     plus carving), file-helper Crt rows, and frame-word call args (landed;
     3E3E waits on its result chain, done).
   - Caller-locals model: same-unit interfaces, const/lea/word args, and
     call-arg string evidence all landed (345B, 5C66); unit-function
     expression calls with recovered 1-word signatures land too
     (0D57:66A7 sites); plain statement rows re-arm inside committed
     chunk-`if` bodies (BOMBKI's G0062 ladder stores were stranded
     there and their var stayed invisible to readers); cross-unit
     param-call emission landed: cross-paragraph
     `lcall` matches recovered callees (key seg<<16|off), renders unit-qualified
     (`TPD13ED.P3645('w', L768)`), pre-harvested from partial drives so
     paragraph order cannot hide a callee; externals spell recovered params
     exactly when a compiled render exists (hot cross set), 17C6 7/11 to 8/11
     (1570: three P3645 sites; its 1F34 calls also name through 0D57's recovery),
     host TPD0CFB three P3E2F sites went native over `asm call` (DOSBox-gated).
     Left on the row: callee result use (P3645 returns in AL; `or al, al; je`
     callsites need the Boolean-recovery + condition rows), 0D57:1F34 far args,
     and 0FC7/3F97's 3466 callsites (3466 recovery open).
   - Unaligned param-copy temps: game +2 offsets (seven sites, all units)
     resisted eleven falsification probes (open/word/sized/OpenString/array
     params, both toolchains, param orders, locals packing); shipped on the
     quotient-plus-offset-exact-slots premise with the functioning-game
     constraint recorded - revisit only with a reproducing toolchain.
   - Chain-depth dataflow for threaded leftovers (dest persists across cores;
     2F05 done via dead slots, 3E3E via call-definers): nested string results
     (596A composes two function-result temps), threaded dests without pushed
     src (5DDE, 1F43-part, 230C).
   - Entries program landed (span starts name procedures, forwards carry
     params, string functions declare results); 1A17 decodes through it.
   - 4CBD write-abort triage (44 TextColor sites wait on its 0x930-byte sized
     frame).
   - Main-decoder call-with-arguments rendering (before any converting span
     gains a main-body caller) plus the converted-lines report.
   - 10A3/108F/109F entry wrappers (deferred until a converting span needs
     them).
   - str_eq-family hoisting in `_plain_spans` (item-2 wiring; units already have
     it).
   - 0D57/13ED split-uses decode (host-cycle rule).
   - Global word carving (evidence scrub landed: odd/string-embedded evidence
     no longer vetoes refinement; G31E4/G586A declare once in the host;
     LongInt joins need load evidence now - push-only pairs stay words,
     game 58A8 joins, 5884/5886 stay Integers):
     remaining carve-plus rows are 016E (byte pairs + Insert), 55D9/5DDE
     (index + chains), 072F/1ADF (record fields + mul).

## Future goals

1. Multi-pass refinement loop (pngcrush-style): keep the reconstructed IR across
   passes, emit code, round-trip it through stock TPC, score accuracy against
   the input EXE (image-byte match plus relocation-site match, per region so
   partial progress stays visible), and feed the scored result into the next
   pass, which applies progressively looser heuristics - including
   nondeterministic ones such as Monte-Carlo candidate generation. Keep a pass
   only if the score improves; stop after m passes with no gain. Prerequisites:
   a richer IR first (procedures, statements, and consts as data - today it is a
   _Line list carrying text plus metric facts); deterministic output (seeded
   search, logged seeds, the best artifact emitted byte-identically -
   test_output_is_deterministic stays green); and a compile budget per scored
   pass (each costs a DOSBox build, so the loop is an overnight tool, not part
   of the test suite). Note the gradient plateaus early: TPC-linker-controlled
   layout (segment order, System routine subset) does not move until the whole
   program converges, so per-procedure scoring carries the signal until then.

2. Full TP 5.5 support: the synthetic var section, the OMF bundle with linkable
   far calls, and statement conversion are TP 7.0 asm-dialect only; 5.5
   reconstructs code as inline byte lists with the disassembly in comments. Each
   7.0-only capability needs a 5.5 counterpart (or a documented reason one
   cannot exist) plus TPC 5.5 probes for every codegen shape the converter
   relies on.

3. Other TP versions: 6.0 (TPU9), TPP/TPW, and any further formats (README lists
   them as not done). Each needs version detection, a dialect profile, and its
   own probe set before reconstruction support.

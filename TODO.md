# Pascal Decompiler - TODO

Open work only. History is in `docs/analysis-log.md`; implemented behavior is in
`docs/implemented-features.md`. EXE/TPU bytes are authoritative.

## Remaining work

### 1. Pseudo-unit pre-entry bridge (experimental)

Enable with `TPDECOMP_PREENTRY_UNIT`. Demand order: 0D57, 13ED, 17C6.

- 13ED:16CF still fails parameter recovery at the unused 4-byte hole `+0xA`
  (no direct call sites; `retf 0x66`). Do not guess the hole's kind; either
  find caller shapes or leave the span parked.
- 30E2 Insert (needed by 016E, with carving) and file-helper Crt rows.
- Caller-locals: Boolean call-condition bodies whose transfers pass the join
  still need a dedicated row.
- Unaligned param-copy temps: seven unit sites with game +2 offsets; verify
  the quotient-plus-offset premise with a reproducing toolchain.
- Chain-depth dataflow: threaded dests without pushed src (5DDE) still need a
  reproducing source form.
- 4CBD write-abort triage: 44 TextColor sites wait on its 0x930-byte sized
  frame.
- Main-decoder call-with-arguments rendering and the converted-lines report.
- 10A3/108F/109F entry wrappers: implement when a converting span needs them.
- str_eq-family hoisting in `_plain_spans` (needed by item 5).
- 0D57/13ED split-uses decode (host-cycle rule).
- Global word carving: remaining carve-plus rows 016E (byte pairs + Insert)
  and 55D9/5DDE (index + chains).
- Absolute data views: 17C6:1AD0 uses low DS tables and a host-gap Word
  counter. Unit-local aliases keep the audit source readable, but TPC only
  compiles them as ES-relative `segment:offset` accesses, so the full unit
  stays OBJ-backed. Byte-identical source emission needs a DS-relative data
  model for the low 0..51h block before 17C6 can leave the parked set.

### 2. Emission polish round 2

- `Exit` rewrite: next target is the 872Eh or-of-ands guards; find a natural
  spelling that keeps the jcc shapes, then review any OTCHLAN sites the suites
  expose.
- Near jumps: use `jmp near ptr` where a plain label jump cannot reach.
  Remaining: the 745Ch db-note site; 14+3 OTCHLAN and 10 BOMBKI body
  goto-converted sites (Pascal statements cannot carry `near ptr`); shared
  targets need the plain name and refs (501Ah jccs); asm-only groups with
  cross-span users or defs need the group dissolved (OTCHLAN 053F/Exx 3 class).
- Fused je-over single heads (BOMBKI 73CAh class): keep one db note while
  finding a fold that preserves the string-cond body diff.

### 3. Short-string recognition beyond pre-entry tables

- Keep ambiguous bytes hexadecimal instead of guessing.
- Split overlapping entry regions into non-overlapping layouts for frameless
  units with shared code; start with OTCHLAN-class demand.

### 4. OTCHLAN round trip as far as stock TPC 7.x allows

- Exact paragraphs and entry rebasing, including literal far-call offsets into
  init-section units and the 1B4Ch video-detect patch.
- Recreate and link patched TPUs from `tools/tpXYZ.patches`.
- Cover the 65280 image bytes beyond the code segment.
- Reproduce the game's toolchain build to remove the remaining 2-byte
  helper-call offsets (90 baseline). OTCHLAN has StrEqual at 0B5Bh and
  StackCheck at 0530h; both bundled toolchains have 058Ah and 02CDh.

### 5. Statement patterns to native Pascal

- Convert one pattern family at a time; each needs a TPC probe proving
  byte-match and an anchored test; trial-link through the bundle gate.
- Plain-piece numeric/LongInt ifs: 109 qualified BOMBKI sites (96 short, 13
  long/far). Build the plain-piece record/hoist machinery first so the
  pieces' literal pools stay in place.
- Remaining reverse-ModRM uses in compare and other expression contexts (872Eh
  dispatch arith, L8780h, others): convert each as a separate family.
- LongInt/shift/mul/div standalone sites: group by shape and convert the first
  coherent family; demand decides the order.
- Loops escaping their outers: labeled entry (needs unit-gotoif machinery), byte
  chains (no byte kind), and computed compares.

### 6. Calls and units

- OTCHLAN entry rebasing after item 4.
- Multi-argument call shapes: unit-side params and the caller-locals model under
  item 1 (2+-push sites, ret-N callers).

## Future goals

1. Full TP 5.5 support: synthetic var section, OMF bundle with linkable far
   calls, and statement conversion. Each 7.0-only capability needs a 5.5
   counterpart or a documented reason, plus TPC 5.5 probes for every codegen
   shape used.
2. Other TP versions: 6.0 (TPU9), TPP/TPW, and further formats. Each needs
   version detection, a dialect profile, and a probe set before reconstruction
   support.

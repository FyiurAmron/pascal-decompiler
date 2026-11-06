# TODO

Only actionable items may be placed or remain here.
No explanations, finished items or narration shall be placed here.

### 1. OTCHLAN disasm

- Stop linking the extracted System (TPD1BAE), then demote it: convert every raw
  `call TPDR1BAE + off` site (Source cannot name a System helper;
  `probes/py/sysname_probe.py`) into the Pascal statements TPC lowers to them.
  Family status in docs/analysis-log.md (str_insert done 2026-10-31; the four
  file helpers leave the census except three unchecked `{$I-}` opens).
- Finish the `str_eq` (0B5Bh) family: 3 sites left (1 in 0D57, 2 in the main
  PREFIX_07 shell). Unit sites and their owners:
  - P22FD parked (a param-cond with a FAR else; only near-else exists
    unit-side).
  - PREFIX_07 746/765 parked (placement absent from the main layout: TABLE at
    ds:2 is unplaceable while user data starts at ds:0050h; reopen on
    main-const layout).
- Retire the main-only `_plain_spans` rows as unit-side coverage lands (str_eq
  hoisting, numeric/LongInt ifs, record hoisting already exist): the spans lost
  under TPDECOMP_MAIN_PROCS_AS_UNITS=0 name the rows still missing (OTCHLAN
  396E/3EED, BOMBKI 10 incl. 36F4, DIGIWARR 0). BOMBKI renders pure PAS through
  the plain path, so no row goes until its sites convert unit-side.
- Add a caller-locals row for Boolean call-condition bodies whose transfers pass
  the join (0D57 0C13/0FC7: a native `TPD13ED.P3645` call followed by BASM
  `or al, al; je` plus the if/else body).
- Add a caller-side near-call row for unit-side params and the 20 bare
  `call TPD_CODE_PREFIX_XX` declines in OTCHLAN.PAS (pushes-behind shapes stay
  BASM; `_piece_call_span` declines them, pinned in test_common.py). Near calls
  only; the 62 bare far main-to-unit calls are a separate row.

### 2. DIGIWARR disasm

- Convert every raw `call TPDR1A34 + off` site (test_kept_system_refs_ratchet
  pins the never-grow baseline, 339 total; helper census in docs/analysis-log.md
  2026-11-03). Next: the string-helper rows. Dormant divergence notes kept:
  1A34's text_write_str/long diverge from stock past their 16-byte prefixes, and
  its str_*/random_limit copies are stock-identical for 48 bytes (no fingerprint
  can tell them from System's - needs a segment gate if a row ever fires on
  them; none fires today).
- Cover TPD0176's dead-param hole [+8,+12) (G+ procs 357A/6EF7, ret 12): parse
  the call shapes (far, far, push-imm8, push-bp static link) for caller cover;
  synthesized unanimous shapes prove recovery/conversion to census 96/96 (recon
  2026-11-02, see analysis log).
- Teach the plain/splice conversion gates the {$G+} frame spellings
  (enter/leave, push-imm, imul-imm, sar/ror/rol-imm, bt*) alongside the 8086
  ones, so 0BB0/0176 keep their headers instead of declining to BASM (`enter
  2,0` still declines: its locals AboveBp break the frame model). Retire
  `hot_cross` procedure sharpening once the gates land (P9833's 7-pointer guess
  sharpens today with no call evidence; procedures already need hot_cross).
- Spell 286 BASM forms as instructions instead of db data when the emitted file
  carries {$G+} (enter/leave, push-imm, imul-imm, sar/ror/rol-imm, bt*),
  verified against the ledger (DIGIWARR carries {$G+}, the old games do not).
  Plain `enter` conflicts with the procedure-frame model and must decline; it is
  the only excluded form.
- Gate parked-entry function sharpening on a result-using call site (P9833's
  7-pointer guess sharpens today with no call evidence; procedures already need
  hot_cross).

### 3. General

- Converge each link onto the original image map through uses control: order
  from true uses clauses (see below) and membership from the conversion endgame
  (pinned `!!` stubs demote as their last raw refs convert; BOMBKI already
  round-trips, OTCHLAN/DIGIWARR remain). Pre-step, then retire: probe whether
  any stock-TPC input besides uses order perturbs placement ($L order,
  alignment, OMF segment naming in our own OBJs); none is known.
- Recover true uses orders from init-call sequences plus dependency edges (dep
  graph gives the partial order, startup init calls the total order), replacing
  the descending-paragraph heuristic; BOMBKI must come out equal (its map
  already matches), the others follow as their stubs demote. Read custom unit
  names (and their uses lists) from TPU headers where originals survive by
  extending the stockunits reader; stock names already fingerprint, and EXE-only
  customs keep placeholders, which move no bytes.

### 4. TPU decompilation

- Convert standalone TPU proc bodies to Pascal with their literal
  prefixes as string literals (MONSTRA WSTEP lifts statement for
  statement; PRINTER.TPU round-trips byte-perfect (source
  touched to the recorded mtime); standalone path splits
  literals and groups vars;
  SMIERC v1 proves TPU blocks convert with existing rows given
  EXE-equivalent context; MONSTRAM proves the converse on EXE
  input - identical MONSTRA bytes stay OBJ/asm when the
  main-anchored var model is empty, so the TPU path must
  synthesize that context from TPU ground truth).
- Place plik (PRZEDM Text, unreferenced) in linked DS from TPU ground
  truth (D3 keeps Text, yet code-pinned PRZEDM leaves no 256-byte
  span); SMIERC ships only via general dead-proc conversion.
- Recover orig body line breaks from TPU line info so clean TPU
  variants match full-file sizes ($D- line_count record = end.
  line, reproduced by padding (PRINTER); per-line lengths for
  $D+ units open; MONSTRA 4 mtime-volatile bytes with 0
  elsewhere; SWIAT +112 and PRZEDM +800 from formatting).

## Future work (parked)

- Handle TP 5.5 inputs (separate toolchain, separate System layout).

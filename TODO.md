# Pascal Decompiler - TODO

Only actions may be placed or remain here.
History should be moved to: `docs/analysis-log.md`.
Behavior should be documented in: `docs/implemented-features.md`.

## Remaining work

### 1. OTCHLAN link identity

- Converge the main-procedure and unit renderers into one path
  (`TPDECOMP_MAIN_PROCS_AS_UNITS`; baseline and plan in
  `docs/analysis-log.md` 2026-10-25): factor the per-span conversion
  out of `reconstruct_linked_unit`, give main procedures the frame
  model and the soft-abort retry, then retire the main-only rows one
  by one against the per-segment metrics.
- Convert the unspliced pre-entry shells that own raw 0A84 sites
  (PREFIX_1E/1F/22/23/26 shells, and the five
  body-chunk sites near lines 8422-8849): their frames are not
  modeled yet, so the unit rows never run there. Blocked on the
  item above.
- Convert OTCHLAN 13E0 (run owned elsewhere), and BOMBKI 073C
  (run owned elsewhere) and 36F4 (dualmov direction-bit moves
  plus the cost gate).
- Retire the remaining main-only rows as each procedure moves.
- Feed the frame partition from parse-level evidence, not
  conversions: parking the threaded Copy rows un-converts
  all of PREFIX_04 (its decls vanish with the chain
  evidence), dragging 8 innocent conversions to BASM. The
  farray/temp arms match bytes whether or not their chain
  converts; harvest that evidence for the partition so
  parks stay surgical.
- Finish the `str_insert` (0A84h bounded-copy) family: 4 sites
  left (0 in 0D57, 4 in main PREFIX_26; was 5 after the
  PREFIX_03 pair and the 0346 D rows converted, back to 9
  with the parks, to 8 with the loop-top un-park, to 5
  with the threaded/farray un-park, to 4 with the E
  landing). Next: the
  7728 Copy-computed row waits on temp naming
  ([bp-100h]) and computed-operand rows; the three const
  pockets wait on C6xx mid-record pool naming (mainpool open
  work, none of 0xC6DC/0xC6E1/0xC6E8 in any dead pool);
  probes
  immfirst_probe.py, addadj_probe.py,
  tablesrc_probe.py for the index and source spellings in
  `str_table_arm`, `sweep_table_uses` and `lea_str_assign`;
  codegenidx_probe.py pins codegen's 8B F8 / 8B F7 / long-imm
  81 C7 forms, which the matchers already accept).
  - 0D57:P0C13/P0FC7 converted: the stride-104 table at 0x167A
    declares as the 1-based `array[1..30] of T16E2` (string
    element anchored capacity-None by the source-first copy
    arm, sized 100 by contiguity against the folded word/byte
    consumers; shifted tile preferred over the code-address
    tile inside G15DA; `83 BE` disp16 small-const bound added
    to both bound sweeps). Sites render
    `L548/L1042 := G16E2[L262/L1578].F0000`.
  - Main PREFIX_04/09 sites read folded frame-array elements
    (`lea di, [bp+di-D]`): converted via a frame-array source
    arm in `lea_str_assign` plus row rendering (matcher
    `frame_array_arm`, probe farraydst_probe.py; converts the
    PREFIX_04 `L332 := L65E[L2]` site, 26 -> 25 main sites).
  - The chain tails and unshaped sites wait on the near-shell
    frame partitions and their destination capacities; plain
    pairs convert once their frame-temp sources evidence
    strings (vision vision_srctemps.md): sweep_string_op_depths
    now notes `lea` depths pushed as bounded-copy sources,
    Delete dests and Copy sources, naming L256 (PREFIX_23)
    and L2816 (PREFIX_26). Converts `G46D0[45].F0006 := L256`
    and `G00DC := L2816` (20 -> 18 main sites).
  - PREFIX_04 659/717 twins converted (vision
    vision_chainthreaded.md, probes T1-T4 in
    probes/py/threadcopy_probe.py): a `str_copy`-opened chain
    with a Copy result threaded through a bare append; the
    temp geometry spells Concat like a threaded char operand.
    The Copy takes a scaled frame-array source (`_indexed_
    length_arg`, `str_expr_def` farray arm) with the count
    read at the element's own length byte. Converts
    `G1270[L1].F0000 := Concat(G1270[L1].F0000, Copy(L692[L3],
    3, Length(L692[L3])))` and the `L65E[L2]` twin (17 -> 15
    main sites). Parked 2026-10-30 over the temp geometry,
    un-parked the same day: the operand temp sits deeper
    than the accumulator, which is the Concat lowering
    (probe T6; plus mirrors the slots, probe T4), and
    twin-sequential probes (T22) reuse both slots exactly
    like the game. One-expression (T24/T25) and named-local
    (N1-N3) spellings probed and rejected on bytes/order.
  - PREFIX_04 576 converted (vision
    vision_chainfarraytail.md, probes F1-F4 in
    probes/py/farraytail_probe.py): a plain Copy chain
    closing into a scaled frame-array element - the
    `str_expr_tail` farray arm (element address plus
    `push ss ; push di`) with the element capacity (stride
    minus one) as maxlen. Converts
    `L692[L4] := Copy(L332, 1, L3 - 1)` (15 -> 14 main
    sites). Parked 2026-10-30 with the threaded rows,
    un-parked the same day: the vision hypothesizes exactly
    this source, F1-F5 pin the shape, and the link gate
    proves the recompiled bytes match (the slot is TPC's
    allocation detail, not a spelling axis).
  - PREFIX_09 4-site append-chain cluster converted (vision
    vision_strtablechain.md for the reads, vision
    vision_strtablefill.md for the fill; probes W1-W5 in
    probes/py/strtable_probe.py, F1-F6 in
    probes/py/strtablefill_probe.py): the four shells read
    a runtime-filled word table through `Str(Integer(
    W[I]), D)` (explicit cast - with a Word decl only the
    cast regenerates the `cdq` sign extend), then append
    the temp between table elements and a literal. The
    fill (`for I := 1 to 700 do W[I] := I`) evidences the
    `array[0..700] of Word` decl: pre-entry procedure
    spans now scope the table sweep, the `81 7E`/`83 BE`
    deep-frame bound arms size the fill and the 5-bound
    string loop, a counted self-fill store names a folded
    base (other stores stay out, so the G3048 pointer
    table keeps unanimity), same-stride anchors inside one
    stride window decline (record fields and junk can
    neither carve nor veto), and the pre-entry bridge
    names declaring bundle tables bare for main rows.
    Converts the four `Str(Integer(G3F82[L80]), L10);` and
    `L60 := ... + L10 + ...` chains (14 -> 10 main
    sites). The indexed Str row matches from the index
    setup (the row regenerates it; matching at the load
    doubles it per site), and the table sweep is tiered
    (pre-entry nominates only, never vetoes), restoring
    the 0x457B string table; folded into the converting
    commit, main ledger back at 9 diffs.
  - PREFIX_1F loop-top chain converted (vision
    vision_chainlooptop.md, probes R1/R2 in
    probes/py/looptop_probe.py): the chain row admits a
    loop-back edge landing on the chain's first byte, like a
    then-entry. Converts `L512 := Copy(A0, Length(A0), 1)`
    (18 -> 17 main sites). Un-parked 2026-10-30 via the
    bound-temp for-row (les-bound plus far past-test/tail
    in attempt_for_byte, probes R33-R35): the trim drops
    L515/Pad1 and the chain keeps -0x302 at 0 link diffs.
  - PREFIX_03 function shell converted (vision
    vision_funcshell.md, probes F1-F5 in
    probes/py/funcshell_probe.py): whole-shell conversion
    now takes scalar function shells (`function ...: Boolean`
    / `: Word`), with the result type riding the shell tuple
    into the `function` header; TPC regenerates the teardown
    reload from the header while result stores pool as BASM.
    F1 reproduces the 0399 frame byte for byte (`sub sp,
    21Ah`, value-temp copy to [bp-102h], result word above it,
    hidden Copy level at the frame bottom, `ret 4`). Converts
    both `L280 := Copy(...)` tails (10 -> 8 main sites). The
    converted `TPD0D57.P6710(L280)` call moves the
    segment-base alias from 65FA to 6710 (least-referenced
    entry; callers rewrite to the alias).
  - The 3 main-body sites (8787, 8812, 8835) name the record
    pool ahead of the main code (vision vision_mainpool.md):
    all 59 main-block `mov di, imm ; push cs` namers point at
    0xC6DC-0xC925, none at the head table, while probes
    CI1-CI8 so far emit only head pooling on stock 7.0/7.01.
    Open work: perturb the untested axes (surrounding context,
    declaration forms) until a compilable spelling emits a
    pool reference.
  - PREFIX_1E area-code lookup converted (vision
    vision_1eareacode.md): the capacity sweeps now note every
    bounded-copy maxlen (lea_str_assign / str_expr_tail /
    str_num_call mov dests, mirroring sweep_frame_caps),
    carving G02E2/G02E6/G02EA/G02F2 string[3] plus the
    100-cap shrinks of G0142/G01B0. Converts `G02E2 :=
    TPDLOW.Low.K0000[G02FA]`, `G02E6 := ...
    K002E[G02FC]`, `G02F2 := ... K005B[G0300]`,
    `G02EA := Str(G02F6)`, the `G01B0 := G02E2 + G02E6 +
    G02EA + G02F2 + ';'` mega-chain (plain-copy definer),
    and `G0142 := Copy(A0, L2844 + 1, Length(A0))`.
  - The 0346 alias table carves as 1-based `array[1..20] of
    T0346` (string[10] at +0, string[100] at +11, stride 112;
    vision vision_shellassign.md, probes D8-D13 in
    probes/py/shellassign_probe.py): pre-entry shells wrap
    the bounded field assigns with shell-private counters,
    so the record sweep takes shell anchors only from
    explicit-base call tails (str_insert dests,
    whole-element Writes), never from scaled reads or
    absolute touches; a use's own loop bound wins for its
    counter over the per-counter maximum; the factor-1
    whole-element cap loses to a measured field cap in the
    same cell; and a 0-based carve straddled by an
    evidenced scalar (G027C) refolds to base + stride with
    lower bound 1 (fold_straddled_records). Converts ten
    `G0346[...]` D rows (reads, field assigns, a Copy tail;
    8 -> 5 main sites). Shell counted-loop headers fuse to
    `until`, exposing four entry gotos (91 -> 95).
    Raw bundle 0A84 census 25 -> 20 (3 body sites stay raw).
  - PREFIX_22 E site converted (vision
    vision_chainargmixed.md, probes M1-M8 in
    probes/py/chainargmixed_probe.py, V1-V4 in
    probes/py/varstrrelax_probe.py, C1-C4 in
    probes/py/copytailmax_probe.py): the P5EBF call takes
    two threaded concat temps plus three plain pushes
    (ret 20 covers all five args), so the mixed chain-arg
    row converts it and banks ws=2, and the E chain lands
    as `L74 := 'txkarcz' + L74`. A3 takes the sized G0142
    into an open var slot, which only `{$V-}` compiles:
    _param_arg_text records the relaxation and the program
    carries the directive (evidence-driven, BOMBKI
    unaffected; the directive changes no bytes). Bonus:
    five more P5EBF plain sites convert via the relaxed
    rule, and the Val census grows 10 -> 11 (PREFIX_22
    Val(L74, L2, G02F8)). 5 -> 4 main sites.
- Stop linking the extracted System (TPD1BAE), then demote it. Source
  cannot name a System helper (`probes/py/sysname_probe.py`), so
  every raw `call TPDR1BAE + off` site in the source bundle
  must become the Pascal statements TPC lowers to them; the stock
  System already comes out byte-identical to the game's. Census
  by helper in `docs/analysis-log.md` (2026-10-28): str_insert 28,
  str_eq 23, int_to_real 19, str_append 28, real_trunc 17,
  text_write_str 21, str_of_long 19, text_readln 17, str_copy_fn 11,
  real_mul 11, text_writeln 15, str_copy 13, text_read_str 12,
  real_div 11, random_limit 4, text_write_long 8, str_of_char 4,
  text_write_char 5, str_delete 3, val_core 4, text_read_int 4,
  ?0530 3, upcase 2, halt 1, plus singletons (?04ED, ?0898,
  ?10E6, file_assign, text_write_close, one extra file_open_reset)
  (324 total: main 235, 0D57 48, 13ED 29, 17C6 12, 0CFB 0;
  io_check 34, counted after its opener). The four
  file helpers leave the census
  except three unchecked `{$I-}` opens. Three structural blockers
  own most sites: the var model declaring strings with byte
  references inside them as byte cells
  (`probes/py/strelem_probe.py`: element spellings are
  byte-neutral), compiler query temps feeding statement sources,
  and sized `var string` actuals (a sized element cannot satisfy
  an open `var string` slot; probe varstr_probe.py). The
  main's folded ds:1229 string table now declares at 0x1270
  (`array[1..5]`) and converts its prefix rows; only its main-body
  chunk uses wait for the body route.
- Heuristic: in a chain of < <= > >= comparisons or-ed or and-ed, sort them
  so that the > >= are grouped first and < <= are grouped last, assuming
  the same left-hand argument, e.g. instead of (current)
```
  if (A0 < A1 * 0.01) and (A0 > 0) then A2 := 'muska ';
  if (A0 < A1 * 0.02) and (A0 >= A1 * 0.01) then A2 := 'zahacza o ';
```
  emit
```
  if (A0 > 0) and (A0 < A1 * 0.01) then A2 := 'muska ';
  if (A0 >= A1 * 0.01) and (A0 < A1 * 0.02) then A2 := 'zahacza o ';
```
  (common order for sequential comparisons: low-to-high)
- Add a `slow` ratchet test: per-segment size delta and masked diffs
  may only go down.
- Finish the `str_eq` (0B5Bh) family: 23 sites left (6 in
  0D57, 17 in main PREFIX_03/07/08/22/23/24/25/26 shells).
  Unit sites and their owners:
  - P22FD: pair commits a goto-tail the forward-goto fixup
    strands (target 0x2393 never converts). Blocked on loop
    machinery (section 2: the jne-target body is a loop-back
    test; a plain-cond fallback was tried and reverted for
    inverting semantics).
  - P4468 x2: call-result operand with no temp assignback.
    Proven dead end (probe callcmp_probe.py).
  - P5C57/P5EBF: global at 0x2F3A modeled as a byte gap.
    Blocked on the var model (string claim with byte
    references inside; strelem Probe family).
  - P6877: char materialized into a temp, then compared.
    Blocked on the call-result-operand threading rule.
  - Main sites ride unspliced shells or need the main-side
    chain rows (section 2).
- Close the whole-image diff and gate on raw equality.

### 2. Source coverage

- Retire main-only `_plain_spans` rows as procedures move to the
  unit renderer (str_eq hoisting, numeric/LongInt ifs, record
  hoisting already exist unit-side).
- Implement the converted-lines report.
- Implement unit-gotoif machinery, a byte kind for byte chains, and
  computed-compare support to convert loops escaping their outers
  (unblocks the P22FD pair and the repeat-guard sites).
- Add a caller-locals row for Boolean call-condition bodies whose
  transfers pass the join.
- Add a caller-side near-call row for unit-side params, 2+-push sites
  and ret-N callers.
- Convert the remaining 4CBD TextColor sites.
- Implement main-decoder call-with-arguments rendering.

### 3. Polish

- Convert the remaining near-jump sites to `jmp near ptr`. Blocker:
  the BOMBKI main has ~3 lines of Error 124 headroom and each site
  costs ~1; recalibrate the body cap from
  `probes/py/costplabel_probe.py` or free room first.
- Find a fold for the fused je-over single heads (BOMBKI 73CAh class)
  that preserves the string-cond body diff.
- Find a guard-polarity-preserving spelling for the 872Eh compound-if
  guards.
- Replace the dead-statement literal pooling (`if False then
  Write(...)`) with a spelling closer to the original source, if one
  exists.

## Future work (parked)

- Implement full TP 5.5 support: synthetic var section, OMF bundle with
  linkable far calls, and statement conversion.
- Add TPC 5.5 probes for every codegen shape used.
- Add TP 6.0 (TPU9), TPP/TPW, and further format support with version
  detection, dialect profiles, and probe sets.

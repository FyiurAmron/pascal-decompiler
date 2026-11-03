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
- Convert BOMBKI 36F4: parked (span cost gap is unit
  arithmetic/read/call coverage; W1 in
  probes/py/numifcopy_probe.py pins the site lowerings
  and the dualmov/if sites already convert unit-side).
  Reopen with the three sub-rows.
- Retire the remaining main-only rows as each procedure moves.
- Feed the frame partition from parse-level evidence, not
  conversions: the farray/temp arms match bytes whether or not
  their chain converts, so harvest that evidence for the
  partition and parks stay surgical.
- Stop linking the extracted System (TPD1BAE), then demote it:
  convert every raw `call TPDR1BAE + off` site into the Pascal
  statements TPC lowers to them (Source cannot name a System
  helper; `probes/py/sysname_probe.py`). Census by helper in
  `docs/analysis-log.md` (2026-10-28): str_insert 28,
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
  an open `var string` slot; probe varstr_probe.py). Route the
  0x1270 table's main-body chunk uses through the body route.
- Finish the `str_eq` (0B5Bh) family: 3 sites left (1 in
  0D57, 2 in the main PREFIX_07 shell).
  Unit sites and their owners:
  - P22FD: parked (agent found no reproducing source
    form), stays BASM. 19 spellings probed in
    probes/py/whileand_probe.py (loops, gotos, polarities,
    rungs, bodies, contexts, directives, both toolchains);
    none reproduces the 0x2369 entry jump plus C1 jne+jmp
    shape, so no row was written and the pair's goto-tail
    stays dropped. Reopen when a reproducing spelling is
    found.
  - PREFIX_07 746/765: parked (shape proven, placement
    absent from the main layout), stays BASM. T2 in
    probes/py/strdstable_probe.py reproduces the site
    bytes plus the ds:0..47 image under both toolchains
    (`TABLE: array[1..23] of string[1]` typed const at
    ds:2, for-to loop, byte counter, Val tail); the main
    layout starts user data at ds:0050h, so no declaration
    places TABLE at ds:2 and no row was written. Reopen
    when main-const layout lands.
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
  (unblocks the repeat-guard sites; P22FD stays parked, see above).
- Add a caller-locals row for Boolean call-condition bodies whose
  transfers pass the join.
- Add a caller-side near-call row for unit-side params, 2+-push sites
  and ret-N callers.
- Convert the remaining 4CBD TextColor sites.
- Implement main-decoder call-with-arguments rendering.

### 3. DIGIWARR (286 codegen) follow-ups

- Every DIGIWARR linked unit is byte-perfect (content
  and relocs): main, TPD0BB0, TPD174C, TPD19FF, TPD1A2A,
  TPD1A34, _TPD1A11, both TPUs (Input-carried ds fixups
  for OBJ units without a low unit; demoted-write
  ownership drops 0BB0's filler over DosError; P27F9's
  interrupt DS reload dropped with the shell; P05B9's 4th
  param proven by the original `leave; ret 8`; P0A7C's
  Assign mistarget fixed by the stock-corroborated 37-byte
  file_assign fingerprint). Convert every raw
  `call TPDR1A34 + off` site (test_kept_system_refs_ratchet
  pins the never-grow baseline, 339 total; helper census in
  docs/analysis-log.md 2026-11-03). Next: the
  string-helper rows. Dormant
  divergence notes kept: 1A34's text_write_str/long
  diverge from stock past their 16-byte prefixes, and its
  str_*/random_limit copies are stock-identical for 48
  bytes (no fingerprint can tell them from System's -
  needs a segment gate if a row ever fires on them; none
  fires today). TPD174C decodes
  fully (35/35); TPD0C6B still ships as TPU with 142/146
  spans converting (tiling exact; 1C1A fails the emit
  gate, 4BA1/7FEB/875C the shapes gate). TPD0176's 2
  recover failures are
  diagnosed (recon 2026-11-02, see analysis log): G+
  procs 357A/6EF7 (ret 12) decline on a 4-byte dead-param
  hole [+8,+12) whose call sites (far, far, push-imm8,
  push-bp - the bp is a static link) never parse, so no
  caller cover exists. Synthesized unanimous shapes prove
  the path: recovery, conversion, census 96/96.
- Teach the plain/splice conversion gates the {$G+} frame
  spellings (`enter N,0` heads, `leave` tails) so G+ spans
  convert to Pascal statements like G- spans; today they
  decline at the exact-frame gates and stay BASM (the main
  file already emits the recovered `{$G+}`, so regenerated
  frames would match).
- Spell 286 BASM forms (`enter`/`leave`/`push imm`/`imul
  imm`) as instructions instead of `db` data when the emitted
  file carries `{$G+}` (probe GBP in
  `probes/py/gplusframe_probe.py`: accepted byte-identically
  under the directive, Error 159 without).
- Convert 0C6B's 4 remaining spans (1C1A emit gate,
  4BA1/7FEB/875C shapes gate), then re-check the TPU init
  gate.
- Gate parked-entry function sharpening on a result-using
  call site (P9833's 7-pointer guess sharpens today with
  no call evidence; procedures already need hot_cross).

### 4. Polish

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

### 5. BOMBKI 100% Pascal (bombki-perfect branch)

- Main-body exit gotos: route body-end `jne`-over-`jmp` string
  sites around the cross-unit claim into the dispatch-goto
  form (the tail rewrites them to `Exit`; negative Error-124
  cost). Needs the goto-suffix boundary on the body envelope.
- Main-body word copies: wire the proven copy shape to a main
  caller (the 36F4 note records the shape; ~12 sites).
- Main-body fused `je`-over dispatch heads (73CAh class, ~30
  sites): accept the over form in the main `consider()` path
  with exit-tolerant bodies (leaving jumps only to the body
  end); the nested-walk misnesting from 2026-10-18 stays the
  risk to re-prove.
- Main-body arithmetic/long-if/byte leftovers and the mid-body
  E9 inversion folds (no new Pascal labels: each costs ~10.6
  true units against ~180 units of measured headroom).
- Pre-entry leftovers: 36F4 span (parked, needs unit-side
  arithmetic/read/call coverage), targeted gotos, shortenable
  E9 sites (need a `goto`-emits-E9 probe verdict first).

## Future work (parked)

- Implement full TP 5.5 support: synthetic var section, OMF bundle with
  linkable far calls, and statement conversion.
- Add TPC 5.5 probes for every codegen shape used.
- Add TP 6.0 (TPU9), TPP/TPW, and further format support with version
  detection, dialect profiles, and probe sets.

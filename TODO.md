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
  conversions: the farray/temp arms match bytes whether or not
  their chain converts, so harvest that evidence for the
  partition and parks stay surgical.
- Finish the `str_insert` (0A84h bounded-copy) family: 3 sites
  left (0 in 0D57, 3 const pockets in main). The pockets wait
  on C6xx mid-record pool naming (mainpool open work, none of
  0xC6DC/0xC6E1/0xC6E8 in any dead pool).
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
    test).
  - P4468 x2: call-result operand with no temp assignback
    (probe callcmp_probe.py).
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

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
- Convert the 0A84 copy-core assignments that have no plain
  frame/global pair (near-shell bodies whose frames are not modeled
  yet; 0D57:P5A97's `Copy(A1, L516, Length(A0))` also waits on
  converting the enclosing byte-limit `for`, whose 2-byte limit
  temp TPC must reserve before the string temp or the frame loses
  two bytes).
- Convert the frame array P47F5 call once a capacity-typed `var
  string` parameter has a declaration spelling (a named type shared
  by the array element and the parameter; probe varstr_probe.py
  VS5/VS7).
- Convert OTCHLAN 013A (a chain temp the original placed one level
  deeper), 0399 (the scan converts it, the splice cost still
  declines), 13E0 (run owned elsewhere), and BOMBKI 073C/36F4.
- Retire the remaining main-only rows as each procedure moves.
- Finish the `str_insert` (0A84h bounded-copy) family: 41 sites
  left (the pre-entry shell now owns 3 of the former 44). `Copy` chains read
  folded table elements
  (`L514 := Copy(G1270[L257].F0000, 1, 4)`), and `lea`/`les`
  arms render frame, global and far-parameter pairs
  (`A2 := A1`, `A0 := A1`, `A1 := A0`). The chain tails and
  8 unshaped sites wait on the near-shell frame partitions and
  their destination capacities; the plain pairs are
  frame->global, frame->ptr, 2 main-body literal->global (the
  literal pool lives in the body), and 1 frame->frame
  array-element copy (`L332 := L65E[L2]`).
- Stop linking the extracted System (TPD1BAE), then demote it. Source
  cannot name a System helper (`probes/py/sysname_probe.py`), so
  every raw `call TPDR1BAE + off` site in the source bundle
  (OTCHLAN main 217 of 368 across the four source units) must
  become the Pascal statements TPC lowers to them; the stock
  System already comes out byte-identical to the game's. Census
  by helper in `docs/analysis-log.md` (2026-10-27): str_insert 41,
  str_eq 39, int_to_real 31, str_append 29, real_trunc 27,
  text_write_str 21, str_of_long 19, text_readln 17, str_copy_fn 16,
  real_mul 16, text_writeln 15, str_copy 14, text_read_str 12,
  real_div 12, random_limit 11, text_write_long 8, str_of_char 7,
  text_write_char 5, str_delete 4, val_core 4, text_read_int 4,
  ?0530 3, upcase 2, halt 1, plus singletons (?04ED, ?0898,
  ?10E6, file_assign, file_open_reset, text_write_close)
  (368 total: main 217, 0D57 61, 13ED 67, 17C6 23, 0CFB 0;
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
- Add reversed two-call probes (`Random(20)+Random(10)` must keep
  byte order) before trusting the two-call render order.
- Convert the Q01/Q04 fed-numerator forms (`Trunc(...)` with a
  Random-fed numerator) and the `L2 := Random(A0)` depth-2 frame
  store.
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
- Close the whole-image diff and gate on raw equality.

### 2. Source coverage

- Implement `str_eq`-family hoisting in `_plain_spans`.
- Implement the 30E2 Insert row.
- Implement 016E carving and byte pairs.
- Implement global word-carve rows for 016E, 55D9 and 5DDE.
- Add a caller-locals row for Boolean call-condition bodies whose
  transfers pass the join.
- Add a caller-side near-call row for unit-side params, 2+-push sites
  and ret-N callers.
- Find a reproducing source form for threaded dests without a pushed
  src (5DDE).
- Convert the remaining 4CBD TextColor sites.
- Implement main-decoder call-with-arguments rendering.
- Implement the converted-lines report.
- Implement the plain-piece record/hoist machinery.
- Convert the plain-piece numeric/LongInt if sites.
- Implement unit-gotoif machinery, a byte kind for byte chains, and
  computed-compare support to convert loops escaping their outers.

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

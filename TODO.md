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
  by one against the per-segment metrics. Done: convert_span shared,
  run pooling, ratchet, the route is the default, whole near shells
  (BOMBKI 17/19, OTCHLAN 34/39 main procedures), `--only-main` emits
  the bundle's main file, the main-only rows the bundle no longer
  reached are deleted. Next: OTCHLAN 013A (a chain temp the original
  placed one level deeper), 0399 (no native shape), 288C/A803 (unit
  emit), 13E0 (run owned elsewhere), BOMBKI 073C/36F4; then the
  remaining main-only rows go as each procedure moves.
- Refresh the stale OTCHLAN slow pins (failing since before 3c5cabb;
  list in `docs/analysis-log.md` 2026-10-25): each needs a look at
  whether the render is right before its pin moves.
- Stop linking the extracted System (TPD1BAE), then demote it. Source
  cannot name a System helper (`probes/py/sysname_probe.py`), so the
  ~2070 raw `call TPDR1BAE + off` sites must all become the Pascal
  statements TPC lowers to them; the stock System already comes out
  byte-identical to the game's. Census by helper in
  `docs/analysis-log.md` (2026-10-24): io_check, str_eq, str_insert
  and the Write/ReadLn helpers dominate. Two structural blockers own
  most sites: main pieces declare no frame locals (~740 sites), and
  the var model declares strings with byte references inside them as
  byte cells (`probes/py/strelem_probe.py`: element spellings are
  byte-neutral).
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

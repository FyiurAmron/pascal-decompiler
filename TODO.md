# Pascal Decompiler - TODO

Only actions may be placed or remain here.
History should be moved to: `docs/analysis-log.md`.
Behavior should be documented in: `docs/implemented-features.md`.

## Remaining work

### 1. OTCHLAN link identity

- Render local-counter `for I := 1 to Length(S) do` loops in units (the
  limit is an undeclared compiler temp; `probes/py/forlocal_probe.py`):
  fixes the TPD0D57 temp depths at 05A7h and 2749h.
- Match the original segment order (the link places TPD17C6 before
  TPD0D57/TPD13ED) and the System segment (1CDDh, 4832 bytes extra).
- Match the game's System link subset so StrEqual/StackCheck land at
  0B5Bh/0530h, and pull System block 44 (UpCase).
- Rebase `Crt1` and the init-section far-call entries to the original
  paragraphs.
- Verify reloc-masked unit equality for 0D57, 13ED and 17C6, then
  unpark them.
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

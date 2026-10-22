# Pascal Decompiler - TODO

Actions only. History: docs/analysis-log.md. Behavior: docs/implemented-features.md.

## Remaining work

### 1. Unpark the demand units

- Blocks 19/33/34 now link through the Eof and Real truncation rows;
  block 44 (UpCase) remains for the whole-image System subset.
- Unpark the demand units: 13ED compiles now (its host edge rides the
  implementation section, probe hostcycle_probe.py); give 0D57/17C6 the
  same treatment - their remaining park reason is "absolute data view",
  the unnamed part of the shared data record.
- Declare the data-only unit TPD1CDD (224 bytes of tables, currently an
  empty stub) with typed constants so its segment comes from the source.
- Match the System link subset (item 3), then verify reloc-masked unit
  equality for the source-emitted 0D57, 13ED and 17C6.
- Shrink the linked unit frames to the original sizes (the string
  operations still reserve extra 256-byte temps) and land the Crt1
  call offsets on the original's 0263h/02A8h.

### 2. Stabilize source coverage

#### 2a. Hoisting and short strings

- Implement `str_eq`-family hoisting in `_plain_spans`.
- Admit anchored short-string records in the named pre-entry gaps
  (`00B1`/`013A`/`0399`/`13E0`/`899E`).

#### 2b. Carve and Insert

- Implement the 30E2 Insert row.
- Implement 016E carving and byte pairs.
- Implement global word-carve rows for `016E`, `55D9`, and `5DDE`.

#### 2c. Calls and dataflow

- Add a caller-locals row for Boolean call-condition bodies whose transfers
  pass the join.
- Add a caller-side near-call row for unit-side params, 2+-push sites, and
  ret-N callers.
- Find a reproducing source form for threaded dests without pushed src (5DDE).

#### 2d. Main-span coverage

- Implement 4CBD sized-frame support and convert its 44 TextColor sites.
- Implement main-decoder call-with-arguments rendering.
- Implement the converted-lines report.

#### 2e. Statement patterns

- Implement the plain-piece record/hoist machinery.
- Convert the plain-piece numeric/LongInt if sites.
- Implement unit-gotoif machinery, a byte kind for byte chains, and
  computed-compare support to convert loops escaping their outers.

### 3. OTCHLAN link identity

- Rebase `Crt1` and the init-section far-call entries to the original
  paragraphs.
- Match the game's System link subset so StrEqual/StackCheck land at
  0B5Bh/0530h.
- Remove the remaining two-byte helper-call offsets.
- Close the whole-image diff and gate on raw equality.

### 4. Polish and future work

- Convert the remaining near-jump sites to `jmp near ptr` (`745Ch`, 14+3
  OTCHLAN, 10 BOMBKI body sites, `501Ah` shared targets, OTCHLAN `053F/Exx`
  groups).
- Find a fold for the fused je-over single heads (BOMBKI 73CAh class) that
  preserves the string-cond body diff.
- Find a guard-polarity-preserving spelling for the `872Eh` compound-if
  guards.
- Implement full TP 5.5 support: synthetic var section, OMF bundle with
  linkable far calls, and statement conversion.
- Add TPC 5.5 probes for every codegen shape used.
- Add TP 6.0 (TPU9), TPP/TPW, and further format support with version
  detection, dialect profiles, and probe sets.

# Pascal Decompiler - TODO

Only actions may be placed or remain here.
History should be moved to: docs/analysis-log.md.
Behavior should be documented in: docs/implemented-features.md.

## Remaining work

### 1. Unpark the demand units

- Declare the shared host's gap bytes (`ds:031Ch..0C06h`, 8EAh) by
  owner, not by a blanket rule: the host declares what no other
  unit declares, and leaves what a guest declares to that guest.
- Drop the guests' duplicated cells (13ED declares 0x24Ch bytes the
  host's record already covers).
- Recover the game's Crt var block (0x24Eh bytes against the stock
  7.01 Crt's 0x14h).
- Fix the host record's remaining string-capacity misalignments
  (each one shifts every cell behind it).
- Size the main's `ds:0052h` filler to the layout (3Ch), not to
  the original's offset space (72h).
- Shrink the unit frames to the original sizes.
- Keep the hoisted literal a record in the string-chain lowering.
- Declare the data-only unit TPD1CDD with typed constants.
- Declare the data-segment tail the rebuild omits.
- Match the System link subset (item 3), then verify reloc-masked unit
  equality for the source-emitted 0D57, 13ED and 17C6.
- Pull the System block 44 (UpCase) for the whole-image subset.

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

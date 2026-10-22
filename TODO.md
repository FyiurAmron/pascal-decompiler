# Pascal Decompiler - TODO

Only actions may be placed or remain here.
History should be moved to: docs/analysis-log.md.
Behavior should be documented in: docs/implemented-features.md.

## Remaining work

### 1. Unpark the demand units

- Alias the shared host's first cells (G00C4/G00C6) to
  System.RandSeed in the default model, like the per-owner model
  does, instead of declaring them as storage at the record base.
  Pair the trim with `_system_aliases` and `_clip_var_carve` in
  one change; the trim alone changed BOMBKI's emitted unit set.
- Fix the host record's remaining string-capacity misalignments
  (63 of the host's 72 ds references now match; the rest are off
  by -4h..-2h, each shifting every cell behind it).
- Give the Crt unit the original's last data block and drop
  13ED's copy of it: 13ED currently declares the tail at
  5902h/5A02h (24Ch, its whole var block), while the stock 7.01
  Crt carries only 14h; the original's 5902h block is 24Eh.
- Drop 13ED's 24Ch block (its cells are the linked System's
  interface block: Input/Output at 5902h/5A02h) and size the
  program block to 38h - the two measured pieces of the 220h
  overshoot.
- Attribute the Crt block's measured +218h shift (the rebuild puts
  it at 5B06h against 58EEh) between the 13ED block (24Ch) and
  the program block (72h declared against 38h measured).
- Size the main's `ds:0052h` filler from a measurement of the
  original program block, not from the synthetic 52h base: it
  declares 72h today, while the original's tail between the
  host's cells and the 5902h block is 4Ch and also holds the
  Crt's 14h.
- Shrink the unit frames to the original sizes.
- Keep the hoisted literal a record in the string-chain lowering.
- Drop the phantom TPD1CDD unit (its OBJ links the data head as
  code) once the code paragraphs can be re-based; TPDLOW already
  supplies those bytes as typed constants.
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

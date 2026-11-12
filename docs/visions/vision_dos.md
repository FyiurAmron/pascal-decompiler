# Vision: DOS.TPU interface types (0x50 records and slot tags)

DOS.TPU's interface declares 11 types (hash objects of type `0x50`):
6 strings/arrays (`ComStr`, `PathStr`, `DirStr`, `NameStr`,
`ExtStr`, `TextBuf`) and 5 records (`Registers`, `DateTime`,
`SearchRec`, `FileRec`, `TextRec`). 16 of 33 proc sigs decline
to bare decls today because their params/results reference
these types through per-TPU slot tags.

## Structural claims

1. A type record opens with a self-pointer u16, then a
   scope-link u16 (the owning unit's `0x53` record offset:
   `e9` for Dos, and the value moves with unit layout in
   fresh compiles), then a kind word: `02 00` record,
   `0c 02` string[N], `0c 00` array. Record size sits at
   +6, string maxlen and array bounds at +24/+26.
2. Record fields start at +28 as `51 len name 08 off-lo
   off-hi ...` chains carrying each field's offset, a
   back-pointer to the type, and a (tag, scope-link) type
   ref. Anonymous array/string field types embed their
   descriptor inline in the field record.
3. A sig param/result slot is the referenced type's
   self-pointer scoped to the own unit: `02a2` names
   PathStr, `035a` Registers, and so on for all 16 bare
   sigs. Predefined tags scope to System (`fc` in $D-;
   the old `fc`/`fe` "want" byte is System's record
   offset shifting by 2 under $D+).
4. Two more predefined sig tags exist beside TAG_KINDS:
   `0x82` (untyped `var F` file params) and `0xBA` (open
   `string` params/results), both System-scoped.
5. Rebuild source is the plain interface: a `type` section
   with the 11 decls spelled from the records (string sizes,
   record fields in offset order, nested array bounds), full
   proc sigs with resolved type names, untyped `var F`
   params, and `string` where tag `0xBA` sits. TPC
   regenerates every pointer; only declaration content
   (names, order, bounds, grouping) must match.

## Allowed deviations

- The interface checksum word may differ (param-name
  lengths are absent from $D- records, probe tpucksum):
  the CRT-class 2-byte gap is the target, not full identity.
- Source line count 438 via the `end.`-line mechanism
  (same as CRT).
- Pointer-valued words inside type records are TPC's own;
  the vision claims content equality only.

## Open questions

- Do grouped fields (`AX,BX: Word`) share descriptors, or
  does each field carry its own? (Probe: grouped vs split.)
- Exact nested-array bound spellings for FileRec/TextRec
  private areas (read from bytes, confirm by rebuild diff).
- Whether `0x82` spells only as untyped `var` (probe).

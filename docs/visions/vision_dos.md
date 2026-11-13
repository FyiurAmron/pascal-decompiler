# Vision: DOS.TPU faithful-mixed rebuild

Status: LANDED with a 2-byte checksum gap (2026-11-13).
DOS.TPU holds no Pascal bodies (all 33 procs external
across 19 absorbed OBJ segments) but a rich interface:
17 consts, DosError, and 11 types referenced through
per-TPU slot tags. The tool emits the plain interface
plus 19 synthesized OBJs; the rebuild matches 6318/6320
bytes, differing only in the interface-checksum word
(0xEB-0xEC, param-name lengths, same class as CRT).

## Structural claims

1. A type record opens with a self-pointer u16, then a
   scope-link u16 (the owning unit's `0x53` record offset:
   `e9` for Dos, and the value moves with unit layout in
   fresh compiles), then a kind word: `0002` record,
   `020C` string[N], `000C` array, `0D08` pointer.
   Records are 40 bytes (`info` to next header); record
   size sits at +6, string maxlen at +16, array bounds
   low/high at +12/+16, element at +32, pointer target
   at +12, size 4.
2. Record fields start at +28 as `51 len name 08 off
   back self tag scope` chains stepping by SELF+2 (a
   zero SELF terminates; the last field omits the
   trailer). Anonymous array/string/pointer field types
   embed their descriptor inline at the tag position.
3. A sig param/result slot is the referenced type's
   self-pointer scoped to the own unit: `02a2` names
   PathStr, `035a` Registers, all 16 bare sigs resolve.
   Predefined tags scope to System (`fc` in $D-; the old
   `fc`/`fe` "want" byte is System's record offset).
4. Two more predefined sig tags exist beside TAG_KINDS:
   `0x82` (untyped `var F` file params) and `0xBA` (open
   `string` params/results), both System-scoped.
5. Variant records keep only the flat overlapping field
   chain: tag type and case labels leave no bytes (probe
   TYVAR: Integer/Byte/relabeled forms identical), so
   Registers rebuilds from a canonical `case Integer of`
   with arms split at offset runs. Field grouping is
   likewise free (grouped == split verdict).
6. Header word 0x2e bit1 marks $O+ units (probe
   tpuoflag; bit0 marks 8087 code, witnessed by MATH).
   DOS reads 2, so the rebuild carries `{$O+}`.
7. Each synthesized OBJ carries a DATA SEGDEF only when
   its own fixups target the DATA block; DOS absorbs
   exactly one 4-byte var block, referenced solely from
   block 16.
8. Rebuild source is the plain interface: a `type` section
   with the 11 decls in record order, full proc sigs with
   resolved type names, untyped `var F` params, and
   `string` where tag `0xBA` sits. TPC regenerates every
   pointer; only declaration content must match.

## Probe evidence

- `probes/py/tputype_probe.py` (green 7.0): string/array
  kinds and bounds, slot self-pointer rule, open-string
  and untyped/file/text tags, field-chain layout,
  grouping verdict, pointer descriptors named and
  embedded, variant tag/label bytes-freedom.
- `probes/py/tpuoflag_probe.py` (green 7.01 and 7.0):
  header word 0x2e reads 0 base, 2 under $O+, 1 with
  8087 code.

## The checksum gap (proven, not parked)

- Same class as CRT: P1..Pn placeholder names steer the
  checksum through lengths the $D- records omit. DOS
  pins diffs within {0xEB, 0xEC} until the user-owned
  policy fork (accept vs disclosed patch) resolves.

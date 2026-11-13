# Vision: OVERLAY.TPU faithful-mixed rebuild

Status: LANDED with a 2-byte checksum gap (2026-11-13).
OVERLAY.TPU holds seven external procs across two absorbed
OBJ segments plus one Pascal helper (entry 8); its
interface carries untyped and typed consts, a procedural
type, and a procedurally-typed var. The rebuild matches
3886/3888 bytes, differing only in the interface-checksum
word (0xEF-0xF0, param-name lengths, same class as CRT).

## Structural claims

1. OvrReadFunc is a procedural type (kind `0d06`, probe
   TYPROC): result (tag, scope) at +12, nargs at +16,
   then 5-byte params (tag, scope, passing) at +18.
   `function(P1: Word): Integer` rebuilds it.
2. Var type refs are (tag16, scope16) words; OvrReadBuf's
   slot names OvrReadFunc through the own-unit scope.
3. Typed consts (0x51, flags&1) spell individually in
   record order; values read sized from the block data.
   $D- strips implementation-only symbols (probe
   tpustrip), so the memberless 6-byte const block
   rebuilds from fixup-derived starts with invented
   checksum-free names (`C1_0: Word`, `C1_1: LongInt`).
4. Each OBJ absorbs its own DATA block in $L order:
   OVERLAY.OBJ an empty one (a zero-length SEGDEF still
   emits when fixups name it, probe FXEMPTY), OVEREMS.OBJ
   6 bytes. Own-ds_const fixups name consts with deltas
   riding on-disk (probe FXTCNZ: ro = on-disk + symbol).
5. System ds_const fixups take mid-symbol deltas too
   (segment words of far pointers: OvrDebugPtr+2).
6. System entry 2 is RunError (probe SERUNERR binds
   [2, 52]; 40000 compiles and -1 is Error 76, so the
   formal is Word). Entry 8 lifts to `RunError(209);`.

## Probe evidence

- `probes/py/tputype_probe.py` TYPROC (green 7.0):
  procedural kind/result/nargs/param layout incl.
  var-passing and multi-param packing.
- `probes/py/tpusysmap_probe.py` SERUNERR (green 7.01
  and 7.0): RunError binds entry 2, Word formal.
- `probes/py/tpufixup_probe.py` FXEMPTY/FXTCNZ (green
  7.01 and 7.0): empty DATA SEGDEF imports as an empty
  var block; EXTDEF const deltas add on-disk.
- `probes/py/tpustrip_probe.py` (green 7.01 and 7.0):
  $D- strips impl proc/var/const records with
  byte-identical code.

## The checksum gap (proven, not parked)

- Same class as CRT/DOS: P1..Pn placeholder names steer
  the checksum through lengths the $D- records omit.
  OVERLAY pins diffs within {0xEF, 0xF0} until the
  user-owned policy fork (accept vs disclosed patch)
  resolves.

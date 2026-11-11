# Vision: 37ADh byte-table carve

Status: PARKED (2026-11-13, blocker below).
Eight raw indexed sites read and write single
bytes at `[di+37ADh]` with no shift (factor
1): byte compares and imm stores through
widened byte and direct word counters. No
variable or layout names the base; every site
stays BASM. Probe BYTE1 (5 cases green under
7.01 and 7.0) banks the lowering for the
future rows.

## The claim (structure, not text)

- The bytes at 37ADh are a `Byte` table
  indexed 0-based by game counters (L1/L2/
  L1538/L1544): `cmp byte [di+37ADh], imm`
  tests elements, `mov byte [di+37ADh], imm`
  stores them, counters arrive widened (byte)
  or direct (word) with no shift.
- TPC spells byte-table ops unshifted (probe
  BYTE1): the carve takes factor-1 uses with
  byte consumers, unanimous against word
  evidence at the same base.

## The source, in plain terms (shapes only)

    if B37AD[L1] = 0 then goto L3A08;
    B37AD[L1538] := 1;
    B37AD[L2] := 0;

## Probe evidence

- `probes/py/bytetable_probe.py` compiles
  byte-index and word-index compares, imm
  stores, and var stores against `array[..]
  of Byte`. Each shape lands iff TPC's bytes
  match the game's (no-shift index, cmp-byte
  and store-byte forms).

## Allowed deviations

- Which counter (byte/word/param) and value
  (imm/var) each site names; the layout
  resolves names, the probe pins bytes.
- Table bounds and base symbol; the sweep
  derives both, the rows consume them.

## Ledger: likely source vs emittable

- Source-likely: plain indexed byte reads,
  writes, and short-ifs.
- Emittable: whatever the carve proves
  unanimous plus the BYTE1 spellings.
- Gap: unnameable until carved. The carve is
  blocked on overlay-union machinery: bytes
  37AEh-37B0h are referenced ShortInt flags
  (main-program B37AE/B37AF/B37B0) AND table
  elements 1-3 (13ED indexed uses) - the same
  cross-unit aliasing the G3732/B373A record
  overlay solves, but no scalar-host union
  exists (sweep_overlay_tables is record-host
  only). Direct-jump exits keep their park
  rules from the word vision (unlabelable test
  targets stay BASM).
- Not claimed: bounds, count, or which sites
  convert before the sweep runs.

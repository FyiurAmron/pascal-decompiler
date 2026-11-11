# Vision: 37ADh byte-table carve

Status: LANDED (2026-11-13). Scalar-host
overlay-union: factor-1 byte-use sweep with
bound counters, anchor split ([37ADh,1] out
of F3746), `G37AD: array[0..60] of Byte
absolute F37AD` while B37AE/B37AF/B37B0 keep
their decls, byte store/goto/if rows through
the merged layouts. Seven of eight sites
convert (one and-fuses with the word if);
the exit-jump to unconverted bytes parks.
Probe BYTE1 (5 cases green under 7.01 and
7.0) pins the lowering.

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
- Gap: the `cmp; jne-over; jmp 0x3a08` guard
  stays BASM (its target never becomes a
  statement start, so the fixup gate drops the
  goto). Direct-jump exits keep their park
  rules from the word vision.
- Not claimed: bounds, count, or which sites
  convert before the sweep runs.

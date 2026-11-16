# Vision: 13ED plain-table residuals over G3732

Status: CONFIRMED (2026-11-11); rows LANDED
(STORE/READ/SUB/GOTO/IF). All three TODO
shapes convert; two exit-jumps and the
LongInt chain read park with probe-backed
reasons (see Gap). A wide finding: TPC's
reg-reg mov/ALU direction IS the 8B/2B /r
form the db notes call non-canonical (probes
ZERO1/RMW1/LONG1) - the notes misfire wherever
rows decline.

## The claim (structure, not text)

- STORE (LANDED): `mov ax, [bp-604h] ;
  mov di, [bp-602h] ; shl di, 1 ; mov
  [di+3732h], ax` is `G3732[L1538] := L1540`
  - a word-indexed store of a frame Word
  through a frame Word counter.
- ZEROFILL (LANDED): `mov al, [bp-101h] ;
  xor ah, ah ; mov di, ax ; shl di, 1 ;
  xor ax, ax ; mov [di+3732h], ax` is
  `G3732[L257] := 0` (TPC emits the 8B F8
  direction). The leading inc converts
  separately via the lone-inc row
  (vision_incdec.md).
- RMW (LANDED, guards park): `L4 :=
  G3732[L2]`, `G3732[L2] := G3732[L2] - A0`,
  `G3732[L2] := 0`, and `if G3732[L2] < 0
  then` convert (TPC emits 8B D0/2B C2); the
  `jne-over-jmp` guard and the byte-table
  guard stay BASM (see Gap).

## The source, in plain terms (shapes only)

    G3732[L1538] := L1540;
    G3732[L257] := 0;
    L4 := G3732[L2];
    G3732[L2] := G3732[L2] - A0;
    G3732[L2] := 0;
    if G3732[L2] < 0 then ...

## Probe evidence

- `probes/py/table3732_probe.py` compiles
  STORE1/ZERO1/RMW1/LONG1 (the shapes),
  IFBREAK1/WHILE1/GOTO1 (the conditional-exit
  catalog: every TPC exit is two jumps or
  carries a back-jump), and IFNEST1 (TPC
  shortens short nests to je-direct). Each
  shape lands iff TPC's bytes match the game's
  (direction bytes included).

## Allowed deviations

- Which counter (byte/word) and source (frame/
  global/imm) each site names; the layout
  resolves names, the probe pins bytes.
- Repeat/if threading around the shapes; rows
  convert statements, the driver threads them.

## Ledger: likely source vs emittable

- Source-likely: plain indexed assignments and
  counter-driven ifs.
- Emittable: whatever the direction survey
  proves TPC spells.
- Gap: the `cmp; jne-over; jmp 0x3d77` guard
  stays BASM (its body is short, so TPC's nest
  would shorten to je-direct (probe IFNEST1);
  the test target takes no label, Break aims
  past it, and TP7 has no Continue). The
  `cmp byte [di+37ADh]` guard stays BASM (the
  byte table has no carved layout). The LongInt
  chain read stays BASM (its Str dest is a
  chain temp, chain-family work).
- Not claimed: which of the three converts
  before the probes run.

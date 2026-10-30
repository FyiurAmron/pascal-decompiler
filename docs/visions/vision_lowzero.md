# Vision: low tables as 0-based views

```pascal
{ hypothesized low-table source }
unit TPDLOW;
interface
type
  TLow = packed record
    case Integer of
      0: (Bytes: array[0..133] of Byte);
      1: (K0000: array[0..66] of string[1]);
      2: (Pad002E: array[0..45] of Byte; K002E: array[0..43] of string[1]);
      3: (Pad005B: array[0..90] of Byte; K005B: array[0..13] of string[2]);
  end;
const Low: TLow = (Bytes: (...));
...
```

used as `TPDLOW.Low.K0000[I]` with plain `[I]` from the main
and guest units; no index arithmetic at any use.

Deviation: tag Integer (any ordinal links identically); pad
and field names; counts and end are pipeline-derived (live
67/44/14, end 0x88); Bytes values are the image bytes.

Outcome (probes/py/lowtwin_probe.py, TPC 7.01): REFUTED. The
0-based twin emits `add di, base+2` on every view (K0000:
`add di, 2` vs the game's `add di, 0`). TPC folds the lower
bound into the displacement with a +2, i.e. D = F - lo*S + 2,
so only lo=1 with F = base + stride - 2 reproduces the game
bytes; under lo=0 K0000 would need its field at offset -2.
The 1-based emission stands: it is the uniform spelling the
bytes force, not an arbitrary choice. Shifted 0-based twins
per view (K002E at 0x2C, K005B at 0x59) are untested and
parked.

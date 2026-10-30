# Vision: low tables as one letter array plus one code array

```pascal
{ hypothesized low-table source }
unit TPDLOW;
interface
type
  TLow = packed record
    case Integer of
      0: (Bytes: array[0..133] of Byte);
      1: (K0000: array[1..67] of string[1]);
      2: (Pad005C: array[0..91] of Byte; K005B: array[1..14] of string[2]);
  end;
const Low: TLow = (Bytes: (...));
...
```

used as `TPDLOW.Low.K0000[I]`, `TPDLOW.Low.K0000[J + 23]`,
`TPDLOW.Low.K005B[K]` with plain indexes from the main and
guest units; the middle view is the letter array read at one
alphabet cycle offset, not a third table.

Deviation: tag Integer (any ordinal links identically); pad
and field names; counts and end are pipeline-derived (live
67/14, end 0x88); Bytes values are the image bytes.

Outcome (probes/py/lowfold_probe.py, TPC 7.01): REFUTED. TPC
does not fold: `S := L[J + 23]` emits `add ax, 0x17; mov di,
ax` before the shift with `add di, 0` after, while the game
middle-view arms show no pre-add and `add di, 0x2E`. The
middle view is a genuine separate table at base 0x2E, not an
offset read into the letter array. The three-view reading
stands.

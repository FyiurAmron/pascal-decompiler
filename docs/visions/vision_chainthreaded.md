# Vision: threaded Copy chain

```pascal
{ hypothesized PREFIX_04 element rebuild }
  G1229[L1] := G1229[L1] + Copy(FElem, 3, Length(FElem));
```

A chain opened by a plain copy whose second operand is a
Copy-function result threaded through a bare append: the
Copy writes its own scratch temp, the bare append consumes
the result pointer, the assignback closes the accumulator.
The count rides the source element's own length byte at its
scaled address.

Deviation: table, counter, and local names and number
bases; the Copy index; capacities from maxlens. Operator:
Concat, not plus - the operand temp sits deeper than the
accumulator (probe T6); plus mirrors the slots (probe T4).

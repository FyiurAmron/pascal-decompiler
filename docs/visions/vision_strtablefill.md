# Vision: runtime-filled word table

```pascal
var W3F82: array[0..700] of Word;
...
for I := 1 to 700 do W3F82[I] := I;
```

A counted loop stores its own counter into a folded-displacement
word table; the bound sizes the table. Readers index the same
table with other counters (see vision_strtablechain.md).

Deviation: table base, count from the fill bound, counter slot,
fill value; reader counters and bounds are not the size evidence.

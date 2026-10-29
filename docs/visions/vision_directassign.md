# Vision: direct bounded string assign

```pascal
T[I].F0000 := L768;
```

A bounded `str_insert` whose source pushes first copies a
frame string into a stride-computed record string field,
capped at the field capacity. The destination address
computes as base plus index times stride with the same
non-canonical `mov di, ax` move the Copy sources use.

Deviation: table, field, index and source names; field
capacity and stride; frame, global and pool-literal sources
lower through the same core with source first.

# Vision: PREFIX_1E area-code lookup

```pascal
{ hypothesized PREFIX_1E region source }
...
G02E2 := TPDLOW.Low.K0000[G02FA];
G02E6 := TPDLOW.Low.K002E[G02FC];
G02F2 := TPDLOW.Low.K005B[G0300];
G02EA := Str(G02F6);
G01B0 := G02E2 + G02E6 + G02EA + G02F2 + ';';
...
```

Deviation: the four string[3] destinations are undeclared
today (F02E1 gap through G02F6); the capacity sweeps must
learn them from the bounded-copy maxlens, mirroring
sweep_frame_caps for lea dests. G01B0 stays string[101]
(extent) while the tail passes 100. Stmt
`G02F6 := WTab[G02FE]` (word table at 0x3F82) is out of
scope and stays raw.

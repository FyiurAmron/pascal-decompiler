# Vision: main-block pooled-literal users

```pascal
{ hypothesized original main-block source }
...
G1270[Byte(B00DA)].F0000 := '****';
...
G1270[1].F0000 := '0001;1';
...
G0216 := 'miasto.are';
...
```

Deviation: probe-program pools land at the segment head only
because no code precedes them; the pool sits ahead of the main
entry, so its address follows prior code size (game entry
0xC92E, pool 0xC6DC-0xC925). Premise tested by
probes/py/poolplace_probe.py (filler-size axis).

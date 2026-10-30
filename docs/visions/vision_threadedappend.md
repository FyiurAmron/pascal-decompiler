# Vision: threaded append with bounded assignback

```pascal
{ hypothesized PREFIX_22 operational chain }
L4A := 'txkarcz' + L4A;
```

One concat statement: an explicit temp takes the literal
through a full copy, a bare append threads the destination
under the accumulator, and a bounded insert closes back
capped at the destination capacity. The destination capacity
rides the closing maxlen (0x46 for string[70]); the temp
and the destination ride beneath their cores (probe E8 in
probes/py/threadappend_probe.py lowers
`F70 := 'txkarcz' + F70` with this exact shape).

Deviation: temp, destination and literal names and number
bases; the closing cap.

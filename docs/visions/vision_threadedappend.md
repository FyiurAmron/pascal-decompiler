# Vision: threaded append with bounded assignback

```pascal
{ hypothesized PREFIX_22 operational chain }
L192 := 'txkarcz';
L192 := L192 + L4A;
L4A := L192;
```

A temp takes the literal through a full copy, a bare
append threads the accumulator, and a bounded insert
closes it back capped at the destination capacity. The
destination capacity rides the closing maxlen; the temp
and the destination ride beneath their cores.

Deviation: temp, accumulator and literal names; the
closing cap; whether the source spells the chain as
separate assignments or one concat (no stock 7.0/7.01
spelling reproduces the elided accumulator copy: every
single-statement concat opens its scratch implicit, and
every multi-statement chain repeats the full setup;
probes E1-E13 in probes/py/threadappend_probe.py).

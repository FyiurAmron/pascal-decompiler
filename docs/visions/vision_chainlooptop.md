# Vision: loop-top Copy chain

```pascal
{ hypothesized PREFIX_1F repeat loop }
  A0 := A1;
  repeat
    L512 := Copy(A0, Length(A0), 1);
    ...
  until L512 <> ' ';
```

A Copy chain opening a repeat body: the `until` back edge
lands on the chain's first byte. The definer plus the
assignback stay adjacent; the loop re-enters at the start.

Deviation: procedure, parameter, and local names and number
bases; the Length index and count values; the loop condition
and the remaining body statements; capacities from maxlens.

# Vision: capped value-string temporaries round maxlen+1 even

Artifact (DIGIWARR TPD174C P23CB): an `enter 0xE,0` frame, a
length-clamped copy from a far `string` parameter into
`[bp-0xE]`, and `retf 8`. The parameter looks like a 4-byte far
value string of capacity 12, plus two Word parameters.

```pascal
{ hypothesized source shape }
type T12 = string[12];
procedure P23CB(A0: T12; A1, A2: Word);
begin
  { copy A0 into a 14-byte local, then the measured body }
end;
{ TPC reserves maxlen+1 bytes for the callee-side copy, rounded
  up to even (12 -> 14); inline `string[12]` params are illegal,
  so the header needs the named alias. }
```

Structural claims: the temporary is `(capacity + 1)` rounded up
to even, additive with other frame temps; the capacity cannot be
spelled inline in a parameter list.

Allowed deviations: the alias name, parameter names, and local
declarations - the claim covers only the temp size and the need
for a named type.

Outcome: open - probes/py/strcapframe_probe.py decides the sizes;
the conversion census decides whether P23CB follows.

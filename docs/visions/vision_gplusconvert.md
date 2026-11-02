# Vision: {$G+} spans convert through the same shells as {$G-} spans

Artifact: DIGIWARR's 12 main pre-entry spans and ~300 unit
spans all open `enter N,0` or `push bp; mov bp,sp` and close
`leave; ret*`, where every conversion gate in the pipeline
(the near/far shell splitter, the plain-piece and
parameterized-piece frame drops, the unit renderer) accepts
only `push bp; mov bp,sp` .. `[mov sp,bp] pop bp; ret*`.
Result measured 2026-11-01: 0 of 12 main spans convert
(`not-plain-near-frame` x12), 0 unit spans convert.

```pascal
{ hypothesized regeneration equivalence }
{$G+}{$S-}
procedure P(A: Word);
var L1, L2: Integer;   { sizes the frame to the shell's N }
begin
  asm nop end;
end;
{ TPC emits: enter 4,0 / nop / leave / ret 2 - the exact
  shell bytes the {$G-} path already drops and regenerates
  as push/mov + sub / pop / ret N under its directives. }
```

Structural claim: a span shell is (head, locals size,
check?, tail, ret bytes) under either directive set. With
the file-level `{$G+}` recovered from the `leave` main
tail, TPC regenerates enter/leave shells from the same
declarations that regenerate push/pop shells under
`{$G-}`, so the gates may key on the shell tuple, not on
one spelling. Statement shapes inside the shell are then
the open question (const pushes spell `push imm` under
{$G+} where {$G-} used register loads).

Allowed deviations: per-span directive state is file-wide
(one compilation unit, one {$G} value); locals sizing may
need temp adjustments the {$G-} path already models.

Outcome: open - probes/py/gplusregen_probe.py decides the
regeneration spellings; the conversion census decides the
shape residue.

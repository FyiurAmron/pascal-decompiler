# Vision: non-frame and interrupt shells regenerate from their headers

Artifact (DIGIWARR TPD174C): two opening spans save flags plus eight
registers, do screen work, restore in reverse, and close `popf; ret`
with no `push bp` frame. A later span saves the same registers, adds
`push bp; mov bp,sp`, does handler work, restores in reverse, and
closes `pop ax; iret`.

```pascal
{ hypothesized source shapes }
procedure P0000; assembler;
asm
  { original machine operations, without the final ret }
end;

procedure P27F9; interrupt;
begin
  { original operations, Pascal and/or asm, without the final iret }
end;
{ TPC supplies the matching shell and closing transfer in both cases. }
```

Structural claims: the pushf/popf shell is an `assembler;` body whose
explicit closing `ret` would duplicate TPC's appended byte; the
register-plus-frame shell is an `interrupt;` body whose `iret`
likewise belongs to the shell, not the body.

Allowed deviations: routine names, near/far model selection, body
statement mixture, and local declarations - the claim covers only
shell recognition and closing-transfer ownership.

Outcome: open - probes/py/assemblerret_probe.py and
probes/py/interruptframe_probe.py decide the regeneration spellings;
the conversion census decides whether the bodies can follow.

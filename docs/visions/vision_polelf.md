Vision: POL-ELF closes a repeat-until race loop (BOMBKI piece 01).

The loop top at 0x16FE prompts for the race
(`NAPISZ SWA RASE : ...`), reads it, and applies
per-race stats; the tail at 0x18C4..0x1925 tests
six `je 0x1928` rungs and falls through to
`jmp 0x16FE`, with the name entry at the 0x1928
exit. The source is a validation loop, not a guard:

  repeat
    WriteLn('NAPISZ SWA RASE : ...');
    ReadLn(G0564);
    <per-race stat ifs>
  until (G0564 = 'CZLOWIEK') or (G0564 = 'OLBRZYM')
    or (G0564 = 'NIMFA') or (G0564 = 'UFOK')
    or (G0564 = 'CZAROMIL') or (G0564 = 'POL-ELF');

Every edge matches: or-rungs jump taken (match) to
the forward exit, all-false falls to the backward
top jump. The label and the goto both dissolve.

Refuted alternatives: a `while` loop would put its
body between the tests and the back jump, but the
block after the jump is the exit fallthrough, not a
body. An `until ... and ...` form would jump its
legs backward to the top on failure; all six legs
jump forward. The flat 6-leg and-goto reads the same
bytes only through De Morgan duality - a human
validating input writes the loop, not a hand-rolled
goto retry.

Allowed deviations: the rung order above must match
exactly (refuted if a probe shows TPC reordering
until-or rungs); the per-race stat ifs stay inside
the loop body (refuted if any sits past the exit).

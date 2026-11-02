# Vision: same-segment code immediates spell as `offset`

Artifact (DIGIWARR TPD174C init P29B1): `mov di, 0x27F9` carries
no relocation entry (a same-segment offset needs none) and names
the interrupt handler the init installs. Rendered numeric, the
reference is invisible to TPC's smart linker, which drops P27F9
and its only-called-from-there chain (P00C7, P2608, P2760,
P2777, P279E); the linked segment comes up ~1150 bytes short.

```pascal
{ hypothesized regeneration equivalence }
asm
  mov di, offset P27F9;
end;
{ TPC emits the same BF word-immediate opcode with no fixup, and
  the symbol keeps the handler (and its chain) linked. }
```

Structural claim: a non-relocated immediate equal to a known
same-segment procedure start is that procedure's offset. The
spelling preserves the value exactly; only the linker's
keep-alive set changes, back to the original link's.

Allowed deviations: the target procedure, the destination
(mov reg, mov mem, push) - the claim covers only the
value-preserving `offset` spelling and its fixup-free link.

Outcome: open - probes/py/offsetref_probe.py decides whether
TPC accepts the spelling and emits no fixup.

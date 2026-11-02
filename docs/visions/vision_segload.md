# Vision: loader-fixed segment constants spell as `seg` expressions

Artifact (DIGIWARR TPD174C): `mov ax,0x1C02` with a relocation entry
and no far call (the original data-segment paragraph), and
`mov ax,0x174C` with a relocation entry (the unit's own code
paragraph). Both fail the link-safety gate that rejects relocated
non-call words.

```pascal
{ hypothesized regeneration equivalence }
asm
  mov ax, seg KNOWN_DATA;
  mov ds, ax;
  mov ax, seg KNOWN_CODE;
  mov es, ax;
end;
{ TPC emits the same B8 word-immediate opcode and records the same
  segment fixup, so the linked paragraph can move. }
```

Structural claim: the numeric word is not a plain constant; it is the
paragraph of a symbol in the same original segment. Any known symbol
from that segment can name it through `seg`.

Allowed deviations: the chosen symbol, the destination register, and
data- versus code-segment membership - the claim covers only the
relocation-carrying expression shape.

Outcome: open - probes/py/segload_probe.py decides whether TPC
accepts the spelling and emits the fixup.

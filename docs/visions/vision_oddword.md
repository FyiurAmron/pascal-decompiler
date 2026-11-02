# Vision: odd-offset word accesses are packed record fields

Artifact (DIGIWARR main segment): a data block at ds:0492h is
written byte-wise and word-wise in interleaved order and its
address is passed by far pointer to Dos `Intr`:

    mov byte ptr [493h], 1Ah
    mov byte ptr [492h], 0
    push 10h / mov di, 492h / push ds / push di / call Intr
    mov al, [494h] ...
    mov word ptr [4A7h], 220h     ; word store at an ODD offset
    mov ax, [4A7h]                ; word load, same odd offset
    mov al, [4A6h]                ; the byte before it

```pascal
{ hypothesized source shape }
uses Dos;
var
  Regs: Registers;          { at ds:0492h }
begin
  Regs.AH := $1A; ...
  Intr($10, Regs);
end.
```

Structural claim: the block is one packed record variable
(Dos `Registers` or a source-defined twin). Standalone
Word/Integer globals are even-aligned by TPC, but record
fields pack with no alignment, so a Word field after an
odd number of preceding bytes sits at an odd offset and
compiles to the plain A1/A3/C7 06 word forms above.

Allowed deviations: the record's declared name and field
names, its exact base offset, neighbouring scalars - the
claim is only that odd word accesses prove a packed
aggregate member, not a standalone variable.

Pipeline consequence if confirmed: an odd word reference
must not veto the whole var model (`_var_layout`); its two
bytes are byte-run evidence (a later record carve may name
the aggregate), while standalone word cells stay even-only.

Outcome: CONFIRMED (probes/py/oddword_probe.py, both
toolchains). OWA: standalone Word lands even behind a
padding byte. OWR: record Word field at base+1 (odd).
OWD: stock Registers packs the same way.

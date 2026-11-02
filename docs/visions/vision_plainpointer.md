# Vision: layout-less far pointers declare as plain `Pointer`

Artifact: unit code in DIGIWARR evidences a far-pointer
variable at ds:03BCh (unit_var_evidence "pointer"), so
refine_global_items carves a 4-byte `pointer` cell there.
No through-pointer field access of a recognized shape
evidences any pointee layout (sweep_pointer_fields: {}),
yet every consumer of the shared var block fails closed
on the cell: _global_record returns None and the unit
renderer's type-decl loop gates "layouts" - so no
DIGIWARR unit decodes at all.

```pascal
{ hypothesized source shape }
var
  G03BC: Pointer;   { untyped far pointer, no field evidence }
```

Structural claim: the cell is an untyped (or only
numerically addressed) far pointer. `Pointer` occupies
the same 4 even-aligned bytes as any `^T` spelling, so
the tiled var block is unchanged; statement rows needing
pointee fields keep declining for lack of a layout,
exactly as the pointer-table branch of _global_record
already falls back to plain `Pointer` elements.

Allowed deviations: the original may have been a typed
pointer whose fields the sweeps cannot see - the claim
is only that the layout bytes and every existing row
behave identically under the untyped spelling.

Outcome: CONFIRMED (probes/py/ptrplain_probe.py, both
toolchains): `Pointer` and `^TR` blocks give identical
variable offsets (50/52/54/56).

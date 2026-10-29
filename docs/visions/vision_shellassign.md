# Vision: shell-wrapped bounded record-field assign

```pascal
type
  TAlias = record
    Name: string[10];
    Desc: string[100];
  end;
var
  Aliases: array[0..20] of TAlias;
procedure PutAlias(I: Word; const S: string);
begin
  Aliases[I].Desc := S;
end;
```

A helper procedure wraps the bounded `str_insert` core:
it recomputes base plus index times stride in its own
frame with its own counter, then pushes source first,
destination second, destination capacity third. The
0x2D6 table evidences only through these wrappers: no
main-body site indexes it. The wrappers' loop bounds and
counters are wrapper-private.

Deviation: table, field, index, source and wrapper
names; field capacities and stride; 0-based 21 elements
against 1-based spellings; which sites wrap and which
lower inline; wrapper parameter order and modes.

program InlineCode;
{ inline statements and an inline function. }
var W: Word;

function Swapped(V: Word): Word;
inline($58/$86/$C4);  { pop ax; xchg al,ah }

procedure Direct;
var X: Word;
begin
  X := 3;
  inline($8B/$46/<X/$40/$A3/W);  { mov ax,[bp+X]; inc ax; mov [W],ax }
end;

procedure Run;
begin
  Direct;
  W := W + Swapped($0102);
  WriteLn(W);
end;

begin
  Run;
end.

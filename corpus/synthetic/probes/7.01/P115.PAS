program L4;
var T: array[0..3] of Pointer;
procedure G(Q: Pointer); far;
begin
end;
procedure F; far;
var I: Byte;
begin
  I := 2;
  G(T[I]);
end;
begin
  F;
end.

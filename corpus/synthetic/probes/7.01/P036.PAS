program CASTGOTO;
label L1;
var
  B: array[0..5] of Byte;
  G: Integer;
begin
  B[0] := 1;
  B[1] := 2;
  if ShortInt(B[0]) <= 60 then
    goto L1;
  if ShortInt(B[1]) <= 60 then
    goto L1;
  G := 2;
L1:
  G := 3;
end.

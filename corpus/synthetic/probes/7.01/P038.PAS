program BFZNE;
var
  B: array[0..5] of Byte;
  W: Integer;
  G: Integer;
begin
  B[2] := 7;
  W := 9;
  if B[2] <> W then
    G := 1;
end.

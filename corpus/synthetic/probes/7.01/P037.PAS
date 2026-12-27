program BSADDW;
var
  B: array[0..5] of Byte;
  W: Integer;
  G: Integer;
begin
  B[2] := 7;
  W := 9;
  W := W + ShortInt(B[2]);
end.

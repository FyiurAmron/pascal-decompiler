program BITK;
var
  A, B: ShortInt;
  N, W: Word;
  I: Integer;
begin
  N := 1;
  A := 5;
  B := 6;
  if Byte(A) < 90 then N := N + 1;
  if ShortInt(B) < 90 then N := N + 2;
  N := Random(A) + 1;
  N := Random(ShortInt(B)) + 2;
  if A < I then N := N + 3;
  if ShortInt(B) < I then N := N + 4;
  A := A + 1;
  B := ShortInt(B) + 1;
  if Byte(A) = 7 then N := N + 5;
  if A = 8 then N := N + 6;
end.

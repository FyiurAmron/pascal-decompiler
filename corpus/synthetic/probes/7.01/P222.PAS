program SIGMUL;
var A, B, C: LongInt;
function M(X, Y: LongInt): LongInt;
begin
  M := X + Y;
end;
begin
  A := 100000;
  B := 200000;
  C := M(A, B);
  C := A * B;
end.

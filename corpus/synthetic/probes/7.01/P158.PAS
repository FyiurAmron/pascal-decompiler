program ORINEQ;
label L1;
var A, B: Word;
begin
  if (A <= 32) or (B <= 32) then goto L1;
  A := A + 1;
L1:
  A := A + 2;
end.

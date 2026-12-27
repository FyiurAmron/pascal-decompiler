unit U11A01;
interface
procedure P(A, B: Byte; C: Boolean);
implementation
var W: Word; I: Byte;
procedure P(A, B: Byte; C: Boolean);
label 1, 2;
begin
  2: W := W * 3 + 1;
   W := 4;
  goto 2;
end;
end.

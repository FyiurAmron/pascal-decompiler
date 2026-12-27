unit U09A20;
interface
procedure P(A, B: Byte; C: Boolean);
implementation
var W: Word; I: Byte;
procedure P(A, B: Byte; C: Boolean);
label 1, 2;
begin
  2: if A = 0 then goto 1;
  W := W * 3 + 1;
  W := W * 3 + 1;
  W := W * 3 + 1;
  W := W * 3 + 1;
  W := W * 3 + 1;
  W := W * 3 + 1;
  W := W * 3 + 1;
  W := W * 3 + 1;
  W := W * 3 + 1;
  W := W * 3 + 1;
  W := W * 3 + 1;
  W := W * 3 + 1;
  W := W * 3 + 1;
  W := W * 3 + 1;
  W := W * 3 + 1;
  W := W * 3 + 1;
  W := W * 3 + 1;
  W := W * 3 + 1;
  W := W * 3 + 1;
  W := W * 3 + 1;
   W := 4;
  goto 2;
  1: W := 5;
end;
end.

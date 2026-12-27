unit U04A20;
interface
procedure P(A, B: Byte; C: Boolean);
implementation
var W: Word; I: Byte;
procedure P(A, B: Byte; C: Boolean);
label 1, 2;
begin
  I := 9;
  goto 1;
  2: Dec(I);
  1: W := W * 3 + 1;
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
   if I <> 1 then goto 2;
  W := 5;
end;
end.

unit U20A20;
interface
procedure P(A, B: Byte; C: Boolean);
implementation
var W: Word; I: Byte;
procedure P(A, B: Byte; C: Boolean);
label 1, 2;
begin
  case A of 1: begin if B = 0 then goto 1;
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
   end;
  2: W := 3;
  end;
  1: W := 5;
end;
end.

unit U01B01;
interface
procedure P(A, B: Byte; C: Boolean);
implementation
var W: Word; I: Byte;
procedure P(A, B: Byte; C: Boolean);
label 1, 2;
begin
  if A <> 0 then begin W := W * 3 + 1;
   end else begin W := 7;
  W := W * 3 + 1;
   end;
  2: W := 5;
end;
end.

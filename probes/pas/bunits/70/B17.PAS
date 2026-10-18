unit B17;
interface
function Test17: Boolean;
implementation
type
  Rec17 = record
    A: Byte;
    B: Byte;
  end;
function Test17: Boolean;
var
  R: Rec17;
  P: Word;
begin
  R.A := $11;
  R.B := $22;
  with R do
  asm
    XOR AH, AH
    MOV AL, B
    MOV P, AX
  end;
  if P = $22 then
    Test17 := True
  else
    Test17 := False;
end;
end.

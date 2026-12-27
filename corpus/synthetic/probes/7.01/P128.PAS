program L02;
var I, J, G, H: Integer; W: Word; B, B2: Byte; L: LongInt;
function FW(A: Word): Word;
begin
  FW := A + 1;
end;
function FI(A: Word): Integer;
begin
  FI := A + 1;
end;
function FF(A: Word): Word; far;
begin
  FF := A + 1;
end;
function FZ: Word;
begin
  FZ := 42;
end;
begin
  I := 1000; J := 7; G := 70; H := 9; W := 11; B := 7; B2 := 3;
  Randomize;
    I := I - 250 + Random(50) + 1 - 5 * ShortInt(B);
  W := H;
end.

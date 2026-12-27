program SIGCAL2;
var W: Integer;
var GV: Integer;
var B: Byte;
var L: LongInt;
function FF(X: Word): Word; far;
begin
  FF := X div 2;
end;
begin
  W := 5;
  GV := 100;
  B := 7;
  L := 100000;
  B := FF(10);
  W := FF(GV) + 16;
  L := L - FF(GV);
end.

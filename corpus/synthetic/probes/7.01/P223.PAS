program SIGRAND;
var G, I: Integer;
var B: Byte;
function FN(X: Word): Word;
begin
  FN := X div 2;
end;
function FF(X: Word): Word; far;
begin
  FF := X div 2;
end;
begin
  G := 70;
  I := 1000;
  B := 7;
  Randomize;
  I := I + FF(G * 2);
  I := I + FN(G * 2);
  I := I + Random(G * 2);
  I := I - 250 + FF(50) - 5 * ShortInt(B);
  I := I - 250 + Random(50) - 5 * ShortInt(B);
  I := FF(100);
  I := Random(100);
end.

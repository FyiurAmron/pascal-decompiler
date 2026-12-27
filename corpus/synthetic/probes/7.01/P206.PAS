program REP2;
uses Crt;
var
  W: Word;
  B: Boolean;
begin
  B := False;
  repeat W := W + 1; until not KeyPressed;
  repeat W := W + 1; until KeyPressed = False;
  repeat W := W + 1; until B;
  while KeyPressed do W := W + 1;
  while not KeyPressed do W := W + 1;
end.

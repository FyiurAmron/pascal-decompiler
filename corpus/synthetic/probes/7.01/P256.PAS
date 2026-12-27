program W3;
var T: array[0..9] of Word;
var I: Word;
procedure F; far;
begin
  T[I] := I;
  I := T[I];
  if T[I] = 5 then T[I] := 6;
end;
begin
  I := 3;
  F;
end.

program W6;
var T: array[0..10] of string[30];
var S: string;
procedure F; far;
var I: Word;
begin
  I := 205;
  S := '*' + T[I - 200];
end;
begin
  F;
end.

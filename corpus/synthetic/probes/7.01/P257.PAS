program EQB;
type R = record A, B, C: Word; S: string[8]; end;
var T: array[1..210] of R;
var I: Word;
procedure F; far;
begin
  if T[I].S = 'le345;' then T[I].S := 'ld345;';
end;
begin
  I := 3;
  F;
end.

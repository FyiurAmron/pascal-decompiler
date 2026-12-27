program T582;
type R = record A, B: Word; end;
var T: array[1..8] of R;
procedure F; far;
var K: Byte;
var W: Word;
begin
  K := 3;
  W := T[K].A;
  if T[K].A = 5 then T[K].A := 6;
  if T[K].B <> 0 then T[K].B := 0;
end;
begin
  F;
end.

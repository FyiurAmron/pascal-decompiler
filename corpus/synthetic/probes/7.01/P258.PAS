program TS;
type R = record
  Name: string[100];
  W: Word;
  B: Byte;
end;
var Tab: array[1..30] of R;
procedure P; far;
var S: string; I: Word;
begin
  for I := 1 to 30 do S := Tab[I].Name;
end;
begin
  P;
end.

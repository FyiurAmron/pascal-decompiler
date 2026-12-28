program StrRoutines;
{ Copy, Pos, Delete, Insert, Str and Val. }
var S, T: string; N, Code: Integer;
procedure Run;
begin
  S := 'decompiler';
  T := Copy(S, 3, 4);
  N := Pos('pil', S);
  Delete(S, 1, 2);
  Insert('re', S, 1);
  Str(N:4, T);
  Val('123', N, Code);
  if Code = 0 then T := T + Copy(S, 1, 2);
  WriteLn(S, ' ', T, ' ', N);
end;

begin
  Run;
end.

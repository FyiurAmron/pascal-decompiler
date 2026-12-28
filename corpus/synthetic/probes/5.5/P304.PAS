program Strings;
{ String assignment, concatenation, comparison and indexing. }
var S, T: string; U: string[8]; N: Integer;
begin
  S := 'hello';
  U := S;
  T := S + ', ' + U + '!';
  N := Length(T);
  if S = U then N := N + 1;
  if S < 'help' then N := N + 2;
  if T <> '' then N := N + 4;
  T[1] := 'H';
  S := T[1];
  T := S + T;
  WriteLn(N, ' ', T);
end.

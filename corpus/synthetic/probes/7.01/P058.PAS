program K4;
procedure P;
var S, T, D: string;
begin
  S := 'abcdefghij'; T := 'xyz';
  D := Copy(S, Succ(Succ(Length(T) + 6)), Length(S) - (6 + Length(T)));
end;
begin
  P;
end.

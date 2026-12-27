program IN2;
procedure P(S: string; T: string);
begin
  S := T;
  if S[1] = ' ' then
    Delete(S, 1, 1);
end;
procedure Q(D: string; I: Word; T: string);
begin
  Delete(D, I - Length(T) + 1, Length(T));
end;
procedure R(var V: string);
begin
  if V[1] = ' ' then
    Delete(V, 1, 1);
end;
var V: string;
begin
  P('a', 'b');
  Q('c', 1, 'd');
  V := 'e';
  R(V);
end.

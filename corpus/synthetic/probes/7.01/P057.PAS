program PA;
procedure P(A0: Integer; A1: Integer; var A2: string);
begin
  if (A0 < A1 * 0.01) and (A0 > 0) then A2 := 'x';
end;
var S: string;
begin
  S := '';
  P(3, 100, S);
end.

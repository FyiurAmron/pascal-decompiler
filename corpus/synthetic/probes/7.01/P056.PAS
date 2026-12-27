program PE;
procedure P(A0: Integer; A1: Integer; var A2: string);
begin
  if (A0 < 5) or (A0 > 0) then A2 := 'x';
end;
var S: string;
begin
  S := '';
  P(3, 100, S);
end.

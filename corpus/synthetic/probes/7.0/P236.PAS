program SOA1;
var S, T: string; G: Word;
procedure P;
begin
  if ((S = 'a') and (T = 'b')) or ((S = 'c') and (T = 'd')) then G := 1;
  G := 2;
end;
begin
  P;
end.

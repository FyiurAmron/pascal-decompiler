program F3;
var G: Word;
function F(const A0: string): Boolean;
var S: string[20]; W: Word;
begin
  F := False;
  S := Copy(A0, 1, 4);
  W := Length(S);
  if W > 1 then F := True;
end;
begin
  G := 0;
  if F('abcdefgh') then G := 1;
end.

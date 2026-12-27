program FBD;
var G: string;
    B: Byte;
procedure P(S: string); far;
var I: Byte;
    W: Word;
begin
  for I := Length(S) downto 1 do G := G + S;
end;
begin
  P('ab');
end.

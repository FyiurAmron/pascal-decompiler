program FLF;
var G: string;
procedure P(S: string); far;
var I: Word;
begin
  G := S + ';';
  for I := 1 to Length(S) do begin
    G := G + S;
    G := G + S;
    G := G + S;
    G := G + S;
    G := G + S;
    G := G + S;
    G := G + S;
    G := G + S;
    G := G + S;
    G := G + S;
    G := G + S;
    G := G + S;
  end;
end;
begin
  P('ab');
end.

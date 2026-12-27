program STG;
var G: string;
function F(X: Word): string; far;
begin
  F := 'x';
end;
procedure P;
begin
  G := G + (F(1) + ';');
end;
begin
  P;
end.

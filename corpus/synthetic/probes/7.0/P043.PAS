program K9;
function G(X: Word): string; far;
begin
  G := 'g';
end;
function F(A: string): Word; far;
begin
  F := Length(A);
end;
procedure P; far;
var W: Word;
begin
  W := F(G(1));
end;
begin
  P;
end.

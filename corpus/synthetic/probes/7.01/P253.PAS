program RMW1;
{$S-}{$R-}
var G: array[0..30] of Integer;
procedure P(A0: Byte);
var W, L4: Word;
begin
  W := 3;
  L4 := G[W];
  G[W] := G[W] - A0;
end;
begin
  P(5);
end.

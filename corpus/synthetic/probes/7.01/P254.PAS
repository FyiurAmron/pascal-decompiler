program GOTO1;
{$S-}{$R-}
var G: array[0..30] of Integer;
procedure P;
var W: Word;
label L;
begin
  W := 1;
  if G[W] >= 0 then goto L;
  G[W] := 0;
  L:
end;
begin
  P;
end.

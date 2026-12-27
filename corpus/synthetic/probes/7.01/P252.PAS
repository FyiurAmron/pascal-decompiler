program ZERO1;
{$S-}{$R-}
var G: array[0..30] of Integer;
procedure P;
var B: Byte;
begin
  B := 1;
  Inc(B);
  G[B] := 0;
end;
begin
  P;
end.

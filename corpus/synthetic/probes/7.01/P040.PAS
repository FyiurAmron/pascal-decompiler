program BCMPB;
{$S-}{$R-}
var B: array[0..60] of Byte;
procedure P;
var I: Byte;
begin
  I := 1;
  if B[I] = 0 then I := 2;
end;
begin
  P;
end.

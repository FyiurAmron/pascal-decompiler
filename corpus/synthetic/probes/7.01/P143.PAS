program F2;
{$S-}
procedure P;
var Dst: array[0..99] of Byte;
begin
  FillChar(Dst, 100, 7);
end;
begin
  P;
end.

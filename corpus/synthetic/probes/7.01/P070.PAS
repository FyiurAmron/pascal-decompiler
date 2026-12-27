program DXSHL;
var F: Text;
var G: Integer;
var BA: array[0..30] of Byte;
begin
  Assign(F, 'x');
  Rewrite(F);
  G := 100;
  BA[22] := 3;
  Write(F, 735 - G + ShortInt(BA[22]) * 2);
  Write(F, (735 - G) + ShortInt(BA[22]) * 2);
end.

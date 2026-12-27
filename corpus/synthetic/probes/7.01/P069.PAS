program DXDIR;
var F: Text;
var G: Integer;
var BA: array[0..30] of Byte;
begin
  Assign(F, 'x');
  Rewrite(F);
  G := 100;
  BA[22] := 3;
  Write(F, 735 - G + ShortInt(BA[22]));
  Write(F, ShortInt(BA[22]) + 735 - G);
  Write(F, 735 - (G - ShortInt(BA[22])));
  Write(F, (735 - G) + ShortInt(BA[22]));
end.

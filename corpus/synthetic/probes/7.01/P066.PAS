program DIVW;
var F: Text;
var G, H: Integer;
begin
  Assign(F, 'x');
  Rewrite(F);
  G := 70;
  H := 3;
  Write(F, (G * 10) div 1);
  Write(F, G div 10);
  Write(F, G div H);
end.

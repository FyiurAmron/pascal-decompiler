program MONSTR;
var F: Text;
var G: Integer;
begin
  Assign(F, 'x');
  Rewrite(F);
  G := 70;
  Randomize;
  Write(F, 20 * G - Random(G * 2));
end.

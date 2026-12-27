program MULKONST;
var F: Text;
var G: Integer;
const K: ShortInt = 10;
begin
  Assign(F, 'x');
  Rewrite(F);
  G := 70;
  Write(F, G * K);
end.

program LONGMUL;
var F: Text;
var I: Integer;
var L: LongInt;
begin
  Assign(F, 'x');
  Rewrite(F);
  I := 3;
  L := 100000;
  Write(F, I * L);
  Write(F, L * I);
end.

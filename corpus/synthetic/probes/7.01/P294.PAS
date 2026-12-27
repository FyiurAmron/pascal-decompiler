program WWIDE;
var F: Text; I, J: Integer; B: ShortInt; U: Byte;
begin
  Assign(F, 'X');
  Rewrite(F);
  WriteLn(F, 25 - I);
  WriteLn(F, I * 2);
  WriteLn(F, I - J);
  WriteLn(F, (I - J) * 10);
  WriteLn(F, I:10);
  WriteLn(F, B);
  WriteLn(F, U);
end.

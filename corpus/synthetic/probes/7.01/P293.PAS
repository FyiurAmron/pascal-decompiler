program WWIDE2;
var F: Text; I, J: Integer;
begin
  Assign(F, 'X');
  Rewrite(F);
  WriteLn(F, I + J);
  WriteLn(F, I + 12);
  WriteLn(F, I - 150);
  WriteLn(F, I - 24);
  WriteLn(F, I * 4);
  WriteLn(F, I + 2);
  WriteLn(F, I * 10);
  WriteLn(F, (I + J) * 4);
end.

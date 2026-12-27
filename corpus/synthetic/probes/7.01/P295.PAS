program WMULSUB;
var F: Text; I: Integer; L: LongInt;
begin
  Assign(F, 'X');
  Rewrite(F);
  WriteLn(F, (I + 1) * 1000 - L);
end.

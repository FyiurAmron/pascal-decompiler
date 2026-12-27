program S5;
var S: string[10];
procedure F; far;
var B: Byte;
begin
  B := 7;
  Str(ShortInt(B), S);
end;
begin
  F;
end.

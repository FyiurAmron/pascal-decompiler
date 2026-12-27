program V4;
procedure F(S: string; var B1, B2: Byte); far;
begin
  B1 := 1;
  B2 := 2;
end;
procedure G; far;
var S: string; B1, B2: Byte;
begin
  S := 'x';
  F(S, B1, B2);
end;
begin
  G;
end.

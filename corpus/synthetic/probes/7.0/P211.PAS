program R3;
type T8 = string[8];
function F(A: Word; S: T8): Boolean;
var B1: Byte;
begin
  B1 := 1; F := A = 1;
end;
var B: Boolean; S: T8;
begin
  S := 'x'; B := F(1, S);
end.

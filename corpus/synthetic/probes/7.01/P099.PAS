program T462;
type R4 = record A, B: Word; end;
type R15 = record A, B, C: Word; S: string[8]; end;
var T4: array[1..8] of R4;
var T15: array[1..210] of R15;
var K: Byte;
var B: Byte;
procedure F; far;
begin
  B := Byte(Trunc(T15[T4[K].A].B / 20.0) + 1);
end;
begin
  K := 3;
  F;
end.

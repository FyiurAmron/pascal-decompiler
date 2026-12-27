program N2;
type BA = array[0..255] of Byte;
type PBA = ^BA;
var P: PBA;
procedure F; far;
begin
  P^[9] := 0;
end;
begin
  F;
end.

program UC2;
var S: string; C: Char; B: Byte; I: ShortInt;
procedure P;
var L: string;
begin
  L := 'a';
  L[1] := UpCase(L[1]);
end;
begin
  P;
end.

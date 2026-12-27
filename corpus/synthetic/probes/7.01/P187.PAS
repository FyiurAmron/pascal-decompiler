program RF1;
var W: Word; B: Byte; N: Word;
procedure P(L: Word);
var X: Word; Y: Byte; Z: Word;
begin
  X := Random(100);
  Y := Random(10);
  Z := Random(N) + 3;
  X := Random(L);
end;
begin
  N := 7;
  P(5);
end.

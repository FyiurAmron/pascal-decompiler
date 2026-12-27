unit WC2;
interface
procedure P; far;
implementation
var B1, B2: Byte; S1, S2: ShortInt; L1, L2: LongInt;
procedure P;
begin
  B1 := B2;
  S1 := S2;
  L1 := L2;
end;
end.

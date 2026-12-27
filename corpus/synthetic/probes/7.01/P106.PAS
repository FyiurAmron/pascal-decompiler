program IIP;
{$G+}{$S-}
uses IIU;
var P, Q: Pointer;
begin
  P := @HANDLER;
  AFTER;
  Q := @HANDLER2;
end.

program M3;
{$S-}
procedure P;
var Buf: Pointer;
begin
  Move(Buf^, Ptr($A000, 0)^, 64000);
end;
begin
  P;
end.

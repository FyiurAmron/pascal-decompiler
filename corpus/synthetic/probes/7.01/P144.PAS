program F4;
{$S-}
var PtrG: Pointer;
begin
  FillChar(Ptr($A000, 0)^, 64000, 0);
  FillChar(PtrG^, 4092, 128);
end.

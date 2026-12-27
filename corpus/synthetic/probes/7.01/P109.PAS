program IOR2;
{$G-}{$I-}{$S-}
uses IOU;
var F: file;
begin
  Assign(F, 'x');
  Reset(F, 1);
  if IOResult <> 0 then P(1);
end.

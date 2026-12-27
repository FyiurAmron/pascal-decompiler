program IOR3;
{$G+}{$I-}{$S-}
var F: file;
procedure P3(N: Word);
begin
end;
begin
  Assign(F, 'x');
  Reset(F, 1);
  if IOResult <> 0 then P3(1);
end.

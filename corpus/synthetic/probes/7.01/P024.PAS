program B3;
{$I-}{$S-}
var F: file;
procedure P;
var PtrB: Pointer;
begin
  BlockRead(F, PtrB^, 100);
end;
begin
  Assign(F, 'MU.DAT');
  Reset(F, 1);
  P;
  Close(F);
end.

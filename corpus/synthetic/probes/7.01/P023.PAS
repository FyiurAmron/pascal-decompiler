program B4;
{$I-}{$S-}
var F: file;
    PtrG: Pointer;
begin
  Assign(F, 'NU.DAT');
  Reset(F, 1);
  BlockRead(F, PtrG^, 100);
  Close(F);
end.

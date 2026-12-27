program B7;
{$I-}{$S-}
var F: file;
begin
  Assign(F, 'PI.DAT');
  Reset(F, 1);
  BlockRead(F, Mem[$A000:0], 64000);
  Close(F);
end.

program B10;
{$I-}{$S-}{$G+}
var F: file;
    Buf: array[0..199] of Byte;
begin
  Assign(F, 'TAU.DAT');
  Reset(F, 1);
  BlockRead(F, Buf, 64000);
  BlockRead(F, Buf, 18);
  Close(F);
end.

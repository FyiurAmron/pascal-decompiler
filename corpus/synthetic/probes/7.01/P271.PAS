program T1;
{$I-}{$S-}
var T: file of Byte;
    B: Byte;
begin
  Assign(T, 'GAMMA.DAT');
  Reset(T);
  Read(T, B);
  Close(T);
end.

program B9;
{$I-}{$S-}
var F: file;
    Buf: array[0..199] of Byte;
    Got: Word;
begin
  Assign(F, 'SIGMA.DAT');
  Rewrite(F, 1);
  BlockWrite(F, Buf, 100);
  BlockWrite(F, Buf, 100, Got);
  Close(F);
end.

program GPH;
{$G+}{$S-}
var G: Word;
procedure P(A: Word);
var Frame: array[0..3] of Byte;
begin
  asm nop end;
  G := A + Frame[1];
end;
begin
  P(1);
end.

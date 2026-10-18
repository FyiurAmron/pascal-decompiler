program FRMP;
uses FRMU;
var S: string; W: Word; B: Byte; A10: array[0..9] of Byte;
begin
  S := 'a'; W := 1; B := 2;
  POpen(S); PCap(S); PVar(S, W); PMix(W, S, B);
  PArr(W, A10); PBoth(S, A10); POdd(A10); PWords(W, W, B);
end.

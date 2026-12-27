program FRMP;
uses FRMU;
var s: string;
    a: TArr10;
    b: TArr9;
begin
  POpen('a'); PCap('b'); PVar(s, 1); PMix(1, 'd', 2);
  PArr(1, a); PBoth('e', a); POdd(b); PWords(1, 2, 3);
end.

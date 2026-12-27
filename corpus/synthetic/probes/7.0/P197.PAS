program RTR;
var G: Word;
procedure PWord(A6: Word; var A18: Word); far;
begin
  A18 := Trunc(Integer(A6) / 2.0);
end;
begin
  PWord(G, G);
end.

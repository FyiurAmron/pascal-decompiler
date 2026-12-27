unit RNDF;
interface
procedure P; far;
implementation
var G: Word; V: Word;
procedure P;
begin
  G := Random(20);
  G := Random(V);
  G := Random(20) + 1;
  G := Random(20) + 2;
end;
end.

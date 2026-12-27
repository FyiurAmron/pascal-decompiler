program V1;
procedure P(S: string; K: Word); far;
var D: string[8];
begin
  D := S[1];
  D := D + S[K];
end;
begin
  P('abcdef', 3);
end.

program Q1Probe;
uses B;
var M: Word; procedure Q2; external;
{$L B.OBJ}
begin
  M := 7;
  Q2;
  if Sum >= M then Inc(M) else Dec(M);
end.

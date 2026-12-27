program L2;
procedure P(S: string); far;
var D: string[8];
var E: string;
begin
  D := S[1];
  E := S;
  E := E + S[2];
end;
begin
  P('abcdef');
end.

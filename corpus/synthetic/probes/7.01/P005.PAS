program W1;
procedure P; far;
var D: string;
var S: string;
var K: Word;
begin
  S := 'abcdef';
  K := 3;
  D := S;
  D := D + S[K];
end;
begin
  P;
end.

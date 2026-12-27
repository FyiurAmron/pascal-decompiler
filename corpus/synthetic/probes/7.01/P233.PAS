program E1;

var
  F: Text;

procedure P(B, C: string);
var
  A: string;
begin
  repeat
    ReadLn(F, A);
    if A = B then Break;
  until A = C;
end;

begin
  Assign(F, 'tn.dat');
  Reset(F);
  P('b', 'c');
  Close(F);
end.

program O1;

{$B-}

var
  F: Text;

procedure P(B, C: string);
var
  A: string;
begin
  repeat
    ReadLn(F, A);
  until (A = B) or (A = C);
end;

begin
  Assign(F, 'tn.dat');
  Reset(F);
  P('b', 'c');
  Close(F);
end.

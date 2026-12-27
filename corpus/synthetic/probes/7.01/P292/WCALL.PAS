unit WCall;
interface
function F(X: Word): Word;
procedure P;
implementation
var T: Text; L: Word;
function F(X: Word): Word;
begin
  F := X + 1;
end;
procedure P;
begin
  WriteLn(T, F(L));
end;
end.

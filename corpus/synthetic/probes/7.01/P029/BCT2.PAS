unit BCT2;
interface
function F(A, B: string): Boolean; far;
procedure P;
implementation
var T: Text;
    S: string;
function F(A, B: string): Boolean;
begin
  F := A = B;
end;
procedure P;
begin
  if F('a', S) or F('Z', S) then WriteLn(T, 'x');
end;
end.

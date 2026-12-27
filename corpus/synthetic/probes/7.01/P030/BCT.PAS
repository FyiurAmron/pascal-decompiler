unit BCT;
interface
function F(A, B: string): Boolean; far;
procedure P;
implementation
var T: Text;
    I: Word;
    A: array[0..10] of string[30];
function F(A, B: string): Boolean;
begin
  F := A = B;
end;
procedure P;
begin
  if F('a', A[I - 200]) then WriteLn(T, 'x');
end;
end.

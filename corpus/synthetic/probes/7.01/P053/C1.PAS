unit C1;
interface
function P6877(A0: string; A1: string): Word;
implementation
function P6877(A0: string; A1: string): Word;
var
  Count, I, N: Word;
begin
  Count := 0;
  N := Length(A0);
  for I := 1 to N do
    if A0[I] = A1 then Inc(Count);
  P6877 := Count;
end;
end.

unit C5;
interface
function P6877(A0: string; A1: string): Word;
implementation
function P6877(A0: string; A1: string): Word;
var
  I, Count: Word;
begin
  Count := 0;
  for I := 1 to Length(A1) do
    if A1[I] = A0 then Inc(Count);
  P6877 := Count;
end;
end.

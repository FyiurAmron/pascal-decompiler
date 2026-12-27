unit C2;
interface
function Q(A0: string; A1: string; I: Word): Word;
implementation
function Q(A0: string; A1: string; I: Word): Word;
begin
  Q := 0;
  if A0[I] = A1 then Q := 1;
end;
end.

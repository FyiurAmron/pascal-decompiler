unit BCT4;
interface
function F(A, B: string): Boolean; far;
procedure P;
implementation
var B: Byte;
    S: string;
function F(A, B: string): Boolean;
begin
  F := A = B;
end;
procedure P;
var K: Word;
begin
  for K := 1 to 300 do begin
    if F('s', S) then begin
      S := 'x';
      if B <> 0 then Break;
    end;
  end;
end;
end.

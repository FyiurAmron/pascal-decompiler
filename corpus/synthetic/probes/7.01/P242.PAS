program F1;
var W: array[0..700] of Word; B: array[0..700] of Byte; N: Word;
procedure P;
var I: Word;
begin
  N := 0; for I := 1 to 700 do W[I] := I;
end;

begin
    N := 0; P;
end.

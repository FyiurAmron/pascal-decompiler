program F3;
var S: string; N: Byte;
procedure P;
var A: array[1..14] of string[8]; I: Byte; J: Word;
begin
  A[I] := Copy(S, 1, Length(S));
end;

begin
    S := 'abcdefgh'; N := 4; P;
end.

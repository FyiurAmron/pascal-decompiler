unit GU1;
{$G+}{$S-}
interface
var V1: Word;
procedure P1;
implementation
procedure P1;
var A, B: Integer;
begin
  A := 1; B := A + 2; V1 := V1 + B;
end;
begin
  V1 := 11;
end.

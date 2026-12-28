program RangeChecks;
{ Range checks on Integer, Byte and array index values. }
var A: array[1..5] of Integer; I: Integer; B: Byte; W: 1..9;
procedure Run;
begin
  I := 3;
  {$R+}
  A[I] := I;
  B := I;
  W := I + 1;
  I := A[I + 1];
  {$R-}
  WriteLn(A[3], ' ', B, ' ', W);
end;

begin
  Run;
end.

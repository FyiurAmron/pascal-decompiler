program Arrays;
{ One- and two-dimensional arrays with element sizes 1, 2, 4 and 6. }
var
  A: array[1..10] of Integer;
  B: array[0..15] of Byte;
  L: array[1..4] of LongInt;
  M: array[1..3, 1..5] of Integer;
  R: array[1..3] of Real;
  I, J, Sum: Integer;

procedure LocalArray(N: Integer);
var T: array[1..8] of Integer;
begin
  T[N] := N;
  T[N + 1] := T[N] + 1;
  Sum := T[N + 1];
end;

procedure Run;
begin
  LocalArray(2);
  for I := 1 to 10 do A[I] := I;
  for I := 0 to 15 do B[I] := 15 - I;
  L[2] := 5;
  I := 3;
  L[I] := L[I - 1];
  R[I] := 2.5;
  for I := 1 to 3 do
    for J := 1 to 5 do
      M[I, J] := A[I] * J;
  WriteLn(Sum, ' ', M[2, 3], ' ', B[4], ' ', L[3], ' ', R[3]:0:1);
end;

begin
  Run;
end.

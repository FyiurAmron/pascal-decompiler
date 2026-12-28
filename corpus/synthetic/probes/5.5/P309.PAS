program Reals;
{ Real arithmetic, comparison, conversion and functions. }
var A, B: Real; I: Integer;

function Average(X, Y: Real): Real;
begin
  Average := (X + Y) / 2;
end;

procedure Run;
begin
  A := 1.5;
  I := 4;
  B := A * I - 0.25;
  A := Average(A, B);
  if A < B then I := I + 1;
  A := -A;
  B := Sqrt(Abs(A)) + Int(B);
  I := I + Trunc(B) + Round(A);
  WriteLn(A:0:3, ' ', B:0:3, ' ', I);
end;

begin
  Run;
end.

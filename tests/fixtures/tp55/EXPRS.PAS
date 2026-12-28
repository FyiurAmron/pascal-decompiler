program Exprs;
var
  A, B, C, D: Integer;
  F, G: Boolean;
  Board: array[1..8,1..8] of Integer;
  Row: array[1..8] of Integer;
  Last: Integer;

function Pick(X, Y: Integer): Integer;
begin
  Pick := 0;
  if (X > 0) and (Y < 9) then Pick := Board[X,Y];
end;

function Owner(X, Y: Integer): Integer;
begin
  Owner := 0;
  if X div 10 = Y then Owner := 1
  else if X = Y then Owner := 2;
end;

procedure Put(X, Y, Z: Integer);
begin
  A := X * 3 + 10;
  B := (X - Y) * 32 + 160;
  C := X mod 7 - Z div 50;
  D := 150 - Y;
end;

procedure Step(N: Integer);
var
  I, J: Integer;
begin
  for I := 1 to 8 do for J := 1 to 8 do Board[I,J] := N;
  J := 8;
  while (J > 0) and (Board[N,J] = 0) do J := J - 1;
  Row[N] := Owner(Pick(N,J) + Pick(N,J+1) + Pick(N+1,J+2), 3);
  if Abs(N - J) < 32 then Put(N * 32 + 160, (8 - J) * 32 + 98 - A, J + 2);
  F := N = J;
  G := N > 3;
  case Row[N] of
    1, 5, 10: Put(1, N, J);
    2, 3: Put(2, N, J);
    9: A := A + 4;
  end;
  if (N = 1) or (N = 5) then A := 2 else A := 7;
  if N < A - 2 then Row[J] := Row[J+1] * 2;
  Last := A;
end;

begin
  A := 1;
  Step(A);
  Put(A, B, C + 2);
end.

program Loops;
{ for up and down with constant and variable bounds, while and repeat. }
var I, N, Sum: Integer; B: Byte;

procedure LocalLoop(Last: Integer);
var J: Integer;
begin
  for J := 1 to Last do Sum := Sum + J;
  for J := Last downto 2 do Sum := Sum - 1;
end;

procedure Run;
begin
  Sum := 0;
  for I := 1 to 10 do Sum := Sum + I;
  for I := 10 downto 1 do Sum := Sum - 1;
  for B := 0 to 5 do Inc(Sum);
  N := 5;
  LocalLoop(N);
  while N > 0 do
    N := N - 1;
  repeat
    N := N + 3;
    Sum := Sum + N;
  until N >= 9;
  WriteLn(Sum);
end;

begin
  Run;
end.

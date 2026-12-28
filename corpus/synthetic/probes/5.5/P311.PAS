program LongMath;
{ LongInt arithmetic, shifts, comparison and widening. }
var L, M: LongInt; I: Integer; W: Word;
procedure Run;
begin
  I := 300; W := 60000;
  L := I;
  M := W;
  L := L * M;
  M := L div 7;
  L := L mod 1000;
  M := M - L + 5;
  L := M shl 3;
  M := L shr 2;
  L := (L and M) or 1;
  L := -L;
  if L < M then I := I + 1;
  if M = 0 then I := 0;
  Inc(M);
  Dec(L, 10);
  I := L mod 100;
  M := LongInt(I) * W;
  WriteLn(L, ' ', M, ' ', I);
end;

begin
  Run;
end.

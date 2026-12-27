program T;
var W: Integer;
procedure P(N: LongInt; var M: LongInt); label A, B; var L: LongInt;
begin L := N; A: Inc(W); if L = 0 then goto B; Dec(L); if N <> 0 then goto A;
if L < -70000 then goto B; if M = 0 then goto B; if M > 5 then goto A; W := 2; B: Dec(W) end;
var X: LongInt; begin X := 3; P(5, X) end.

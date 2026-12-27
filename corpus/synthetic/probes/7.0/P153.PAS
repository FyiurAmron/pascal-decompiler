program T;
var L: LongInt; W: Integer;
procedure P; label A, B;
begin A: Inc(W); if L = 0 then goto B; Inc(W); if L <> 0 then goto A; if L > 70000 then goto B; W := 2; B: Dec(W) end;
begin P end.

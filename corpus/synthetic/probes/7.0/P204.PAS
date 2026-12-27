program RW; type R = record F0: Integer; F2: array[0..8] of Byte; end;
procedure P(X: R); begin X.F0 := 5; WriteLn(X.F0) end;
var Y: R; S: string; begin P(Y) end.

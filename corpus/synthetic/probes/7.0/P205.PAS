program RS; type R = record F0: Integer; F2: array[0..8] of Byte; end;
procedure P(X: R; T: string); begin WriteLn(X.F0, T) end;
var Y: R; S: string; begin P(Y, S) end.

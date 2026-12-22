program M34; type R=record A,B:Integer end; procedure P(var X:R); begin X.A:=1; X.B:=2 end;
var Y:R; begin P(Y); WriteLn(Y.A) end.

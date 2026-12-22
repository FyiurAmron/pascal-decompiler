program N18; uses Crt; function F(A:Integer):Integer; begin if A<2 then F:=1 else F:=F(A-1);
Delay(1) end; begin WriteLn(F(5)) end.

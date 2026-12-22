program M10; function F(A:Integer):Integer; begin if A<2 then F:=1 else F:=A*F(A-1) end;
begin WriteLn(F(5)) end.

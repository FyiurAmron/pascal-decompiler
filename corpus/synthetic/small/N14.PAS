program N14; {$R+} function G(N:Integer):LongInt; begin if N<=1 then G:=1 else G:=N*G(N-1) end;
begin WriteLn(G(5)) end.

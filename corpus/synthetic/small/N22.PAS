program N22; type T=record A:Integer; B:string[8] end; procedure P(X:T);
begin WriteLn(X.A) end; var Y:T; begin P(Y) end.

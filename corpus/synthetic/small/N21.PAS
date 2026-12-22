program N21; procedure P(S:string); begin WriteLn(S) end; procedure Q(A:Integer);
begin WriteLn(A) end; procedure R; begin Q(1) end; begin P('a'); Q(2);
R end.

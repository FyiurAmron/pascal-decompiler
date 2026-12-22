program N35; type T=(A,B,C); var X:T; S:set of T; begin X:=B; S:=[A,C];
if X in S then WriteLn(Ord(X)) end.

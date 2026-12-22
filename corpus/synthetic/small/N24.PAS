program N24; type O=object X:Integer; procedure S(A:Integer); end; procedure O.S;
begin X:=A end; var Y:O; begin Y.S(2); WriteLn(Y.X) end.

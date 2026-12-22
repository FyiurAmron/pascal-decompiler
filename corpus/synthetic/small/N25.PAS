program N25; type O=object X:Integer; constructor I; procedure S; virtual; end;
constructor O.I; begin X:=1 end; procedure O.S; begin WriteLn(X) end; var Y:O; begin Y.I;
Y.S end.

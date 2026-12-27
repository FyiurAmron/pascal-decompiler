program PROG; type O=object X:Integer; constructor I; procedure S; virtual; procedure T; virtual; end;
const K: Word = 7;
constructor O.I; begin X:=1 end; procedure O.S; begin WriteLn(X) end; procedure O.T; begin X:=K end;
var Y:O; begin Y.I; Y.S; Y.T end.

program M20; {$R+} procedure P(A:Integer); var X:array[1..5] of Integer; begin X[A]:=1;
WriteLn(X[1]) end; begin P(2) end.

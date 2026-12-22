program A8; {$S-} uses CU,Dos; var A,B:Integer; R:Registers; Y,M,D,Q:Word; S:SearchRec;
begin IOp('x'); A:=Cnt('y'); Swp(A,B); X1:=Mx(A,B)+Mx(B,3); R.AH:=9; Intr($21,R);
GetDate(Y,M,D,Q); if Y>1990 then WriteLn(M,'/',D); FindFirst('*.*',AnyFile,S);
while DosError=0 do begin WriteLn(S.Name); FindNext(S) end; if RF(2)>1.5 then Halt end.

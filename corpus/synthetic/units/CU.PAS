unit CU; {$S-,I-} interface var X1:Integer; T:Text; procedure IOp(N:string);
function Cnt(N:string):Integer; procedure Swp(var A,B:Integer);
function Mx(A,B:Integer):Integer; function RF(A:Real):Real;
implementation procedure IOp; begin Assign(T,N); Reset(T); if IOResult<>0 then Exit;
Close(T) end; function Cnt; var F:file of Byte; begin Assign(F,N); Reset(F);
Cnt:=FileSize(F); Close(F) end; procedure Swp; var T:Integer; begin T:=A; A:=B; B:=T end;
function Mx; begin if A>B then Mx:=A else Mx:=B end; function RF; begin RF:=A/2+1 end;
end.

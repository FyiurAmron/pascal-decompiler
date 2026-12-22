program A1; type T=(Red,Green,Blue); R=record A:Integer; B:string[10]; C:LongInt;
end;
var I,J:Integer; W:Word; L:LongInt; B:Byte; C:Char; S:string; X:R; A:array[1..10] of R;
Q:T; Z:set of Char; F:Boolean; M:Real;
procedure P(var N:Integer; K:Word); begin N:=N+K end;
function G(N:Integer):LongInt; begin if N<=1 then G:=1 else G:=N*G(N-1) end;
function H(const T:string; C:Char):Boolean; var I:Integer; begin H:=False;
for I:=1 to Length(T) do if T[I]=C then H:=True end;
begin for I:=1 to 10 do begin A[I].A:=I; A[I].C:=G(I); A[I].B:='x'+Chr(I+64) end;
P(I,W); L:=G(5); case I of 1:WriteLn('one'); 2..5:WriteLn('few'); 7,9:begin W:=3;
WriteLn(W:5) end else WriteLn('many') end;
while J<I do Inc(J); repeat Dec(I); until I<0; Z:=['a'..'z','0']; F:='q' in Z;
if F and (I>J) or H(S,'k') then S:=S+'yes'; M:=2.5; M:=M*I; WriteLn(M:8:2,L,S); Q:=Blue;
X:=A[3]; WriteLn(Ord(Q)) end.

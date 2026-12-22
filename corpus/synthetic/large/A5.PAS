program A5; label 1,2; var A,B,C:Integer; U,V:Word; X,Y:Byte; S,T:ShortInt; L:LongInt;
P,Q:Boolean;
begin 1: A:=B*C+A div 7-B mod 5; U:=V shr 3 or $F0; V:=not U and $FF xor A; X:=Y+1; S:=T-1;
L:=LongInt(A)*B; L:=L shl 4; A:=L; P:=A<B; Q:=not P; P:=(A=1) or (B<>2) and Q;
if P then goto 1; if (U>10) and (U<20) then goto 2; if A>=0 then if B<=0 then C:=1 else C:=2;
for A:=1 to 3 do for B:=A downto 0 do begin if C=A then Continue; if C=B then Break;
Inc(C,2) end; A:=Abs(B); A:=-B; L:=Sqr(LongInt(A)); if Odd(A) then U:=Hi(V) else U:=Lo(V);
U:=Swap(V); 2: while (A>0) and (B>0) do begin Dec(A); B:=B-A end end.

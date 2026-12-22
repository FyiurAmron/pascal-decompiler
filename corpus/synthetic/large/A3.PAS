program A3; type PN=^TN; TN=record V:Integer; Nx:PN end; var H,P:PN; I:Integer;
T:array[0..9,0..4] of Word; L,K:LongInt; S:array[1..5] of string[20];
procedure Add(V:Integer); var N:PN; begin New(N); N^.V:=V; N^.Nx:=H;
H:=N end;
function Sum:LongInt; var S:LongInt; P:PN; begin S:=0; P:=H; while P<>nil do begin S:=S+P^.V;
P:=P^.Nx end; Sum:=S end;
procedure Outer; var Q:Integer; procedure Inner; begin Q:=Q+1; Add(Q) end; begin Q:=0;
Inner; Inner; WriteLn(Q) end;
begin H:=nil; for I:=10 downto 1 do Add(I); Outer; T[I,2]:=5; T[3,I]:=T[I,2] shl 2; L:=Sum;
K:=L div 3; K:=K mod 7; if L>=K then WriteLn(L-K); S[I]:=Copy(S[2],1,3); Delete(S[1],1,1);
Insert('ab',S[1],2); I:=Pos('b',S[1]); Str(L,S[3]); Val(S[3],K,I);
Dispose(H) end.

program A6; const T:array[0..3] of Integer=(5,6,7,8); N:string[5]='abc'; K:Word=7;
var R:Real; D:Double; E:array['a'..'z'] of Byte; S:set of 0..15; I:Integer; C:Char;
Z:string;
function F(X:Real):Real; begin F:=Sin(X)*X+Sqrt(X) end; procedure V(var S:string; C:Char);
begin S:=S+C end; function U(S:string):string; var I:Integer;
begin for I:=1 to Length(S) do S[I]:=UpCase(S[I]); U:=S end;
begin R:=F(1.5); I:=Trunc(R); I:=Round(R*2); if R>1.0 then R:=-R;
for C:='a' to 'z' do E[C]:=Ord(C)-97; Include(S,3); if I in S then S:=S-[3]; S:=S+[1,2];
V(Z,'x'); Z:=U(Z)+N; I:=T[I and 3]; Inc(K); Move(E,T,8); FillChar(E,SizeOf(E),0);
WriteLn(U('abc')); if Z='abc' then WriteLn(R); if Z<N then Z:='' end.

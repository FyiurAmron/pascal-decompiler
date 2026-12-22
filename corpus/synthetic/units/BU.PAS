unit BU; interface type TR=record A,B:Integer end; TO1=object X:Integer;
constructor Init(A:Integer); procedure Show; virtual; destructor Done; virtual; end;
TO2=object(TO1) procedure Show; virtual; end; var G1:Integer; G2:string[20];
G3:array[1..8] of TR;
procedure P1(A:Integer; var B:Word; const S:string); function F1(L:LongInt):LongInt;
function F2(S:string):string; function F3(C:Char):Boolean; procedure P2;
procedure P3(var A:array of Integer; N:TR);
implementation var H:Integer; Q:LongInt; constructor TO1.Init; begin X:=A end;
procedure TO1.Show; begin WriteLn(X) end; destructor TO1.Done; begin end;
procedure TO2.Show; begin inherited Show; WriteLn('o2',X) end;
procedure Priv(A:Integer); begin H:=H+A end; procedure P1; begin Priv(A); B:=B+Length(S);
G2:=S end; function F1; begin Q:=Q+L; F1:=Q*2 end; function F2; begin F2:='<'+S+'>' end;
function F3; begin F3:=C in ['a'..'f'] end; procedure P2; var I:Integer;
begin for I:=1 to 8 do with G3[I] do begin A:=I; B:=A*2 end end; procedure P3;
var I:Integer; begin for I:=0 to High(A) do A[I]:=N.A end;
begin H:=5; G1:=H; P2 end.

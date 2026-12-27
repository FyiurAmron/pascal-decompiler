unit OS; interface type
TO1=object X:Integer; Y:Byte;
  constructor Init(A:Integer; B:Byte); procedure Show(N:Integer); virtual; destructor Done; virtual; end;
TO2=object(TO1) Z:Word; procedure Show(N:Integer); virtual; end;
implementation
constructor TO1.Init; var L:Integer; begin L:=A; X:=L; Y:=B end;
procedure TO1.Show; begin WriteLn(X+N) end;
destructor TO1.Done; begin X:=0 end;
procedure TO2.Show; begin inherited Show(N); Z:=X; WriteLn(Y) end;
end.

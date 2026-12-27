unit UN; interface type TO1=object X:Integer;
constructor Init(A:Integer); procedure Show; virtual; destructor Done; virtual; end;
TO2=object(TO1) procedure Show; virtual; end;
implementation constructor TO1.Init; begin X:=A end;
procedure TO1.Show; begin WriteLn(X) end; destructor TO1.Done; begin end;
procedure TO2.Show; begin asm les di, [bp + 6]; push es; push di; push cs; call TO1.Show end; WriteLn('o2',X) end;
end.

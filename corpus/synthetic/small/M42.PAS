program M42; var F:Text; S:string; begin Assign(F,'a'); Reset(F);
while not Eof(F) do begin ReadLn(F,S); WriteLn(S) end; Close(F) end.

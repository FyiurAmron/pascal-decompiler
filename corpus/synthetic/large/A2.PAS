program A2; {$I-} var F:Text; G:file of Integer; H:file; S:string; I:Integer; N:Word;
B:array[0..127] of Byte;
begin Assign(F,'a.txt'); Reset(F); if IOResult<>0 then begin Rewrite(F);
WriteLn(F,'hi',3) end; while not Eof(F) do begin ReadLn(F,S); WriteLn(S) end;
Close(F);
Assign(G,'b.dat'); Rewrite(G); for I:=1 to 5 do Write(G,I); Seek(G,2); Read(G,I); Close(G);
Assign(H,'c'); Reset(H,1); BlockRead(H,B,128,N); if N=128 then BlockWrite(H,B,N); Close(H);
Erase(H); if IOResult=2 then Halt(1) end.

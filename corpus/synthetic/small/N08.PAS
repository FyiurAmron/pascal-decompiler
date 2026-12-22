program N08; uses Dos; var S:SearchRec; begin FindFirst('*.*',0,S);
while DosError=0 do begin WriteLn(S.Name); FindNext(S) end; if S.Size>5 then Halt end.

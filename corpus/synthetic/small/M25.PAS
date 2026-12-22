program M25; uses Dos; var S:SearchRec; begin FindFirst('*.*',0,S);
while DosError=0 do FindNext(S) end.

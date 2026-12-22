program N19; uses Dos; procedure P(S:string); var Q:SearchRec; begin FindFirst(S,0,Q);
WriteLn(S) end; begin P('a') end.

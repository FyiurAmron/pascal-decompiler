program M43; var S:string; I:Integer; begin ReadLn(S); Val(S,I,I); Str(I:3,S);
WriteLn(Pos('a',S)) end.

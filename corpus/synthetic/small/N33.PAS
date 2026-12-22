program N33; procedure P; var F:Text; begin Assign(F,'a'); Rewrite(F); WriteLn(F,'x');
Close(F) end; begin P end.

program FARFLD;
type R = record A: string[8]; B: string[28]; end;
var T: array[0..100] of ^R;
var F: Text;
procedure P; far;
var I: Byte;
begin
  I := 3;
  ReadLn(F, T[I]^.B);
  WriteLn(F, T[I]^.B);
  ReadLn(F, T[I]^.A);
  WriteLn(F, T[I]^.A);
end;
begin
  Assign(F, 'x');
  Rewrite(F);
  P;
end.

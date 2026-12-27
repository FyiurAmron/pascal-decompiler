program T464;
type R15 = record A, B, C: Integer; S: string[8]; end;
var T15: array[1..210] of R15;
var I: Word;
var F: Text;
procedure P; far;
begin
  WriteLn(F, T15[I].A);
  WriteLn(F, T15[I].B);
  ReadLn(F, T15[I].A);
  ReadLn(F, T15[I].S);
end;
begin
  Assign(F, 'x');
  Rewrite(F);
  I := 3;
  P;
end.

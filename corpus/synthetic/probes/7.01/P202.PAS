program R4;
type TRec = record A, B, C: Word; S: string[8]; end;
var T: array[1..20] of TRec;
procedure Q(A: Word; var R: TRec); far;
begin
  R.A := A;
end;
procedure P; far;
var I: Byte;
begin
  I := 3;
  Q(T[I].A, T[I]);
end;
begin
  P;
end.

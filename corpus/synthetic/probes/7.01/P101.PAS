program T465;
type R15 = record A, B, C: Integer; S: string[8]; end;
var T15: array[1..210] of R15;
var I: Word;
var W: Word;
var J: Integer;
var L: LongInt;
procedure Q(X: Word); far;
begin
  W := X;
end;
function QF(X: Word): Word; far;
begin
  QF := X;
end;
procedure P; far;
begin
  W := 20 * T15[I].B;
  W := T15[I].A * 10;
  L := Trunc(T15[I].B / 32.0);
  L := Trunc(T15[I].A / 20.0) + 1;
  Q(Trunc(T15[I].C / 20.0));
  L := Trunc(20 * T15[I].B / 32.0);
  L := Trunc(QF(I) * 30.0);
  L := QF(Trunc(T15[I].C / 20.0)) + Trunc(T15[I].B / 32.0);
  L := J + QF(Trunc(T15[I].C / 20.0));
  L := Trunc(QF(I) * 30.0) - QF(I);
end;
begin
  I := 3;
  P;
end.

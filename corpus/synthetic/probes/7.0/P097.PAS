program IDXL;
type R = record B: Byte; S: string[20]; end;
     PR = ^R;
var T: array[0..3] of PR;
procedure P;
var I: Word;
begin
  T[I]^.S := '';
  T[I]^.B := 0;
end;
begin
  P;
end.

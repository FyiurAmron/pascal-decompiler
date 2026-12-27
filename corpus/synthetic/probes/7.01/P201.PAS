program R2;
type TRec = record A, B: Byte; S: string[30]; F: Byte; end;
var T: array[1..40] of TRec;
    I: Byte;
procedure F; far;
begin
  WriteLn(T[I].S, T[I].B);
end;
begin
  F;
end.

program FA;
var F: Text; G: Byte;
procedure P; far;
var A: array[1..14] of string[80]; I: Byte; S: string;
begin
  for I := 1 to 14 do ReadLn(F, A[I]);
  for I := 1 to 14 do WriteLn(F, A[I]);
  for I := 1 to 14 do S := A[I];
end;
begin
  P;
end.

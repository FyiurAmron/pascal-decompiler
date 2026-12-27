program C3;
var A: string;
var S: string;
var N: Byte;
procedure P; far;
var J: Byte;
begin
  for J := 1 to Length(A) do begin
    S := Copy(A, 1, J);
    if S[Length(Copy(A, 1, N))] = ';' then Break;
  end;
end;
begin
  A := 'a;b';
  N := 2;
  P;
end.

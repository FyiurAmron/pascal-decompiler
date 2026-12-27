program C2;
var S: string;
var I: Byte;
procedure P; far;
var J: Byte;
begin
  for J := 1 to Length(S) do begin
    if S[I] = ';' then Break;
  end;
end;
begin
  S := 'a;b';
  I := 2;
  P;
end.

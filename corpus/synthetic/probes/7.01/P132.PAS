program R35;
var S, T: string;
procedure P(A0: string; var A1: string);
var L512: string; L513, L514: Byte;
begin
  A0 := A1;
  for L513 := 1 to Length(A1) do begin
    L512 := Copy(A0, L513, 1);
  end;
end;
begin
    S := 'abcdef'; P(S, T);
end.

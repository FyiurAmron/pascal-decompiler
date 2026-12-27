program R33;
var S, T: string;
procedure P(A0: string; var A1: string);
var L512: string; L513, L514: Byte;
label L8A70, L8B10;
begin
  A0 := A1;
  repeat
    L512 := Copy(A0, Length(A0), 1);
    if L512 = ' ' then Delete(A0, Length(A0), 1);
  until L512 <> ' ';
  A1 := A0;
  for L513 := 1 to Length(A1) do begin
    L512 := Copy(A0, L513, 1);
    if (L514 <> 0) and (L512 = ' ') then begin
      Delete(A0, L513, 1);
      L513 := L513 - 1;
    end;
    if L512 = ' ' then L514 := 1;
    if L512 <> ' ' then L514 := 0;
  end;
end;
begin
    S := 'abcdef'; P(S, T);
end.
